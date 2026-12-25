package evm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// PC2: the EVM abandon proof (chain.AbandonProver). Every version of an owner (its send, every replacement, every cancel) is a transaction from one
// address at one nonce n. The payment can never happen once n is used on the chain by a transaction that is none of them:
//
//   - the address's nonce passed n: NonceAt(latest) > n (else nothing consumed it: cancel, not abandon);
//   - b, the first block whose state has NonceAt > n, by a binary search over NonceAt; any error of the node (a pruned node has no old state) means it
//     cannot answer, never "not found";
//   - S, in block b: the transaction from the address with nonce n; only when there is none, a type-4 transaction carrying an authorization of the
//     address with nonce n (EIP-7702 sets the authority's nonce to n+1; by = authorization). Neither: refused, "nonce n passed in block b with no
//     transaction of the sender" (for example a CREATE by delegated code, which a person must look at);
//   - b at depth (Confirmations blocks on top), else wait;
//   - S is one of the owner's own versions (a recorded attempt at (address, n), or a job of the owner by its signing hash): ours, settle as it;
//     a job of another owner by its signing hash: that owner's (no loss).
//
// The reservation is the owner's allocation (address, n): it becomes "abandoned", a status that counts as used (the counter never goes back, and no
// reader treats it as open). A hole allocation (custody.OwnerKindHole) is never touched: only the owner's own row is.

var _ chain.AbandonProver = (*Adapter)(nil)

// allocationOf is the owner's open allocation: (address, nonce).
func (a *Adapter) allocationOf(ctx context.Context, q chain.Querier, kind, id string) (common.Address, uint64, error) {
	var addr string
	var n int64
	err := q.QueryRow(ctx, `SELECT address, nonce FROM evm_nonce_allocations WHERE chain=$1 AND owner_kind=$2 AND owner_id=$3 AND status IN ('allocated','broadcast')
		ORDER BY nonce DESC LIMIT 1`, a.cfg.Chain, kind, id).Scan(&addr, &n)
	if errors.Is(err, pgx.ErrNoRows) {
		return common.Address{}, 0, fmt.Errorf("%w: %s %s holds no open nonce (handed over, or ended)", chain.ErrAbandonRefused, kind, id)
	}
	if err != nil {
		return common.Address{}, 0, err
	}
	return common.HexToAddress(addr), uint64(n), nil
}

// versionsAt checks that every version's payload is a transaction of addr at nonce n: the proof is about (addr, n), so a version elsewhere (another
// address or nonce) is not one S could have replaced. It does not rely on the owner holding one open allocation.
func versionsAt(q chain.AbandonQuery, addr common.Address, n uint64) error {
	for _, v := range q.Versions {
		for _, pl := range v.Payloads {
			p, err := decodePayload(pl)
			if err != nil {
				return fmt.Errorf("%w: version %s: unreadable payload: %v", chain.ErrAbandonRefused, v.ID, err)
			}
			if !strings.EqualFold(p.From, addr.Hex()) || p.Nonce != n {
				return fmt.Errorf("%w: version %s is a transaction of %s at nonce %d, not of the allocation %s at nonce %d", chain.ErrAbandonRefused, v.ID, p.From, p.Nonce, addr.Hex(), n)
			}
		}
	}
	return nil
}

func unavailable(what string, err error) error {
	return fmt.Errorf("%w: %s: %v", chain.ErrNodeUnavailable, what, err)
}

// nonceAt is the address's nonce in the state after block h (nil: latest); any error is "cannot answer".
func (a *Adapter) nonceAt(ctx context.Context, addr common.Address, h *big.Int) (uint64, error) {
	n, err := a.ec.NonceAt(ctx, addr, h)
	if err != nil {
		return 0, unavailable(fmt.Sprintf("nonce of %s at %v", addr.Hex(), h), err)
	}
	return n, nil
}

// passedIn is the first block whose state has the address's nonce above n (NonceAt(tip) > n is known).
func (a *Adapter) passedIn(ctx context.Context, addr common.Address, n, tip uint64) (uint64, error) {
	lo, hi := uint64(0), tip // NonceAt(hi) > n; find the smallest such height
	for lo < hi {
		mid := lo + (hi-lo)/2
		v, err := a.nonceAt(ctx, addr, new(big.Int).SetUint64(mid))
		if err != nil {
			return 0, err
		}
		if v > n {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo, nil
}

// spenderIn finds S in blk: the sender's transaction at nonce n, else a type-4 transaction carrying an authorization of addr at nonce n. Nothing is the
// node's word but the block's contents: the sender is RECOVERED from the transaction's signature under the configured chain id (an EIP-155 transaction
// of another chain id is not S), the authority from the authorization's signature (chain id 0 or ours), and S's hash is the computed tx.Hash(). So a
// wrong or hostile node cannot make a payable withdrawal look dead without a real signature of the hot key at nonce n.
func (a *Adapter) spenderIn(blk *types.Block, addr common.Address, n uint64) (*types.Transaction, string, string) {
	id := new(big.Int).SetUint64(a.cfg.ChainID)
	signer := types.LatestSignerForChainID(id)
	for _, tx := range blk.Transactions() {
		if tx.Nonce() != n {
			continue
		}
		if tx.Protected() && tx.ChainId().Cmp(id) != 0 {
			continue
		}
		if from, err := types.Sender(signer, tx); err == nil && from == addr {
			return tx, tx.Hash().Hex(), ""
		}
	}
	for _, tx := range blk.Transactions() {
		if tx.Type() != types.SetCodeTxType || tx.ChainId().Cmp(id) != 0 {
			continue
		}
		for _, au := range tx.SetCodeAuthorizations() {
			if au.Nonce != n || (!au.ChainID.IsZero() && au.ChainID.ToBig().Cmp(id) != 0) {
				continue
			}
			if who, err := au.Authority(); err == nil && who == addr {
				return tx, tx.Hash().Hex(), chain.AbandonByAuthorization
			}
		}
	}
	return nil, "", ""
}

// whose says whose transaction S is: ours (the owner's attempt, or a job of the owner by its signing hash), another owner's job, or nobody's ("").
func (a *Adapter) whose(ctx context.Context, q chain.AbandonQuery, tx *types.Transaction, h string, addr common.Address, n uint64) (string, error) {
	var one int
	err := a.pool.QueryRow(ctx, `SELECT 1 FROM evm_tx_attempts WHERE chain=$1 AND lower(tx_hash)=lower($2) AND lower(address)=lower($3) AND nonce=$4`,
		a.cfg.Chain, h, addr.Hex(), int64(n)).Scan(&one)
	if err == nil {
		return "", &chain.AbandonOursError{TxID: h, Version: fmt.Sprintf("the attempt at %s nonce %d", addr.Hex(), n)}
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	sh := types.LatestSignerForChainID(tx.ChainId()).Hash(tx).Bytes()
	for _, v := range q.Versions {
		for _, d := range v.Digests {
			if bytes.Equal(d, sh) {
				return "", &chain.AbandonOursError{TxID: h, Version: v.ID}
			}
		}
	}
	var job string
	err = a.pool.QueryRow(ctx, `SELECT id FROM sign_jobs WHERE chain=$1 AND digest=$2 ORDER BY created_at LIMIT 1`, a.cfg.Chain, sh).Scan(&job)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return job, err
}

func (a *Adapter) ProveAbandon(ctx context.Context, q chain.AbandonQuery) (chain.AbandonEvidence, error) {
	addr, n, err := a.allocationOf(ctx, a.pool, q.OwnerKind, q.OwnerID)
	if err != nil {
		return chain.AbandonEvidence{}, err
	}
	if err := versionsAt(q, addr, n); err != nil {
		return chain.AbandonEvidence{}, err
	}
	if err := a.noVersionMined(ctx, addr, n); err != nil {
		return chain.AbandonEvidence{}, err
	}
	// the latest nonce BEFORE the tip: a nonce that passes between the two reads is then either not seen (not used yet) or passed at or below tip, so
	// the search below never lands on a block above the pass (which would refuse "no transaction of the sender")
	now, err := a.nonceAt(ctx, addr, nil)
	if err != nil {
		return chain.AbandonEvidence{}, err
	}
	tip, err := a.ec.BlockNumber(ctx)
	if err != nil {
		return chain.AbandonEvidence{}, unavailable("block number", err)
	}
	if now <= n {
		return chain.AbandonEvidence{}, fmt.Errorf("%w: the nonce %d of %s is not used yet (the address is at %d)", chain.ErrAbandonCancel, n, addr.Hex(), now)
	}
	var b uint64
	if q.Spender != "" {
		r, err := a.ec.TransactionReceipt(ctx, common.HexToHash(q.Spender))
		if err != nil {
			return chain.AbandonEvidence{}, fmt.Errorf("%w: the hint %s: no receipt (%v)", chain.ErrAbandonRefused, q.Spender, err)
		}
		b = r.BlockNumber.Uint64()
		if q.Block != "" && !strings.EqualFold(q.Block, r.BlockHash.Hex()) {
			return chain.AbandonEvidence{}, fmt.Errorf("%w: the hint %s is in block %s, not %s", chain.ErrAbandonRefused, q.Spender, r.BlockHash.Hex(), q.Block)
		}
		before, err := a.nonceAt(ctx, addr, new(big.Int).SetUint64(b-1))
		if err != nil {
			return chain.AbandonEvidence{}, err
		}
		after, err := a.nonceAt(ctx, addr, new(big.Int).SetUint64(b))
		if err != nil {
			return chain.AbandonEvidence{}, err
		}
		if before > n || after <= n {
			return chain.AbandonEvidence{}, fmt.Errorf("%w: the nonce %d of %s did not pass in block %d of the hint %s", chain.ErrAbandonRefused, n, addr.Hex(), b, q.Spender)
		}
	} else if b, err = a.passedIn(ctx, addr, n, tip); err != nil {
		return chain.AbandonEvidence{}, err
	}
	blk, err := a.ec.BlockByNumber(ctx, new(big.Int).SetUint64(b))
	if err != nil {
		return chain.AbandonEvidence{}, unavailable(fmt.Sprintf("block %d", b), err)
	}
	s, sh, by := a.spenderIn(blk, addr, n)
	if s == nil {
		return chain.AbandonEvidence{}, fmt.Errorf("%w: nonce %d passed in block %d with no transaction of the sender %s", chain.ErrAbandonRefused, n, b, addr.Hex())
	}
	if q.Spender != "" && !strings.EqualFold(sh, q.Spender) {
		return chain.AbandonEvidence{}, fmt.Errorf("%w: the hint %s is not the transaction that used nonce %d in block %d (%s is)", chain.ErrAbandonRefused, q.Spender, n, b, sh)
	}
	job, err := a.whose(ctx, q, s, sh, addr, n)
	if err != nil {
		return chain.AbandonEvidence{}, err
	}
	if tip < b+a.cfg.Confirmations {
		return chain.AbandonEvidence{}, fmt.Errorf("%w: %s is in block %d with %d of %d blocks on top", chain.ErrAbandonWait, sh, b, tip-b, a.cfg.Confirmations)
	}
	return chain.AbandonEvidence{Spender: sh, Block: blk.Hash().Hex(), Height: b, Consumed: addr.Hex() + ":" + strconv.FormatUint(n, 10),
		By: by, SpenderJob: job}, nil
}

// noVersionMined: an attempt of ours at the nonce that mined (even reverted) settles the owner as it, never by abandon.
func (a *Adapter) noVersionMined(ctx context.Context, addr common.Address, n uint64) error {
	rows, err := a.pool.Query(ctx, `SELECT tx_hash FROM evm_tx_attempts WHERE chain=$1 AND lower(address)=lower($2) AND nonce=$3 ORDER BY created_at`, a.cfg.Chain, addr.Hex(), int64(n))
	if err != nil {
		return err
	}
	hashes, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, h := range hashes {
		st, err := a.Status(ctx, h)
		if err != nil {
			return unavailable("status of "+h, err)
		}
		if st == chain.TxConfirmed || st == chain.TxFailed {
			return &chain.AbandonOursError{TxID: h, Version: fmt.Sprintf("the attempt at %s nonce %d", addr.Hex(), n)}
		}
	}
	return nil
}

func (a *Adapter) RecheckAbandon(ctx context.Context, q chain.AbandonQuery, e chain.AbandonEvidence) error {
	addr, n, err := a.allocationOf(ctx, a.pool, q.OwnerKind, q.OwnerID)
	if err != nil {
		return err
	}
	if want := addr.Hex() + ":" + strconv.FormatUint(n, 10); !strings.EqualFold(want, e.Consumed) {
		return fmt.Errorf("%w: the owner's nonce is now %s, the proof names %s", chain.ErrAbandonRefused, want, e.Consumed)
	}
	if err := versionsAt(q, addr, n); err != nil {
		return err
	}
	if err := a.noVersionMined(ctx, addr, n); err != nil {
		return err
	}
	r, err := a.ec.TransactionReceipt(ctx, common.HexToHash(e.Spender))
	if err != nil {
		if errors.Is(err, ethereum.NotFound) {
			return fmt.Errorf("%w: %s is no longer in the chain (a reorg)", chain.ErrAbandonRefused, e.Spender)
		}
		return unavailable("receipt of "+e.Spender, err)
	}
	if !strings.EqualFold(r.BlockHash.Hex(), e.Block) || r.BlockNumber.Uint64() != e.Height {
		return fmt.Errorf("%w: %s is now in block %s at %d, not %s at %d (a reorg)", chain.ErrAbandonRefused, e.Spender, r.BlockHash.Hex(), r.BlockNumber, e.Block, e.Height)
	}
	tip, err := a.ec.BlockNumber(ctx)
	if err != nil {
		return unavailable("block number", err)
	}
	if tip < e.Height+a.cfg.Confirmations {
		return fmt.Errorf("%w: %s has %d of %d blocks on top", chain.ErrAbandonWait, e.Spender, tip-e.Height, a.cfg.Confirmations)
	}
	blk, err := a.ec.BlockByHash(ctx, r.BlockHash)
	if err != nil {
		return unavailable("block "+r.BlockHash.Hex(), err)
	}
	s, sh, by := a.spenderIn(blk, addr, n)
	if s == nil || !strings.EqualFold(sh, e.Spender) || by != e.By {
		return fmt.Errorf("%w: %s no longer uses nonce %d of %s in its block", chain.ErrAbandonRefused, e.Spender, n, addr.Hex())
	}
	job, err := a.whose(ctx, q, s, sh, addr, n)
	if err != nil {
		return err
	}
	if (job == "") != (e.SpenderJob == "") {
		return fmt.Errorf("%w: whose transaction S is changed since the proof (another owner of ours: %v, now %v)", chain.ErrAbandonRefused, e.SpenderJob != "", job != "")
	}
	return nil
}

func (a *Adapter) PlanAbandonReservation(ctx context.Context, q chain.AbandonQuery, e chain.AbandonEvidence) (chain.AbandonPlan, error) {
	act := chain.AbandonSpentForeign
	if e.SpenderJob != "" {
		act = chain.AbandonSpentOurs
	}
	return chain.AbandonPlan{Inputs: []chain.AbandonInput{{Outpoint: e.Consumed, Action: act, Spender: e.Spender}}}, nil
}

// ApplyAbandonReservation marks the owner's allocation abandoned (used: never handed out again), in the release's transaction.
func (a *Adapter) ApplyAbandonReservation(ctx context.Context, tx pgx.Tx, q chain.AbandonQuery, e chain.AbandonEvidence, p chain.AbandonPlan, changeID string) error {
	addr, nonce, ok := strings.Cut(e.Consumed, ":")
	n, err := strconv.ParseInt(nonce, 10, 64)
	if !ok || err != nil {
		return fmt.Errorf("evm: abandon: %q is not address:nonce", e.Consumed)
	}
	tag, err := tx.Exec(ctx, `UPDATE evm_nonce_allocations SET status='abandoned', updated_at=now()
		WHERE chain=$1 AND lower(address)=lower($2) AND nonce=$3 AND owner_kind=$4 AND owner_id=$5 AND status IN ('allocated','broadcast')`,
		a.cfg.Chain, addr, n, q.OwnerKind, q.OwnerID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("evm: abandon (change %s): %s %s does not hold %s", changeID, q.OwnerKind, q.OwnerID, e.Consumed)
	}
	return nil
}
