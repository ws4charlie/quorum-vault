package sol

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// PC2: the Solana abandon proof (chain.AbandonProver). Every version of an owner (its send, every fee raise, its cancel) signs the durable nonce V
// stored in one nonce account A as its blockhash, and starts by advancing A. The payment can never happen once V is no longer stored:
//
//   - A's value at finalized is no longer V (else: still V at confirmed too -> cancel, not abandon; moved only at confirmed -> wait);
//   - S, among A's finalized transactions (getSignaturesForAddress, newest first, bounded): a transaction whose blockhash is V and whose first
//     instruction advances A: a durable-nonce transaction on our value, which consumed it whether it succeeded or failed (a failed durable-nonce
//     transaction still advances the nonce);
//   - none found: refused with its own reason, naming the transactions that moved A otherwise (an advance or withdraw by a transaction that did not sign
//     V, top level or inner: which value it consumed is not provable here, a person must look); a history that may be truncated (the node's first
//     available slot is not 0) cannot answer;
//   - ours: S is a recorded attempt of the owner, or its message is a version's message (signed, never recorded); another owner's attempt: theirs.
//
// The reservation is the owner's allocation (A, V): "abandoned", a landed value (the allocator treats A's stored V as one a node may still show).

var _ chain.AbandonProver = (*Adapter)(nil)

// AbandonMaxSignatures bounds the walk over A's history (pages of 1000).
const AbandonMaxSignatures = 5000

// abandonWindow is AbandonMaxSignatures; a test lowers it to reach the bound without 5000 transactions.
var abandonWindow = AbandonMaxSignatures

type solAlloc struct {
	id      int64
	address string
	value   string
}

func (a *Adapter) abandonAlloc(ctx context.Context, q chain.Querier, kind, id string) (solAlloc, error) {
	var r solAlloc
	err := q.QueryRow(ctx, `SELECT id, address, nonce_value FROM sol_nonce_allocations WHERE chain=$1 AND owner_kind=$2 AND owner_id=$3 AND status IN ('allocated','broadcast')
		ORDER BY id DESC LIMIT 1`, a.cfg.Chain, kind, id).Scan(&r.id, &r.address, &r.value)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, fmt.Errorf("%w: %s %s holds no open nonce account", chain.ErrAbandonRefused, kind, id)
	}
	return r, err
}

func solUnavailable(what string, err error) error {
	return fmt.Errorf("%w: %s: %v", chain.ErrNodeUnavailable, what, err)
}

// advances says whether the instruction advances (or, with withdraw, withdraws from) the nonce account.
func advances(ix Instruction, account string, withdraw bool) bool {
	if ix.Program != "system" || len(ix.Parsed) == 0 {
		return false
	}
	var p struct {
		Type string `json:"type"`
		Info struct {
			NonceAccount string `json:"nonceAccount"`
		} `json:"info"`
	}
	if json.Unmarshal(ix.Parsed, &p) != nil || p.Info.NonceAccount != account {
		return false
	}
	return p.Type == "advanceNonce" || (withdraw && p.Type == "withdrawFromNonce")
}

// durableOn says whether the transaction is a durable-nonce transaction on (account, value): blockhash = value, first instruction advances account.
func durableOn(t *Transaction, account, value string) bool {
	m := t.Transaction.Message
	return m.RecentBlockhash == value && len(m.Instructions) > 0 && advances(m.Instructions[0], account, false)
}

// moves says whether a successful transaction advanced or withdrew from the account, top level or inner.
func moves(t *Transaction, account string) bool {
	if t.Meta == nil || (len(t.Meta.Err) > 0 && string(t.Meta.Err) != "null") {
		return false
	}
	for _, ix := range t.Transaction.Message.Instructions {
		if advances(ix, account, true) {
			return true
		}
	}
	for _, in := range t.Meta.InnerInstructions {
		for _, ix := range in.Instructions {
			if advances(ix, account, true) {
				return true
			}
		}
	}
	return false
}

// findDurable walks the account's history at the commitment for a durable-nonce transaction on value; it also returns what moved the account otherwise.
func (a *Adapter) findDurable(ctx context.Context, account, value, c string) (sig string, tx *Transaction, movers []string, exhausted bool, err error) {
	before := ""
	for seen := 0; seen < abandonWindow; {
		page, err := a.rpc.Signatures(ctx, account, c, before, min(1000, abandonWindow-seen))
		if err != nil {
			return "", nil, nil, false, solUnavailable("signatures of "+account, err)
		}
		if len(page) == 0 {
			return "", nil, movers, true, nil
		}
		for _, s := range page {
			if seen >= abandonWindow {
				break
			}
			seen++
			t, err := a.rpc.getTransactionAt(ctx, s.Signature, c)
			if err != nil {
				return "", nil, nil, false, solUnavailable("transaction "+s.Signature, err)
			}
			if t == nil {
				return "", nil, nil, false, solUnavailable("transaction "+s.Signature, errors.New("the node does not have it"))
			}
			if durableOn(t, account, value) {
				return s.Signature, t, movers, false, nil
			}
			if moves(t, account) {
				movers = append(movers, s.Signature)
			}
		}
		before = page[len(page)-1].Signature
	}
	return "", nil, movers, false, nil
}

// getTransactionAt is GetTransaction at a commitment.
func (r *RPC) getTransactionAt(ctx context.Context, sig, c string) (*Transaction, error) {
	var tx *Transaction
	err := r.Call(ctx, &tx, "getTransaction", sig, map[string]any{"encoding": "jsonParsed", "commitment": c, "maxSupportedTransactionVersion": 0})
	return tx, err
}

// rawMessage is the message bytes of a finalized transaction.
func (r *RPC) rawMessage(ctx context.Context, sig string) ([]byte, error) {
	var out *struct {
		Transaction []string `json:"transaction"`
	}
	if err := r.Call(ctx, &out, "getTransaction", sig, map[string]any{"encoding": "base64", "commitment": Finalized, "maxSupportedTransactionVersion": 0}); err != nil {
		return nil, err
	}
	if out == nil || len(out.Transaction) == 0 {
		return nil, errors.New("the node does not have it")
	}
	raw, err := base64.StdEncoding.DecodeString(out.Transaction[0])
	if err != nil || len(raw) == 0 {
		return nil, fmt.Errorf("transaction %s: %v", sig, err)
	}
	n, k := int(raw[0]), 1 // compact-u16 signature count (a transaction has fewer than 128)
	if n >= 0x80 || len(raw) < k+64*n {
		return nil, fmt.Errorf("transaction %s: bad signature count", sig)
	}
	return raw[k+64*n:], nil
}

// blockOf is the blockhash of a finalized slot.
func (r *RPC) blockOf(ctx context.Context, slot uint64) (string, error) {
	var b *struct {
		Blockhash string `json:"blockhash"`
	}
	if err := r.Call(ctx, &b, "getBlock", slot, map[string]any{"commitment": Finalized, "transactionDetails": "none", "rewards": false, "maxSupportedTransactionVersion": 0}); err != nil {
		return "", err
	}
	if b == nil {
		return "", errors.New("no block")
	}
	return b.Blockhash, nil
}

// oursLanded: an attempt of the owner that landed (even failed) settles the owner as it, never by abandon.
func (a *Adapter) oursLanded(ctx context.Context, kind, id string) error {
	rows, err := a.pool.Query(ctx, `SELECT t.signature FROM sol_tx_attempts t JOIN sol_nonce_allocations al ON al.id=t.allocation_id
		WHERE al.chain=$1 AND al.owner_kind=$2 AND al.owner_id=$3 ORDER BY t.created_at`, a.cfg.Chain, kind, id)
	if err != nil {
		return err
	}
	sigs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, s := range sigs {
		t, err := a.rpc.getTransactionAt(ctx, s, Finalized)
		if err != nil {
			return solUnavailable("transaction "+s, err)
		}
		if t != nil {
			return &chain.AbandonOursError{TxID: s, Version: "a recorded attempt of " + kind + " " + id}
		}
	}
	return nil
}

// whoseSol: S is the owner's (its message is a version's), another owner's recorded attempt, or nobody's.
func (a *Adapter) whoseSol(ctx context.Context, q chain.AbandonQuery, sig string) (string, error) {
	var kind, id string
	err := a.pool.QueryRow(ctx, `SELECT al.owner_kind, al.owner_id FROM sol_tx_attempts t JOIN sol_nonce_allocations al ON al.id=t.allocation_id WHERE t.chain=$1 AND t.signature=$2`,
		a.cfg.Chain, sig).Scan(&kind, &id)
	switch {
	case err == nil && kind == q.OwnerKind && id == q.OwnerID:
		return "", &chain.AbandonOursError{TxID: sig, Version: "a recorded attempt"}
	case err == nil:
		return "sol_attempts:" + kind + ":" + id, nil
	case !errors.Is(err, pgx.ErrNoRows):
		return "", err
	}
	msg, err := a.rpc.rawMessage(ctx, sig)
	if err != nil {
		return "", solUnavailable("message of "+sig, err)
	}
	for _, v := range q.Versions {
		for _, pl := range v.Payloads {
			if p, err := parsePayload(pl); err == nil && bytes.Equal(p.Message, msg) {
				return "", &chain.AbandonOursError{TxID: sig, Version: v.ID}
			}
		}
	}
	return "", nil
}

func (a *Adapter) ProveAbandon(ctx context.Context, q chain.AbandonQuery) (chain.AbandonEvidence, error) {
	al, err := a.abandonAlloc(ctx, a.pool, q.OwnerKind, q.OwnerID)
	if err != nil {
		return chain.AbandonEvidence{}, err
	}
	if err := a.oursLanded(ctx, q.OwnerKind, q.OwnerID); err != nil {
		return chain.AbandonEvidence{}, err
	}
	fin, err := a.rpc.GetNonce(ctx, al.address, Finalized)
	if err != nil {
		return chain.AbandonEvidence{}, solUnavailable("nonce account "+al.address, err)
	}
	if Address(fin.Value) == al.value {
		conf, err := a.rpc.GetNonce(ctx, al.address, Confirmed)
		if err != nil {
			return chain.AbandonEvidence{}, solUnavailable("nonce account "+al.address, err)
		}
		if Address(conf.Value) == al.value {
			return chain.AbandonEvidence{}, fmt.Errorf("%w: nonce account %s still stores the value %s", chain.ErrAbandonCancel, al.address, al.value)
		}
		return chain.AbandonEvidence{}, fmt.Errorf("%w: the value of %s moved at confirmed, not yet at finalized", chain.ErrAbandonWait, al.address)
	}
	sig, t, movers, exhausted, err := a.findDurable(ctx, al.address, al.value, Finalized)
	if err != nil {
		return chain.AbandonEvidence{}, err
	}
	if sig == "" {
		if !exhausted {
			return chain.AbandonEvidence{}, fmt.Errorf("%w: no durable-nonce transaction on %s within the last %d transactions of %s; an older one is not looked up", chain.ErrAbandonRefused, al.value, abandonWindow, al.address)
		}
		var first uint64
		if err := a.rpc.Call(ctx, &first, "getFirstAvailableBlock"); err != nil {
			return chain.AbandonEvidence{}, solUnavailable("first available block", err)
		}
		if first > 0 {
			return chain.AbandonEvidence{}, fmt.Errorf("%w: the node's history of %s starts at slot %d and may be truncated", chain.ErrNodeUnavailable, al.address, first)
		}
		if len(movers) > 0 {
			return chain.AbandonEvidence{}, &chain.AbandonUnprovableError{Account: al.address, Value: al.value, Movers: movers}
		}
		return chain.AbandonEvidence{}, fmt.Errorf("%w: the value %s of %s is gone with no durable-nonce transaction on it", chain.ErrAbandonRefused, al.value, al.address)
	}
	if q.Spender != "" && q.Spender != sig {
		return chain.AbandonEvidence{}, fmt.Errorf("%w: the hint %s is not the durable-nonce transaction on %s (%s is)", chain.ErrAbandonRefused, q.Spender, al.value, sig)
	}
	job, err := a.whoseSol(ctx, q, sig)
	if err != nil {
		return chain.AbandonEvidence{}, err
	}
	bh, err := a.rpc.blockOf(ctx, t.Slot)
	if err != nil {
		return chain.AbandonEvidence{}, solUnavailable(fmt.Sprintf("block %d", t.Slot), err)
	}
	return chain.AbandonEvidence{Spender: sig, Block: bh, Height: t.Slot, Consumed: al.address + ":" + al.value, SpenderJob: job}, nil
}

func (a *Adapter) RecheckAbandon(ctx context.Context, q chain.AbandonQuery, e chain.AbandonEvidence) error {
	al, err := a.abandonAlloc(ctx, a.pool, q.OwnerKind, q.OwnerID)
	if err != nil {
		return err
	}
	if al.address+":"+al.value != e.Consumed {
		return fmt.Errorf("%w: the owner's nonce is now %s:%s, the proof names %s", chain.ErrAbandonRefused, al.address, al.value, e.Consumed)
	}
	if err := a.oursLanded(ctx, q.OwnerKind, q.OwnerID); err != nil {
		return err
	}
	t, err := a.rpc.getTransactionAt(ctx, e.Spender, Finalized)
	if err != nil {
		return solUnavailable("transaction "+e.Spender, err)
	}
	if t == nil || t.Slot != e.Height || !durableOn(t, al.address, al.value) {
		return fmt.Errorf("%w: %s is no longer the finalized durable-nonce transaction on %s at slot %d", chain.ErrAbandonRefused, e.Spender, al.value, e.Height)
	}
	bh, err := a.rpc.blockOf(ctx, t.Slot)
	if err != nil {
		return solUnavailable(fmt.Sprintf("block %d", t.Slot), err)
	}
	if bh != e.Block {
		return fmt.Errorf("%w: slot %d is now block %s, not %s", chain.ErrAbandonRefused, t.Slot, bh, e.Block)
	}
	job, err := a.whoseSol(ctx, q, e.Spender)
	if err != nil {
		return err
	}
	if (job == "") != (e.SpenderJob == "") {
		return fmt.Errorf("%w: whose transaction S is changed since the proof", chain.ErrAbandonRefused)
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

// ApplyAbandonReservation marks the owner's allocation abandoned, in the release's transaction.
func (a *Adapter) ApplyAbandonReservation(ctx context.Context, tx pgx.Tx, q chain.AbandonQuery, e chain.AbandonEvidence, p chain.AbandonPlan, changeID string) error {
	addr, value, ok := strings.Cut(e.Consumed, ":")
	if !ok {
		return fmt.Errorf("sol: abandon: %q is not account:value", e.Consumed)
	}
	tag, err := tx.Exec(ctx, `UPDATE sol_nonce_allocations SET status='abandoned', updated_at=now()
		WHERE chain=$1 AND address=$2 AND nonce_value=$3 AND owner_kind=$4 AND owner_id=$5 AND status IN ('allocated','broadcast')`, a.cfg.Chain, addr, value, q.OwnerKind, q.OwnerID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("sol: abandon (change %s): %s %s does not hold %s", changeID, q.OwnerKind, q.OwnerID, e.Consumed)
	}
	return nil
}
