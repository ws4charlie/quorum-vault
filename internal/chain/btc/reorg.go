package btc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// nodeReadTimeout bounds the node reads made before a database transaction opens (PrepareSettle, Reconfirm): a slow node fails the step, which
// is retried, instead of holding it.
const nodeReadTimeout = 15 * time.Second

// PrepareSettle reads the block of the settled transaction, and of a CPFP child of it that confirmed at the spend depth, before the settlement's
// database transaction opens.
func (a *Adapter) PrepareSettle(ctx context.Context, _, _, txid string) (chain.SettleFacts, error) {
	ctx, cancel := context.WithTimeout(ctx, nodeReadTimeout)
	defer cancel()
	f := chain.SettleFacts{Blocks: map[string]chain.BlockRef{}}
	b, err := a.blockRef(ctx, txid)
	if err != nil {
		return f, err
	}
	f.Blocks[txid] = b
	child, err := a.confirmedChild(ctx, a.pool, txid)
	if err != nil {
		return f, err
	}
	if child != nil {
		cb, err := a.blockRef(ctx, child.txid)
		if err != nil {
			return f, err
		}
		f.Blocks[child.txid] = cb
		f.Child = child.txid
	}
	return f, nil
}

// blockRef is the block of the main chain the transaction is in, by height and hash. A transaction in no block has the tip's height and no hash
// (Settle is only called for a confirmed one, so that is a race with a reorg; the rollback treats a settle without a hash by its height).
func (a *Adapter) blockRef(ctx context.Context, txid string) (chain.BlockRef, error) {
	var t struct {
		Confirmations int64  `json:"confirmations"`
		BlockHash     string `json:"blockhash"`
	}
	err := a.rpc.Call(ctx, &t, "getrawtransaction", txid, true)
	var re *RPCError
	if err != nil && !(errors.As(err, &re) && re.Code == -5) {
		return chain.BlockRef{}, err
	}
	if err == nil && t.Confirmations >= 1 && t.BlockHash != "" {
		var h struct {
			Height        int64 `json:"height"`
			Confirmations int64 `json:"confirmations"`
		}
		if err := a.rpc.Call(ctx, &h, "getblockheader", t.BlockHash, true); err != nil {
			return chain.BlockRef{}, err
		}
		if h.Confirmations < 0 || h.Height < 0 {
			return chain.BlockRef{}, fmt.Errorf("btc: block %s of %s left the main chain while it was read", t.BlockHash, txid)
		}
		return chain.BlockRef{Height: uint64(h.Height), Hash: t.BlockHash}, nil
	}
	tip, err := a.rpc.BlockCount(ctx)
	if err != nil {
		return chain.BlockRef{}, err
	}
	if tip < 0 {
		return chain.BlockRef{}, fmt.Errorf("btc: getblockcount %d", tip)
	}
	return chain.BlockRef{Height: uint64(tip)}, nil
}

// markSettled records, in tx, that the attempt settled in the block f has for it. A first settle sets the block; a repeat keeps it. An attempt a
// rollback re-drove is reconfirmed.
func (a *Adapter) markSettled(ctx context.Context, tx pgx.Tx, txid string, f chain.SettleFacts) error {
	b, ok := f.Blocks[txid]
	if !ok {
		return fmt.Errorf("btc: settle %s: no block was read for it before the settlement (PrepareSettle)", txid)
	}
	_, err := tx.Exec(ctx, `UPDATE btc_attempts SET settled_at = COALESCE(settled_at, now()), settled_height = COALESCE(settled_height, $3),
		settled_block_hash = CASE WHEN settled_height IS NULL THEN NULLIF($4, '') ELSE settled_block_hash END,
		reorg_state = CASE WHEN reorg_state = 'reconfirming' THEN 'reconfirmed' ELSE reorg_state END
		WHERE chain=$1 AND txid=$2`, a.cfg.Chain, txid, int64(b.Height), b.Hash)
	return err
}

// ForkPoint walks scanned_blocks down from the highest, asking the node for its block at each height, to the first that matches.
func (a *Adapter) ForkPoint(ctx context.Context, maxDepth int) (chain.ForkPoint, error) {
	if maxDepth <= 0 {
		return chain.ForkPoint{}, fmt.Errorf("btc: fork point: a cap of %d blocks", maxDepth)
	}
	tip, err := a.rpc.BlockCount(ctx)
	if err != nil {
		return chain.ForkPoint{}, err
	}
	fp := chain.ForkPoint{NodeTip: uint64(max(tip, 0))}
	var top *int64
	if err := a.pool.QueryRow(ctx, `SELECT max(height) FROM scanned_blocks WHERE chain=$1`, a.cfg.Chain).Scan(&top); err != nil {
		return fp, err
	}
	if top == nil { // nothing scanned: nothing was credited from a block, and the cursor stays where it is
		var next int64
		err := a.pool.QueryRow(ctx, `SELECT next_height FROM chain_cursors WHERE chain=$1`, a.cfg.Chain).Scan(&next)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fp, err
		}
		fp.Fork = uint64(max(next-1, 0))
		fp.Top = fp.Fork
		return fp, nil
	}
	fp.Scanned, fp.Top = true, uint64(*top)
	rows, err := a.pool.Query(ctx, `SELECT height, hash FROM scanned_blocks WHERE chain=$1 AND height >= $2 ORDER BY height DESC`, a.cfg.Chain, *top-int64(maxDepth))
	if err != nil {
		return fp, err
	}
	type blk struct {
		h    int64
		hash string
	}
	var blks []blk
	for rows.Next() {
		var b blk
		if err := rows.Scan(&b.h, &b.hash); err != nil {
			rows.Close()
			return fp, err
		}
		blks = append(blks, b)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fp, err
	}
	for i, b := range blks {
		if i > 0 && b.h != blks[i-1].h-1 {
			break // a gap: the scan history does not go on down from here
		}
		if b.h > tip {
			continue // the node has no block this high any more
		}
		now, err := a.rpc.BlockHash(ctx, uint64(b.h))
		if err != nil {
			return fp, err
		}
		if now == b.hash {
			fp.Fork, fp.Hash = uint64(b.h), b.hash
			return fp, nil
		}
	}
	return fp, fmt.Errorf("%w: no block of the %d scanned below height %d matches the node (cap %d)", chain.ErrForkTooDeep, len(blks), fp.Top, maxDepth)
}

// ReorgSettles lists the settled attempts above the fork whose block the node no longer has, highest first (a spender before what it spent).
func (a *Adapter) ReorgSettles(ctx context.Context, fork uint64) ([]chain.ReorgSettle, error) {
	rows, err := a.pool.Query(ctx, `SELECT owner_kind, owner_id, txid, settled_height, COALESCE(settled_block_hash, '') FROM btc_attempts
		WHERE chain=$1 AND settled_at IS NOT NULL AND settled_height > $2 ORDER BY settled_height DESC, created_at DESC, txid`, a.cfg.Chain, int64(fork))
	if err != nil {
		return nil, err
	}
	var all []chain.ReorgSettle
	for rows.Next() {
		var s chain.ReorgSettle
		var h int64
		if err := rows.Scan(&s.OwnerKind, &s.OwnerID, &s.TxID, &h, &s.Hash); err != nil {
			rows.Close()
			return nil, err
		}
		s.Height = uint64(h)
		all = append(all, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	tip, err := a.rpc.BlockCount(ctx)
	if err != nil {
		return nil, err
	}
	var out []chain.ReorgSettle
	for _, s := range all {
		if s.Hash == "" {
			s.HeightFallback = true
		} else if int64(s.Height) <= tip {
			now, err := a.rpc.BlockHash(ctx, s.Height)
			if err != nil {
				return nil, err
			}
			if now == s.Hash {
				continue // its block is in the chain
			}
		}
		b, err := a.blockRef(ctx, s.TxID)
		if err != nil {
			return nil, err
		}
		if b.Hash != "" {
			if s.HeightFallback && b.Height == s.Height {
				continue // settled before hashes were recorded, and the node has it at the recorded height: nothing to do
			}
			s.Now = &b
		}
		out = append(out, s)
	}
	return out, nil
}

// RollbackSettles undoes each orphaned settle in tx (see chain.ReorgRoller). settles come from ReorgSettles: highest first, so a spender of our own
// change is undone before the settle that made the change, and the change it held is kept for it.
func (a *Adapter) RollbackSettles(ctx context.Context, tx pgx.Tx, rollbackID string, settles []chain.ReorgSettle) ([]chain.SettleRollback, error) {
	reDriven := map[string]bool{}
	for _, s := range settles {
		if s.Now == nil {
			reDriven[s.OwnerKind+"/"+s.OwnerID] = true
		}
	}
	var out []chain.SettleRollback
	for _, s := range settles {
		r := chain.SettleRollback{ReorgSettle: s}
		if s.Now != nil { // mined again in the new chain: the books stand, the block moves
			if _, err := tx.Exec(ctx, `UPDATE btc_attempts SET settled_height=$3, settled_block_hash=$4 WHERE chain=$1 AND txid=$2 AND settled_at IS NOT NULL`,
				a.cfg.Chain, s.TxID, int64(s.Now.Height), s.Now.Hash); err != nil {
				return nil, err
			}
			r.Action = "moved"
			out = append(out, r)
			continue
		}
		r.Action = "rolled_back"
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT payload FROM btc_attempts WHERE chain=$1 AND txid=$2 FOR UPDATE`, a.cfg.Chain, s.TxID).Scan(&raw); err != nil {
			return nil, fmt.Errorf("btc: rollback %s: %w", s.TxID, err)
		}
		p, err := DecodePayload(raw)
		if err != nil {
			return nil, err
		}
		// Its outputs, as Settle recorded them.
		rows, err := tx.Query(ctx, `SELECT vout FROM btc_utxos WHERE chain=$1 AND txid=$2 ORDER BY vout`, a.cfg.Chain, s.TxID)
		if err != nil {
			return nil, err
		}
		var vouts []uint32
		for rows.Next() {
			var v int32
			if err := rows.Scan(&v); err != nil {
				rows.Close()
				return nil, err
			}
			vouts = append(vouts, uint32(v))
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		for _, v := range vouts {
			op := fmt.Sprintf("%s:%d", s.TxID, v)
			act, holder, rec, err := a.dropOutput(ctx, tx, s.TxID, v, rollbackID, reDriven)
			if err != nil {
				return nil, err
			}
			switch act {
			case chain.DropRemoved:
				r.OutputsRemoved = append(r.OutputsRemoved, op)
			case chain.DropKept:
				r.OutputsKept = append(r.OutputsKept, op+" ("+holder+")")
			case chain.DropFlagged:
				r.OutputsFlagged = append(r.OutputsFlagged, op+" ("+holder+")")
			}
			r.RecordsClosed = append(r.RecordsClosed, rec...)
		}
		// Its inputs go back to the owner, reserved: the transaction is sent again and spends them again.
		for _, in := range p.Inputs {
			op := fmt.Sprintf("%s:%d", in.TxID, in.Vout)
			var st, ok, oid string
			err := tx.QueryRow(ctx, `SELECT status, COALESCE(owner_kind, ''), COALESCE(owner_id, '') FROM btc_utxos WHERE chain=$1 AND txid=$2 AND vout=$3 FOR UPDATE`,
				a.cfg.Chain, in.TxID, in.Vout).Scan(&st, &ok, &oid)
			if errors.Is(err, pgx.ErrNoRows) {
				continue // never a row: the change a CPFP child spent (its parent did not record it), or an output that came from outside
			}
			if err != nil {
				return nil, err
			}
			switch {
			case ok == s.OwnerKind && oid == s.OwnerID && (st == "spent" || st == "reserved"):
				if _, err := tx.Exec(ctx, `UPDATE btc_utxos SET status='reserved', updated_at=now() WHERE chain=$1 AND txid=$2 AND vout=$3`, a.cfg.Chain, in.TxID, in.Vout); err != nil {
					return nil, err
				}
				r.InputsReserved = append(r.InputsReserved, op)
			default:
				r.InputsFlagged = append(r.InputsFlagged, fmt.Sprintf("%s (%s %s/%s)", op, st, ok, oid))
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE btc_attempts SET settled_at=NULL, settled_height=NULL, settled_block_hash=NULL, reorg_state='reconfirming',
			reorged_at=now(), reorg_rollback=$3, last_sent_at=NULL WHERE chain=$1 AND txid=$2`, a.cfg.Chain, s.TxID, rollbackID); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// DropOutput: see chain.ReorgRoller.
func (a *Adapter) DropOutput(ctx context.Context, tx pgx.Tx, txid string, vout uint32, rollbackID string, reDriven map[string]bool) (string, string, error) {
	act, holder, _, err := a.dropOutput(ctx, tx, txid, vout, rollbackID, reDriven)
	return act, holder, err
}

// dropOutput also returns the diff records it closed.
func (a *Adapter) dropOutput(ctx context.Context, tx pgx.Tx, txid string, vout uint32, rollbackID string, reDriven map[string]bool) (string, string, []string, error) {
	var st, ok, oid string
	err := tx.QueryRow(ctx, `SELECT status, COALESCE(owner_kind, ''), COALESCE(owner_id, '') FROM btc_utxos WHERE chain=$1 AND txid=$2 AND vout=$3 FOR UPDATE`,
		a.cfg.Chain, txid, int64(vout)).Scan(&st, &ok, &oid)
	if errors.Is(err, pgx.ErrNoRows) {
		return chain.DropMissing, "", nil, nil
	}
	if err != nil {
		return "", "", nil, err
	}
	holder := st
	if ok != "" {
		holder += " " + ok + "/" + oid
	}
	switch st {
	case "available", StatusQuarantined:
	default:
		if reDriven[ok+"/"+oid] {
			return chain.DropKept, holder, nil, nil
		}
		return chain.DropFlagged, holder, nil, nil
	}
	if _, err := tx.Exec(ctx, `DELETE FROM btc_utxos WHERE chain=$1 AND txid=$2 AND vout=$3`, a.cfg.Chain, txid, int64(vout)); err != nil {
		return "", "", nil, err
	}
	rows, err := tx.Query(ctx, `UPDATE btc_books_chain_diffs SET status='resolved', resolution='rolled_back', resolved_by=$4, resolved_at=now(),
		reason='its output came from a block the chain no longer has (reorg rollback)' WHERE chain=$1 AND outpoint=$2 || ':' || $3 AND status IN ('observed','quarantined') RETURNING id`,
		a.cfg.Chain, txid, fmt.Sprint(vout), "reorg rollback "+rollbackID)
	if err != nil {
		return "", "", nil, err
	}
	var recs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return "", "", nil, err
		}
		recs = append(recs, id)
	}
	rows.Close()
	return chain.DropRemoved, holder, recs, rows.Err()
}

// FundingsAbove lists funding outputs (paid from outside to a hot or cold address, not a deposit) recorded from blocks above the fork.
func (a *Adapter) FundingsAbove(ctx context.Context, tx pgx.Tx, fork uint64) ([]chain.FundingRef, error) {
	rows, err := tx.Query(ctx, `SELECT txid, vout, value, cold, block_height FROM btc_utxos WHERE chain=$1 AND block_height > $2 AND NOT deposit ORDER BY block_height DESC, txid, vout`,
		a.cfg.Chain, int64(fork))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []chain.FundingRef
	for rows.Next() {
		var f chain.FundingRef
		var v int32
		var h int64
		if err := rows.Scan(&f.TxID, &v, &f.Value, &f.Cold, &h); err != nil {
			return nil, err
		}
		f.Vout, f.Height = uint32(v), uint64(h)
		out = append(out, f)
	}
	return out, rows.Err()
}

// Reconfirming lists the attempts a rollback marked re-confirming, oldest first (a parent before the CPFP child that spends its change).
func (a *Adapter) Reconfirming(ctx context.Context) ([]chain.ReorgAttempt, error) {
	rows, err := a.pool.Query(ctx, `SELECT owner_kind, owner_id, txid FROM btc_attempts WHERE chain=$1 AND reorg_state='reconfirming' ORDER BY created_at, txid`, a.cfg.Chain)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []chain.ReorgAttempt
	for rows.Next() {
		var r chain.ReorgAttempt
		if err := rows.Scan(&r.OwnerKind, &r.OwnerID, &r.TxID); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Reconfirm: see chain.ReorgRoller. A transaction the node does not know is sent again from its stored raw form, at most every resendEvery. When the
// node refuses it, each input is looked up (the mempool included): one the chain no longer has, that no re-confirming attempt of ours makes, was spent
// by another transaction in the new chain (or never came back): double spent.
func (a *Adapter) Reconfirm(ctx context.Context, r chain.ReorgAttempt) (chain.ReconfirmState, string, error) {
	ctx, cancel := context.WithTimeout(ctx, nodeReadTimeout)
	defer cancel()
	n, err := a.confirmations(ctx, r.TxID)
	if err != nil {
		return "", "", err
	}
	if n >= int64(a.cfg.SpendConfirmations) {
		return chain.ReconfirmConfirmed, fmt.Sprintf("%d confirmations", n), nil
	}
	if n >= 0 {
		return chain.ReconfirmPending, fmt.Sprintf("%d confirmations", n), nil
	}
	var raw, payload []byte
	var sent *time.Time
	if err := a.pool.QueryRow(ctx, `SELECT raw, payload, last_sent_at FROM btc_attempts WHERE chain=$1 AND txid=$2`, a.cfg.Chain, r.TxID).Scan(&raw, &payload, &sent); err != nil {
		return "", "", err
	}
	if len(raw) == 0 {
		return chain.ReconfirmPending, "no stored raw transaction to send again", nil
	}
	if sent != nil && time.Since(*sent) < resendEvery {
		return chain.ReconfirmPending, "sent again recently", nil
	}
	_, serr := a.send(ctx, r.TxID, raw)
	if _, err := a.pool.Exec(ctx, `UPDATE btc_attempts SET last_sent_at = now() WHERE chain=$1 AND txid=$2`, a.cfg.Chain, r.TxID); err != nil {
		return "", "", err
	}
	if serr == nil {
		return chain.ReconfirmPending, "sent again", nil
	}
	if !errors.Is(serr, chain.ErrInputsSpent) {
		return chain.ReconfirmPending, "the node refused it: " + serr.Error(), nil
	}
	p, err := DecodePayload(payload)
	if err != nil {
		return "", "", err
	}
	var gone []string
	for _, in := range p.Inputs {
		var o json.RawMessage
		if err := a.rpc.Call(ctx, &o, "gettxout", in.TxID, in.Vout, true); err != nil {
			return "", "", err
		}
		if len(o) != 0 && string(o) != "null" {
			continue
		}
		var ours int
		if err := a.pool.QueryRow(ctx, `SELECT count(*) FROM btc_attempts WHERE chain=$1 AND txid=$2 AND reorg_state='reconfirming'`, a.cfg.Chain, in.TxID).Scan(&ours); err != nil {
			return "", "", err
		}
		if ours > 0 {
			continue // its parent is ours and is re-confirming too: it comes back first
		}
		gone = append(gone, fmt.Sprintf("%s:%d", in.TxID, in.Vout))
	}
	if len(gone) == 0 {
		return chain.ReconfirmPending, "the node refused it: " + serr.Error(), nil
	}
	return chain.ReconfirmDoubleSpent, "inputs spent by another transaction in the new chain, or gone: " + strings.Join(gone, ", "), nil
}

// MarkDoubleSpent: see chain.ReorgRoller.
func (a *Adapter) MarkDoubleSpent(ctx context.Context, tx pgx.Tx, r chain.ReorgAttempt) error {
	_, err := tx.Exec(ctx, `UPDATE btc_attempts SET reorg_state='double_spent' WHERE chain=$1 AND txid=$2 AND reorg_state='reconfirming'`, a.cfg.Chain, r.TxID)
	return err
}

var _ chain.ReorgRoller = (*Adapter)(nil)
