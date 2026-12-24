package btc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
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
	var info struct {
		Blocks  int64  `json:"blocks"`
		Headers int64  `json:"headers"`
		IBD     bool   `json:"initialblockdownload"`
		Work    string `json:"chainwork"`
	}
	if err := a.rpc.Call(ctx, &info, "getblockchaininfo"); err != nil {
		return chain.ForkPoint{}, err
	}
	if info.IBD || info.Headers > info.Blocks {
		return chain.ForkPoint{}, fmt.Errorf("%w: initial block download %v, %d headers, %d blocks: wait until it has synced", chain.ErrNodeNotReady, info.IBD, info.Headers, info.Blocks)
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
	if tip < *top {
		// A real reorganization replaces blocks with a chain of more work, which is nearly always at least as long; a node below what the scanner read
		// was restored from an old snapshot or is resyncing, and would make every credit above its tip look orphaned. A shorter chain is accepted only
		// when the node knows the block the scanner read last and its own chain has more work than that block's.
		if err := a.moreWorkThan(ctx, *top, info.Work); err != nil {
			return fp, fmt.Errorf("%w: its tip %d is below block %d, which the scanner read, and %v: fix the node (docs/runbooks/btc-deep-reorg.md)", chain.ErrNodeNotReady, tip, *top, err)
		}
	}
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
			continue // a shorter chain with more work (moreWorkThan): the node has no block this high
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

// moreWorkThan says (nil) whether the node's chain (work, from getblockchaininfo) has more work than the scanned block at height h had: the node must
// know that block's header.
func (a *Adapter) moreWorkThan(ctx context.Context, h int64, work string) error {
	var hash string
	if err := a.pool.QueryRow(ctx, `SELECT hash FROM scanned_blocks WHERE chain=$1 AND height=$2`, a.cfg.Chain, h).Scan(&hash); err != nil {
		return err
	}
	var hdr struct {
		Work string `json:"chainwork"`
	}
	if err := a.rpc.Call(ctx, &hdr, "getblockheader", hash, true); err != nil {
		return fmt.Errorf("the node does not know block %s: %w", hash, err)
	}
	old, ok1 := new(big.Int).SetString(hdr.Work, 16)
	now, ok2 := new(big.Int).SetString(work, 16)
	if !ok1 || !ok2 {
		return fmt.Errorf("chainwork %q / %q does not parse", hdr.Work, work)
	}
	if now.Cmp(old) <= 0 {
		return fmt.Errorf("its chain has no more work (%s) than block %s had (%s)", work, hash, hdr.Work)
	}
	return nil
}

// ReorgSettles lists the settled attempts whose block the node no longer has, highest first (a spender before what it spent). It looks above
// min(fork, node tip - maxDepth): a settle at the spend depth (2) is orphaned by a reorganization of 3 to 5 blocks too, which the scanner (6 deep)
// never halts on, so the scan's fork alone would not find it.
func (a *Adapter) ReorgSettles(ctx context.Context, fp chain.ForkPoint, maxDepth int) ([]chain.ReorgSettle, error) {
	floor := int64(fp.Fork)
	if w := int64(fp.NodeTip) - int64(max(maxDepth, 0)); w < floor {
		floor = max(w, 0)
	}
	rows, err := a.pool.Query(ctx, `SELECT owner_kind, owner_id, txid, settled_height, COALESCE(settled_block_hash, '') FROM btc_attempts
		WHERE chain=$1 AND settled_at IS NOT NULL AND settled_height > $2 ORDER BY settled_height DESC, created_at DESC, txid`, a.cfg.Chain, floor)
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
	hashAt := map[uint64]string{} // the node's block at a height, read once
	for _, s := range all {
		if s.Hash == "" {
			s.HeightFallback = true
		} else if int64(s.Height) <= tip {
			now, ok := hashAt[s.Height]
			if !ok {
				if now, err = a.rpc.BlockHash(ctx, s.Height); err != nil {
					return nil, err
				}
				hashAt[s.Height] = now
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
	// Every row is locked and checked first: the plan was read before this transaction, and a settle that happened since (or a row settled again in
	// another block) is not what the plan saw. Only the rows still as planned are re-driven.
	payloads := map[string][]byte{}
	skipped := map[string]string{}
	for _, s := range settles {
		var raw []byte
		var settled bool
		var hash string
		var height int64
		if err := tx.QueryRow(ctx, `SELECT payload, settled_at IS NOT NULL, COALESCE(settled_block_hash, ''), COALESCE(settled_height, -1) FROM btc_attempts
			WHERE chain=$1 AND txid=$2 FOR UPDATE`, a.cfg.Chain, s.TxID).Scan(&raw, &settled, &hash, &height); err != nil {
			return nil, fmt.Errorf("btc: rollback %s: %w", s.TxID, err)
		}
		switch {
		case !settled:
			skipped[s.TxID] = "no longer settled"
		case hash != s.Hash || height != int64(s.Height):
			skipped[s.TxID] = fmt.Sprintf("settled in block %d %s now, not in block %d %s as planned", height, hash, s.Height, s.Hash)
		}
		payloads[s.TxID] = raw
	}
	reDriven := map[string]bool{}
	for _, s := range settles {
		if s.Now == nil && skipped[s.TxID] == "" {
			reDriven[s.OwnerKind+"/"+s.OwnerID] = true
		}
	}
	var out []chain.SettleRollback
	for _, s := range settles {
		r := chain.SettleRollback{ReorgSettle: s}
		if why := skipped[s.TxID]; why != "" {
			r.Action, r.Detail = "skipped", why+": dry run again"
			out = append(out, r)
			continue
		}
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
		p, err := DecodePayload(payloads[s.TxID])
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
		if reDriven[ok+"/"+oid] || (ok == ownerKindResend && reDriven["batch/"+oid]) { // a cancel's output held for its batch's members goes with the batch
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

// Reconfirming lists the attempts a rollback marked re-confirming, the least recently looked at first (never looked at: oldest first, a parent before
// the CPFP child that spends its change), so a pass that stops at its cap starves none.
func (a *Adapter) Reconfirming(ctx context.Context) ([]chain.ReorgAttempt, error) {
	rows, err := a.pool.Query(ctx, `SELECT owner_kind, owner_id, txid, COALESCE(reorged_at, now()), reorg_alerted_at IS NOT NULL FROM btc_attempts
		WHERE chain=$1 AND reorg_state='reconfirming' ORDER BY reorg_checked_at NULLS FIRST, created_at, txid`, a.cfg.Chain)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []chain.ReorgAttempt
	for rows.Next() {
		var r chain.ReorgAttempt
		if err := rows.Scan(&r.OwnerKind, &r.OwnerID, &r.TxID, &r.ReorgedAt, &r.Alerted); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Reconfirm: see chain.ReorgRoller. A transaction the node does not know is sent again from its stored raw form, at most every resendEvery. When the
// node refuses it, the owner's other attempts on the same inputs (a fee bump, a cancel) are looked at first: one the new chain mined replaced it.
// Otherwise each input is looked up (the mempool included): one the chain no longer has, that no re-confirming attempt of ours makes, was spent by
// another transaction in the new chain (or never came back): double spent.
func (a *Adapter) Reconfirm(ctx context.Context, r chain.ReorgAttempt) (chain.Reconfirmation, error) {
	ctx, cancel := context.WithTimeout(ctx, nodeReadTimeout)
	defer cancel()
	pending := func(d string) (chain.Reconfirmation, error) {
		return chain.Reconfirmation{State: chain.ReconfirmPending, Detail: d}, nil
	}
	if _, err := a.pool.Exec(ctx, `UPDATE btc_attempts SET reorg_checked_at=now() WHERE chain=$1 AND txid=$2`, a.cfg.Chain, r.TxID); err != nil {
		return chain.Reconfirmation{}, err
	}
	n, err := a.confirmations(ctx, r.TxID)
	if err != nil {
		return chain.Reconfirmation{}, err
	}
	if n >= int64(a.cfg.SpendConfirmations) {
		return chain.Reconfirmation{State: chain.ReconfirmConfirmed, Detail: fmt.Sprintf("%d confirmations", n)}, nil
	}
	if n >= 0 {
		return pending(fmt.Sprintf("%d confirmations", n))
	}
	var raw, payload []byte
	var sent *time.Time
	var fee int64
	var kind string
	if err := a.pool.QueryRow(ctx, `SELECT raw, payload, last_sent_at, fee, kind FROM btc_attempts WHERE chain=$1 AND txid=$2`, a.cfg.Chain, r.TxID).Scan(&raw, &payload, &sent, &fee, &kind); err != nil {
		return chain.Reconfirmation{}, err
	}
	if len(raw) == 0 {
		return pending("no stored raw transaction to send again")
	}
	if sent != nil && time.Since(*sent) < resendEvery {
		return pending("sent again recently")
	}
	_, serr := a.send(ctx, r.TxID, raw)
	if _, err := a.pool.Exec(ctx, `UPDATE btc_attempts SET last_sent_at = now() WHERE chain=$1 AND txid=$2`, a.cfg.Chain, r.TxID); err != nil {
		return chain.Reconfirmation{}, err
	}
	if serr == nil {
		return pending("sent again")
	}
	if !errors.Is(serr, chain.ErrInputsSpent) {
		return pending("the node refused it: " + serr.Error())
	}
	p, err := DecodePayload(payload)
	if err != nil {
		return chain.Reconfirmation{}, err
	}
	// The owner's other attempts that spend one of the same inputs: the new chain may have mined one of them.
	mine := map[string]bool{}
	for _, in := range p.Inputs {
		mine[fmt.Sprintf("%s:%d", in.TxID, in.Vout)] = true
	}
	rows, err := a.pool.Query(ctx, `SELECT txid, kind, fee, payload FROM btc_attempts WHERE chain=$1 AND owner_kind=$2 AND owner_id=$3 AND txid <> $4 ORDER BY created_at DESC, txid`,
		a.cfg.Chain, r.OwnerKind, r.OwnerID, r.TxID)
	if err != nil {
		return chain.Reconfirmation{}, err
	}
	type sib struct {
		txid, kind string
		fee        int64
	}
	var sibs []sib
	for rows.Next() {
		var x sib
		var sp []byte
		if err := rows.Scan(&x.txid, &x.kind, &x.fee, &sp); err != nil {
			rows.Close()
			return chain.Reconfirmation{}, err
		}
		q, err := DecodePayload(sp)
		if err != nil { // one bad row must not block its owner every pass: it cannot be the replacement the node mined if we cannot read it
			slog.Warn("btc reorg: an attempt's payload does not decode; it is not considered as a replacement", "chain", a.cfg.Chain, "tx", x.txid, "err", err)
			continue
		}
		for _, in := range q.Inputs {
			if mine[fmt.Sprintf("%s:%d", in.TxID, in.Vout)] {
				sibs = append(sibs, x)
				break
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return chain.Reconfirmation{}, err
	}
	for _, x := range sibs {
		c, err := a.confirmations(ctx, x.txid)
		if err != nil {
			return chain.Reconfirmation{}, err
		}
		if c >= int64(a.cfg.SpendConfirmations) {
			return chain.Reconfirmation{State: chain.ReconfirmReplaced, Detail: fmt.Sprintf("replaced by own attempt %s (%s), %d confirmations", x.txid, x.kind, c),
				Replacement: x.txid, ReplacementKind: x.kind, FeeDelta: x.fee - fee}, nil
		}
		if c >= 0 {
			return pending(fmt.Sprintf("own attempt %s (%s) on the same inputs has %d confirmations", x.txid, x.kind, c))
		}
	}
	var gone, obsolete []string
	for _, in := range p.Inputs {
		var o json.RawMessage
		if err := a.rpc.Call(ctx, &o, "gettxout", in.TxID, in.Vout, true); err != nil {
			return chain.Reconfirmation{}, err
		}
		if len(o) != 0 && string(o) != "null" {
			continue
		}
		var parent, pkind, pid string
		err := a.pool.QueryRow(ctx, `SELECT COALESCE(reorg_state, ''), owner_kind, owner_id FROM btc_attempts WHERE chain=$1 AND txid=$2`, a.cfg.Chain, in.TxID).Scan(&parent, &pkind, &pid)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return chain.Reconfirmation{}, err
		}
		op := fmt.Sprintf("%s:%d", in.TxID, in.Vout)
		switch {
		case parent == "reconfirming":
			continue // its parent is ours and is re-confirming too: it comes back first
		case parent == "replaced" && kind == "cpfp" && pkind == r.OwnerKind && pid == r.OwnerID:
			// The owner's own CPFP child of a send the new chain replaced (by a bump or a cancel of the same owner): the replacement is what the owner
			// paid with, and the child's only purpose went with its parent. Anything else that spends from a dead transaction of ours (another owner's
			// payment built on its change) is a payment that will not happen: a loss incident, below.
			obsolete = append(obsolete, op+" (replaced)")
			continue
		case parent == "replaced" || parent == "double_spent" || parent == "obsolete":
			gone = append(gone, fmt.Sprintf("%s (spends from our %s %s of %s/%s)", op, parent, in.TxID, pkind, pid))
			continue
		}
		gone = append(gone, op)
	}
	if len(gone) == 0 && len(obsolete) > 0 {
		return chain.Reconfirmation{State: chain.ReconfirmObsolete, Detail: "it spends from a transaction of ours that will never confirm: " + strings.Join(obsolete, ", ")}, nil
	}
	if len(gone) == 0 {
		return pending("the node refused it: " + serr.Error())
	}
	return chain.Reconfirmation{State: chain.ReconfirmDoubleSpent, Detail: "inputs spent by another transaction in the new chain, or gone: " + strings.Join(gone, ", ")}, nil
}

// MarkDoubleSpent: see chain.ReorgRoller.
func (a *Adapter) MarkDoubleSpent(ctx context.Context, tx pgx.Tx, r chain.ReorgAttempt) ([]string, error) {
	tag, err := tx.Exec(ctx, `UPDATE btc_attempts SET reorg_state='double_spent' WHERE chain=$1 AND txid=$2 AND reorg_state='reconfirming'`, a.cfg.Chain, r.TxID)
	if err != nil || tag.RowsAffected() == 0 {
		return nil, err
	}
	return a.holdOutputs(ctx, tx, r.TxID, "reorg_dead_output", fmt.Sprintf("an output of %s, which can no longer confirm (double spent in the new chain): the chain will never have it", r.TxID))
}

// MarkReplaced: see chain.ReorgRoller. The inputs of the replaced attempt that its replacement does not spend go back to the shard when this owner
// still holds them (the replacement is what the owner paid with). Its outputs still in the books, and the output of a cancel replacement, are
// quarantined under a diff record (source reorg): Reconcile keeps them visible, and a person resolves them (restore, or spent).
func (a *Adapter) MarkReplaced(ctx context.Context, tx pgx.Tx, r chain.ReorgAttempt, replacement, replacementKind string) ([]string, error) {
	tag, err := tx.Exec(ctx, `UPDATE btc_attempts SET reorg_state='replaced' WHERE chain=$1 AND txid=$2 AND reorg_state='reconfirming'`, a.cfg.Chain, r.TxID)
	if err != nil || tag.RowsAffected() == 0 {
		return nil, err
	}
	var rp, np []byte
	if err := tx.QueryRow(ctx, `SELECT (SELECT payload FROM btc_attempts WHERE chain=$1 AND txid=$2), (SELECT payload FROM btc_attempts WHERE chain=$1 AND txid=$3)`,
		a.cfg.Chain, r.TxID, replacement).Scan(&rp, &np); err != nil {
		return nil, err
	}
	old, err := DecodePayload(rp)
	if err != nil {
		return nil, err
	}
	repl, err := DecodePayload(np)
	if err != nil {
		return nil, err
	}
	used := map[string]bool{}
	for _, in := range repl.Inputs {
		used[fmt.Sprintf("%s:%d", in.TxID, in.Vout)] = true
	}
	for _, in := range old.Inputs {
		if used[fmt.Sprintf("%s:%d", in.TxID, in.Vout)] {
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE btc_utxos SET status='available', owner_kind=NULL, owner_id=NULL, updated_at=now()
			WHERE chain=$1 AND txid=$2 AND vout=$3 AND status='reserved' AND owner_kind=$4 AND owner_id=$5`, a.cfg.Chain, in.TxID, in.Vout, r.OwnerKind, r.OwnerID); err != nil {
			return nil, err
		}
	}
	held, err := a.holdOutputs(ctx, tx, r.TxID, "reorg_replaced_output", fmt.Sprintf("an output of %s, which %s replaced in the new chain: the chain will never have it", r.TxID, replacement))
	if err != nil {
		return nil, err
	}
	if replacementKind == "cancel" {
		more, err := a.holdOutputs(ctx, tx, replacement, "reorg_cancel_mined", fmt.Sprintf("the output of our cancel %s, which the new chain mined in place of %s/%s's payment %s: a person decides",
			replacement, r.OwnerKind, r.OwnerID, r.TxID))
		if err != nil {
			return nil, err
		}
		held = append(held, more...)
	}
	return held, nil
}

// holdOutputs quarantines, under a diff record of source reorg, the outputs of txid still in the books as available or reserved: a transaction of ours
// that will never confirm (replaced, double spent, obsolete) has outputs the chain will never have, and one kept for a spender of ours must not stay
// reserved for it. It returns the outpoints.
func (a *Adapter) holdOutputs(ctx context.Context, tx pgx.Tx, txid, kind, detail string) ([]string, error) {
	var held []string
	hold := func(txid, kind, detail string) error {
		rows, err := tx.Query(ctx, `SELECT vout, status, COALESCE(owner_kind,'') || '/' || COALESCE(owner_id,'') FROM btc_utxos
			WHERE chain=$1 AND txid=$2 AND status IN ('available', 'reserved') ORDER BY vout FOR UPDATE`, a.cfg.Chain, txid)
		if err != nil {
			return err
		}
		type row struct {
			vout       int
			st, holder string
		}
		var rs []row
		for rows.Next() {
			var x row
			if err := rows.Scan(&x.vout, &x.st, &x.holder); err != nil {
				rows.Close()
				return err
			}
			rs = append(rs, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, x := range rs {
			op := fmt.Sprintf("%s:%d", txid, x.vout)
			id, err := a.openDiff(ctx, tx, op, sighting{kind: kind, source: diffSourceReorg, detail: fmt.Sprintf("%s (was %s %s)", detail, x.st, x.holder)}, true)
			if err != nil {
				return err
			}
			if err := a.quarantineRow(ctx, tx, txid, x.vout, id); err != nil {
				return err
			}
			held = append(held, op)
		}
		return nil
	}
	if err := hold(txid, kind, detail); err != nil {
		return nil, err
	}
	return held, nil
}

// MarkObsolete: see chain.ReorgRoller.
func (a *Adapter) MarkObsolete(ctx context.Context, tx pgx.Tx, r chain.ReorgAttempt) ([]string, error) {
	tag, err := tx.Exec(ctx, `UPDATE btc_attempts SET reorg_state='obsolete' WHERE chain=$1 AND txid=$2 AND reorg_state='reconfirming'`, a.cfg.Chain, r.TxID)
	if err != nil || tag.RowsAffected() == 0 {
		return nil, err
	}
	return a.holdOutputs(ctx, tx, r.TxID, "reorg_dead_output", fmt.Sprintf("an output of %s, a CPFP child of a replaced send: the chain will never have it", r.TxID))
}

// MarkReconfirmAlerted: see chain.ReorgRoller.
func (a *Adapter) MarkReconfirmAlerted(ctx context.Context, r chain.ReorgAttempt) (bool, error) {
	tag, err := a.pool.Exec(ctx, `UPDATE btc_attempts SET reorg_alerted_at=now() WHERE chain=$1 AND txid=$2 AND reorg_alerted_at IS NULL`, a.cfg.Chain, r.TxID)
	return tag.RowsAffected() == 1, err
}

var _ chain.ReorgRoller = (*Adapter)(nil)
