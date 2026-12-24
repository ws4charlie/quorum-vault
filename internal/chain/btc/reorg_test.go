package btc

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// atHeight puts the transaction in the node's block at height h (the fake node knows a transaction by its depth).
func (e *wEnv) atHeight(txid string, h int) {
	e.node.mu.Lock()
	defer e.node.mu.Unlock()
	e.node.txs[txid] = int64(len(e.node.blocks) - h)
}

// forget makes the node not know the transaction (it was in a block the chain no longer has, and is in no mempool).
func (e *wEnv) forget(txid string) {
	e.node.mu.Lock()
	defer e.node.mu.Unlock()
	delete(e.node.txs, txid)
}

// settledTo broadcasts a withdrawal of amount for owner, puts it in a block two below the tip, and settles it as the custody service does.
func (e *wEnv) settledTo(owner string, amount int64) (txid string, h int) {
	e.t.Helper()
	txid, _ = e.broadcastOne(owner, amount)
	for range 3 {
		e.node.mine()
	}
	h = e.node.height() - 1
	e.atHeight(txid, h)
	if err := e.commit(func(tx pgx.Tx) error { return settle(context.Background(), e.a, tx, "withdrawal", owner, txid) }); err != nil {
		e.t.Fatal(err)
	}
	return txid, h
}

func (e *wEnv) attempt(txid string) (state string, settled bool, height int64, hash string) {
	e.t.Helper()
	var st, hs *string
	var hh *int64
	if err := e.a.pool.QueryRow(context.Background(), `SELECT reorg_state, settled_at IS NOT NULL, settled_height, settled_block_hash FROM btc_attempts WHERE txid=$1`, txid).
		Scan(&st, &settled, &hh, &hs); err != nil {
		e.t.Fatal(err)
	}
	if st != nil {
		state = *st
	}
	if hh != nil {
		height = *hh
	}
	if hs != nil {
		hash = *hs
	}
	return state, settled, height, hash
}

func (e *wEnv) row(txid string, vout int) string {
	e.t.Helper()
	var st, ok, oid string
	err := e.a.pool.QueryRow(context.Background(), `SELECT status, COALESCE(owner_kind,''), COALESCE(owner_id,'') FROM btc_utxos WHERE txid=$1 AND vout=$2`, txid, vout).Scan(&st, &ok, &oid)
	if errors.Is(err, pgx.ErrNoRows) {
		return "gone"
	}
	if err != nil {
		e.t.Fatal(err)
	}
	if ok == "" {
		return st
	}
	return st + " " + ok + "/" + oid
}

// Settle records the block of the transaction by height and hash, from what PrepareSettle read before the settlement's transaction opened: with the
// node gone, Settle still runs (it makes no node call while the settlement's row locks are held). Without facts for the transaction it refuses.
func TestSettleRecordsTheBlockHashAndCallsNoNode(t *testing.T) {
	e := newWEnv(t)
	ctx := context.Background()
	e.fund(100_000)
	txid, _ := e.broadcastOne("w1", 40_000)
	for range 4 {
		e.node.mine()
	}
	h := e.node.height() - 2
	e.atHeight(txid, h)
	want := e.node.blocks[h].Hash
	f, err := e.a.PrepareSettle(ctx, "withdrawal", "w1", txid)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.commit(func(tx pgx.Tx) error { return e.a.Settle(ctx, tx, "withdrawal", "w1", txid, chain.SettleFacts{}) }); err == nil {
		t.Fatal("Settle without the block read first")
	}
	e.node.srv.Close() // every node call fails from here
	if err := e.commit(func(tx pgx.Tx) error { return e.a.Settle(ctx, tx, "withdrawal", "w1", txid, f) }); err != nil {
		t.Fatalf("Settle called the node: %v", err)
	}
	if _, settled, gotH, gotHash := e.attempt(txid); !settled || gotH != int64(h) || gotHash != want {
		t.Fatalf("settled %v at %d %q, want %d %q", settled, gotH, gotHash, h, want)
	}
}

// The fork point is the highest scanned block the node still has, walked down from the highest; deeper than the cap is refused. Nothing scanned:
// the cursor's block below.
func TestForkPointWalksDownAndRefusesPastTheCap(t *testing.T) {
	n := newNode(t)
	a, _ := newAdapter(t, n)
	ctx := context.Background()
	if fp, err := a.ForkPoint(ctx, 100); err != nil || fp.Scanned || fp.Fork != 0 {
		t.Fatalf("nothing scanned: %+v %v", fp, err)
	}
	for n.height() < 10 {
		n.mine()
	}
	for h := 1; h <= 10; h++ {
		if _, err := a.pool.Exec(ctx, `INSERT INTO scanned_blocks (chain, height, hash) VALUES ('btc-t',$1,$2)`, h, n.blocks[h].Hash); err != nil {
			t.Fatal(err)
		}
	}
	if fp, err := a.ForkPoint(ctx, 100); err != nil || fp.Fork != 10 || fp.Top != 10 || fp.Hash != n.blocks[10].Hash {
		t.Fatalf("no reorg: %+v %v", fp, err)
	}
	n.rewindTo(6)
	for range 6 {
		n.mine()
	}
	if fp, err := a.ForkPoint(ctx, 100); err != nil || fp.Fork != 6 || fp.Top != 10 || fp.NodeTip != 12 {
		t.Fatalf("a reorg of 4: %+v %v", fp, err)
	}
	if fp, err := a.ForkPoint(ctx, 4); err != nil || fp.Fork != 6 {
		t.Fatalf("at the cap: %+v %v", fp, err)
	}
	if _, err := a.ForkPoint(ctx, 3); !errors.Is(err, chain.ErrForkTooDeep) {
		t.Fatalf("past the cap: %v", err)
	}
	n.rewindTo(0) // a fork below everything scanned
	for range 12 {
		n.mine()
	}
	if _, err := a.ForkPoint(ctx, 100); !errors.Is(err, chain.ErrForkTooDeep) {
		t.Fatalf("below the scan history: %v", err)
	}
}

// Two settles of ours in orphaned blocks, the second spending the first's change: highest first, the spender's outputs leave the books and its input
// (the change) is reserved for it again; the first's change is kept for that spender, and its own input is reserved for it again. Both re-confirm.
// A second look finds nothing. A settle the node has in a block of the new chain only moves; one settled before hashes were recorded is found by height.
func TestRollbackSettlesUndoesOrphanedSettles(t *testing.T) {
	e := newWEnv(t)
	ctx := context.Background()
	fund := e.fund(100_000)
	t1, h1 := e.settledTo("w1", 40_000)
	if got := e.row(t1, 1); got != "available" {
		t.Fatalf("w1 change %s", got)
	}
	t2, _ := e.settledTo("w2", 20_000)
	if got := e.row(t1, 1); got != "spent withdrawal/w2" {
		t.Fatalf("w2 did not spend w1's change: %s", got)
	}
	fork := uint64(h1 - 1)
	e.node.rewindTo(h1 - 1)
	for range 8 {
		e.node.mine()
	}
	e.forget(t1)
	e.forget(t2)
	settles, err := e.a.ReorgSettles(ctx, fork)
	if err != nil || len(settles) != 2 || settles[0].TxID != t2 || settles[1].TxID != t1 || settles[0].Now != nil || settles[0].HeightFallback {
		t.Fatalf("orphaned settles %+v %v", settles, err)
	}
	var res []chain.SettleRollback
	if err := e.commit(func(tx pgx.Tx) (err error) { res, err = e.a.RollbackSettles(ctx, tx, "rb1", settles); return err }); err != nil {
		t.Fatal(err)
	}
	if r := res[0]; r.Action != "rolled_back" || len(r.OutputsRemoved) != 1 || r.InputsReserved[0] != t1+":1" || len(r.OutputsFlagged)+len(r.InputsFlagged) != 0 {
		t.Fatalf("w2: %+v", r)
	}
	if r := res[1]; r.Action != "rolled_back" || len(r.OutputsKept) != 1 || r.InputsReserved[0] != fund+":0" || len(r.OutputsRemoved)+len(r.OutputsFlagged)+len(r.InputsFlagged) != 0 {
		t.Fatalf("w1: %+v", r)
	}
	if e.row(t2, 1) != "gone" || e.row(t1, 1) != "reserved withdrawal/w2" || e.row(fund, 0) != "reserved withdrawal/w1" {
		t.Fatalf("rows: w2 change %s, w1 change %s, funding %s", e.row(t2, 1), e.row(t1, 1), e.row(fund, 0))
	}
	for _, id := range []string{t1, t2} {
		if st, settled, h, hash := e.attempt(id); st != "reconfirming" || settled || h != 0 || hash != "" {
			t.Fatalf("%s: %s %v %d %q", id, st, settled, h, hash)
		}
	}
	if again, err := e.a.ReorgSettles(ctx, fork); err != nil || len(again) != 0 {
		t.Fatalf("a second look: %+v %v", again, err)
	}

	// w1 comes back: the node forgot it, so it is sent again (once per resendEvery); in a block at the spend depth it is confirmed and settles again.
	atts, err := e.a.Reconfirming(ctx)
	if err != nil || len(atts) != 2 || atts[0].TxID != t1 {
		t.Fatalf("re-confirming %+v %v", atts, err)
	}
	sent := len(e.node.sent)
	if st, _, err := e.a.Reconfirm(ctx, atts[0]); err != nil || st != chain.ReconfirmPending || len(e.node.sent) != sent+1 {
		t.Fatalf("forgotten: %s %v, sent %d", st, err, len(e.node.sent)-sent)
	}
	if st, _, err := e.a.Reconfirm(ctx, atts[0]); err != nil || st != chain.ReconfirmPending || len(e.node.sent) != sent+1 {
		t.Fatalf("sent again too soon: %s %v", st, err)
	}
	e.atHeight(t1, e.node.height()-1)
	if st, _, err := e.a.Reconfirm(ctx, atts[0]); err != nil || st != chain.ReconfirmConfirmed {
		t.Fatalf("in a block: %s %v", st, err)
	}
	if err := e.commit(func(tx pgx.Tx) error { return settle(ctx, e.a, tx, "withdrawal", "w1", t1) }); err != nil {
		t.Fatal(err)
	}
	if st, settled, h, _ := e.attempt(t1); st != "reconfirmed" || !settled || h != int64(e.node.height()-1) {
		t.Fatalf("w1 after: %s %v %d", st, settled, h)
	}
	if e.row(fund, 0) != "spent withdrawal/w1" || e.row(t1, 1) != "reserved withdrawal/w2" {
		t.Fatalf("rows after w1 settled again: %s %s", e.row(fund, 0), e.row(t1, 1))
	}

	// Moved: w2 is in a block of the new chain (another hash than the one recorded): only its block changes.
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_attempts SET settled_at=now(), settled_height=$2, settled_block_hash='gone-hash', reorg_state=NULL WHERE txid=$1`, t2, e.node.height()-1); err != nil {
		t.Fatal(err)
	}
	e.atHeight(t2, e.node.height())
	settles, err = e.a.ReorgSettles(ctx, fork)
	if err != nil || len(settles) != 1 || settles[0].Now == nil || settles[0].Now.Height != uint64(e.node.height()) {
		t.Fatalf("moved: %+v %v", settles, err)
	}
	if err := e.commit(func(tx pgx.Tx) (err error) { res, err = e.a.RollbackSettles(ctx, tx, "rb2", settles); return err }); err != nil || res[0].Action != "moved" {
		t.Fatalf("moved: %+v %v", res, err)
	}
	if _, settled, h, hash := e.attempt(t2); !settled || h != int64(e.node.height()) || hash != e.node.blocks[e.node.height()].Hash {
		t.Fatalf("w2 moved to %d %q (%v)", h, hash, settled)
	}

	// A settle recorded before hashes were: found by height alone when the node does not have it there.
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_attempts SET settled_block_hash=NULL WHERE txid=$1`, t2); err != nil {
		t.Fatal(err)
	}
	if s, err := e.a.ReorgSettles(ctx, fork); err != nil || len(s) != 0 {
		t.Fatalf("no hash, still at its height: %+v %v", s, err)
	}
	e.forget(t2)
	if s, err := e.a.ReorgSettles(ctx, fork); err != nil || len(s) != 1 || !s[0].HeightFallback || s[0].Now != nil {
		t.Fatalf("no hash, gone: %+v %v", s, err)
	}
}

// An output from an orphaned block: available or quarantined is removed (its open diff record closed as rolled_back); reserved by an owner the
// rollback re-drives is kept; reserved by anyone else is flagged and left; no row is missing.
func TestDropOutput(t *testing.T) {
	e := newWEnv(t)
	ctx := context.Background()
	free, quar, theirs, redriven := e.fund(1_000), e.fund(2_000), e.fund(3_000), e.fund(4_000)
	if _, err := e.a.pool.Exec(ctx, `INSERT INTO btc_books_chain_diffs (id, chain, outpoint, kind, source, status) VALUES ('bcd-q','btc-t',$1,'row_gone_no_attempt','reconcile','quarantined')`, quar+":0"); err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct{ id, st, ok, oid string }{{quar, "quarantined", "quarantine", "bcd-q"}, {theirs, "reserved", "sweep", "s9"}, {redriven, "spent", "withdrawal", "w1"}} {
		if _, err := e.a.pool.Exec(ctx, `UPDATE btc_utxos SET status=$2, owner_kind=$3, owner_id=$4 WHERE txid=$1`, q.id, q.st, q.ok, q.oid); err != nil {
			t.Fatal(err)
		}
	}
	re := map[string]bool{"withdrawal/w1": true}
	for _, c := range []struct{ id, act string }{{free, chain.DropRemoved}, {quar, chain.DropRemoved}, {theirs, chain.DropFlagged}, {redriven, chain.DropKept}, {"ab" + free[2:], chain.DropMissing}} {
		var act string
		if err := e.commit(func(tx pgx.Tx) (err error) { act, _, err = e.a.DropOutput(ctx, tx, c.id, 0, "rb1", re); return err }); err != nil || act != c.act {
			t.Fatalf("%s: %s %v, want %s", c.id, act, err, c.act)
		}
	}
	if e.row(free, 0) != "gone" || e.row(quar, 0) != "gone" || e.row(theirs, 0) != "reserved sweep/s9" || e.row(redriven, 0) != "spent withdrawal/w1" {
		t.Fatal("rows")
	}
	var st, res, by string
	if err := e.a.pool.QueryRow(ctx, `SELECT status, resolution, resolved_by FROM btc_books_chain_diffs WHERE id='bcd-q'`).Scan(&st, &res, &by); err != nil ||
		st != "resolved" || res != "rolled_back" || by != "reorg rollback rb1" {
		t.Fatalf("record %s %s %s %v", st, res, by, err)
	}
}

// A re-confirming transaction the node refuses because an input is gone, and no re-confirming attempt of ours makes that input: double spent.
// One whose missing input is the change of a re-confirming parent of ours only waits.
func TestReconfirmDoubleSpent(t *testing.T) {
	e := newWEnv(t)
	ctx := context.Background()
	fund := e.fund(100_000)
	t1, _ := e.settledTo("w1", 40_000)
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_attempts SET reorg_state='reconfirming', settled_at=NULL, last_sent_at=NULL WHERE txid=$1`, t1); err != nil {
		t.Fatal(err)
	}
	e.forget(t1)
	e.node.mu.Lock()
	e.node.sendErr = &RPCError{Code: -25, Message: "bad-txns-inputs-missingorspent"}
	e.node.spent[fund+":0"] = true
	e.node.mu.Unlock()
	r := chain.ReorgAttempt{OwnerKind: "withdrawal", OwnerID: "w1", TxID: t1}
	st, detail, err := e.a.Reconfirm(ctx, r)
	if err != nil || st != chain.ReconfirmDoubleSpent || detail == "" {
		t.Fatalf("%s %q %v", st, detail, err)
	}
	if err := e.commit(func(tx pgx.Tx) error { return e.a.MarkDoubleSpent(ctx, tx, r) }); err != nil {
		t.Fatal(err)
	}
	if s, _, _, _ := e.attempt(t1); s != "double_spent" {
		t.Fatalf("state %s", s)
	}
	if atts, err := e.a.Reconfirming(ctx); err != nil || len(atts) != 0 {
		t.Fatalf("still re-confirming: %+v %v", atts, err)
	}
	// The input is the output of a re-confirming attempt of ours: it waits for it.
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_attempts SET reorg_state='reconfirming', last_sent_at=NULL WHERE txid=$1`, t1); err != nil {
		t.Fatal(err)
	}
	if _, err := e.a.pool.Exec(ctx, `INSERT INTO btc_attempts (chain, txid, owner_kind, owner_id, payload, fee, reorg_state) SELECT chain, $2, owner_kind, 'w0', payload, fee, 'reconfirming' FROM btc_attempts WHERE txid=$1`,
		t1, fund); err != nil {
		t.Fatal(err)
	}
	if st, detail, err := e.a.Reconfirm(ctx, r); err != nil || st != chain.ReconfirmPending {
		t.Fatalf("parent ours: %s %q %v", st, detail, err)
	}
	_ = fmt.Sprint
}
