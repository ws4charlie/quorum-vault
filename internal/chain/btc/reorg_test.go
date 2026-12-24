package btc

import (
	"context"
	"errors"
	"fmt"
	"strings"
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

// reorgSettles looks above the fork only (the window below it is tested on its own).
func (e *wEnv) reorgSettles(fork uint64) ([]chain.ReorgSettle, error) {
	return e.a.ReorgSettles(context.Background(), chain.ForkPoint{Fork: fork, NodeTip: fork}, 0)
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
	// A node that cannot show the chain is refused: in initial block download, with headers it has no blocks for, or below what the scanner read.
	n.ibd = true
	if _, err := a.ForkPoint(ctx, 100); !errors.Is(err, chain.ErrNodeNotReady) {
		t.Fatalf("in IBD: %v", err)
	}
	n.ibd, n.moreHeaders = false, 3
	if _, err := a.ForkPoint(ctx, 100); !errors.Is(err, chain.ErrNodeNotReady) {
		t.Fatalf("headers ahead of blocks: %v", err)
	}
	n.moreHeaders = 0
	var top string // the block the scanner read at 10 (of the chain before the reorg at 6)
	if err := a.pool.QueryRow(ctx, `SELECT hash FROM scanned_blocks WHERE chain='btc-t' AND height=10`).Scan(&top); err != nil {
		t.Fatal(err)
	}
	n.rewindTo(8) // a node below block 10, which the scanner read, whose chain has less work than that block had: restored from an old snapshot
	if _, err := a.ForkPoint(ctx, 100); !errors.Is(err, chain.ErrNodeNotReady) {
		t.Fatalf("behind the scan: %v", err)
	}
	// A shorter chain with more work than the scanned top had (a real reorganization, rare) is accepted: the fork is walked below its tip.
	n.mu.Lock()
	n.work = map[string]int64{n.blocks[8].Hash: 1000}
	n.mu.Unlock()
	if fp, err := a.ForkPoint(ctx, 100); err != nil || fp.Fork != 6 || fp.Top != 10 || fp.NodeTip != 8 { // 7..10 were scanned on the chain before the reorg at 6
		t.Fatalf("a shorter chain with more work: %+v %v", fp, err)
	}
	// One that does not know the block the scanner read (never saw that chain) is refused, whatever its work.
	n.mu.Lock()
	delete(n.stale, top)
	n.mu.Unlock()
	if _, err := a.ForkPoint(ctx, 100); !errors.Is(err, chain.ErrNodeNotReady) {
		t.Fatalf("the scanned top unknown to the node: %v", err)
	}
	n.mu.Lock()
	n.work = nil
	n.mu.Unlock()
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
	settles, err := e.reorgSettles(fork)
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
	if again, err := e.reorgSettles(fork); err != nil || len(again) != 0 {
		t.Fatalf("a second look: %+v %v", again, err)
	}

	// w1 comes back: the node forgot it, so it is sent again (once per resendEvery); in a block at the spend depth it is confirmed and settles again.
	atts, err := e.a.Reconfirming(ctx)
	if err != nil || len(atts) != 2 || atts[0].TxID != t1 {
		t.Fatalf("re-confirming %+v %v", atts, err)
	}
	sent := len(e.node.sent)
	if rc, err := e.a.Reconfirm(ctx, atts[0]); err != nil || rc.State != chain.ReconfirmPending || len(e.node.sent) != sent+1 {
		t.Fatalf("forgotten: %s %v, sent %d", rc.State, err, len(e.node.sent)-sent)
	}
	if rc, err := e.a.Reconfirm(ctx, atts[0]); err != nil || rc.State != chain.ReconfirmPending || len(e.node.sent) != sent+1 {
		t.Fatalf("sent again too soon: %s %v", rc.State, err)
	}
	e.atHeight(t1, e.node.height()-1)
	if rc, err := e.a.Reconfirm(ctx, atts[0]); err != nil || rc.State != chain.ReconfirmConfirmed {
		t.Fatalf("in a block: %s %v", rc.State, err)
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
	settles, err = e.reorgSettles(fork)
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
	if s, err := e.reorgSettles(fork); err != nil || len(s) != 0 {
		t.Fatalf("no hash, still at its height: %+v %v", s, err)
	}
	e.forget(t2)
	if s, err := e.reorgSettles(fork); err != nil || len(s) != 1 || !s[0].HeightFallback || s[0].Now != nil {
		t.Fatalf("no hash, gone: %+v %v", s, err)
	}
}

// An output from an orphaned block: available or quarantined is removed (its open diff record closed as rolled_back); reserved by an owner the
// rollback re-drives is kept; reserved by anyone else is flagged and left; no row is missing.
func TestDropOutput(t *testing.T) {
	e := newWEnv(t)
	ctx := context.Background()
	free, quar, theirs, redriven, held := e.fund(1_000), e.fund(2_000), e.fund(3_000), e.fund(4_000), e.fund(5_000)
	if _, err := e.a.pool.Exec(ctx, `INSERT INTO btc_books_chain_diffs (id, chain, outpoint, kind, source, status) VALUES ('bcd-q','btc-t',$1,'row_gone_no_attempt','reconcile','quarantined')`, quar+":0"); err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct{ id, st, ok, oid string }{{quar, "quarantined", "quarantine", "bcd-q"}, {theirs, "reserved", "sweep", "s9"}, {redriven, "spent", "withdrawal", "w1"}, {held, "reserved", ownerKindResend, "b1"}} {
		if _, err := e.a.pool.Exec(ctx, `UPDATE btc_utxos SET status=$2, owner_kind=$3, owner_id=$4 WHERE txid=$1`, q.id, q.st, q.ok, q.oid); err != nil {
			t.Fatal(err)
		}
	}
	re := map[string]bool{"withdrawal/w1": true, "batch/b1": true} // a cancel's output held for its batch goes with the batch
	for _, c := range []struct{ id, act string }{{free, chain.DropRemoved}, {quar, chain.DropRemoved}, {theirs, chain.DropFlagged}, {redriven, chain.DropKept}, {held, chain.DropKept}, {"ab" + free[2:], chain.DropMissing}} {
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
	rc, err := e.a.Reconfirm(ctx, r)
	if err != nil || rc.State != chain.ReconfirmDoubleSpent || rc.Detail == "" {
		t.Fatalf("%+v %v", rc, err)
	}
	var held []string
	if err := e.commit(func(tx pgx.Tx) (err error) { held, err = e.a.MarkDoubleSpent(ctx, tx, r); return err }); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(held) != "["+t1+":1]" || !strings.HasPrefix(e.row(t1, 1), "quarantined quarantine/bcd-") { // its change: the chain will never have it
		t.Fatalf("held %v, change %s", held, e.row(t1, 1))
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
	if rc, err := e.a.Reconfirm(ctx, r); err != nil || rc.State != chain.ReconfirmPending {
		t.Fatalf("parent ours: %+v %v", rc, err)
	}
	_ = fmt.Sprint
}

// A reorganization of 3 blocks orphans a settle made at the spend depth (2) but not what the scanner read (6 deep). The scanner never halts, reads
// the new chain past the settle's height, and the scan's fork (its top) is above the settle: it is found anyway, by its block hash, in the window
// below the node's tip.
func TestReorgSettlesFindsAShallowOrphanTheScannerNeverHaltsOn(t *testing.T) {
	e := newWEnv(t)
	ctx := context.Background()
	e.fund(100_000)
	for range 10 {
		e.node.mine()
	}
	t1, h1 := e.settledTo("w1", 40_000)
	for h := 1; h <= h1-5; h++ { // what the scanner read: 6 deep
		if _, err := e.a.pool.Exec(ctx, `INSERT INTO scanned_blocks (chain, height, hash) VALUES ('btc-t',$1,$2) ON CONFLICT DO NOTHING`, h, e.node.blocks[h].Hash); err != nil {
			t.Fatal(err)
		}
	}
	e.node.rewindTo(h1 - 1)
	for range 9 { // the new chain, which the scanner then reads past the settle's height
		e.node.mine()
	}
	for h := h1 - 4; h <= e.node.height()-5; h++ {
		if _, err := e.a.pool.Exec(ctx, `INSERT INTO scanned_blocks (chain, height, hash) VALUES ('btc-t',$1,$2) ON CONFLICT (chain, height) DO UPDATE SET hash=EXCLUDED.hash`, h, e.node.blocks[h].Hash); err != nil {
			t.Fatal(err)
		}
	}
	e.forget(t1)
	fp, err := e.a.ForkPoint(ctx, 100)
	if err != nil || fp.Fork != fp.Top || fp.Fork < uint64(h1) {
		t.Fatalf("the scan sees no reorg: %+v %v", fp, err)
	}
	if s, err := e.a.ReorgSettles(ctx, chain.ForkPoint{Fork: fp.Fork, NodeTip: fp.Fork}, 0); err != nil || len(s) != 0 {
		t.Fatalf("above the scan's fork alone it is invisible: %+v %v", s, err) // what the review found
	}
	s, err := e.a.ReorgSettles(ctx, fp, 100)
	if err != nil || len(s) != 1 || s[0].TxID != t1 || s[0].Now != nil {
		t.Fatalf("in the window: %+v %v", s, err)
	}
	var res []chain.SettleRollback
	if err := e.commit(func(tx pgx.Tx) (err error) { res, err = e.a.RollbackSettles(ctx, tx, "rb1", s); return err }); err != nil || res[0].Action != "rolled_back" {
		t.Fatalf("%+v %v", res, err)
	}
	if st, settled, _, _ := e.attempt(t1); st != "reconfirming" || settled {
		t.Fatalf("%s %v", st, settled)
	}
}

// The plan is read before the rollback's transaction: a row settled again since (another block) or no longer settled is skipped under its lock, and
// nothing of it changes.
func TestRollbackSettlesSkipsARowThatChangedSinceThePlan(t *testing.T) {
	e := newWEnv(t)
	ctx := context.Background()
	e.fund(100_000)
	t1, h1 := e.settledTo("w1", 40_000)
	e.node.rewindTo(h1 - 1)
	for range 4 {
		e.node.mine()
	}
	e.forget(t1)
	s, err := e.reorgSettles(uint64(h1 - 1))
	if err != nil || len(s) != 1 {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_attempts SET settled_block_hash='another', settled_height=$2 WHERE txid=$1`, t1, h1+1); err != nil {
		t.Fatal(err)
	}
	var res []chain.SettleRollback
	if err := e.commit(func(tx pgx.Tx) (err error) { res, err = e.a.RollbackSettles(ctx, tx, "rb1", s); return err }); err != nil || res[0].Action != "skipped" || res[0].Detail == "" {
		t.Fatalf("%+v %v", res, err)
	}
	if st, settled, h, hash := e.attempt(t1); st != "" || !settled || h != int64(h1+1) || hash != "another" || e.row(t1, 1) != "available" {
		t.Fatalf("changed: %s %v %d %s, change %s", st, settled, h, hash, e.row(t1, 1))
	}
}

// replacedRig: w1's send t1 was rolled back (re-confirming; its input fund and an extra input reserved for w1 again; its change kept for w2's
// re-confirming payment child, which spends it; w1's own re-confirming CPFP child cpfp spends it too), and the new chain mined w1's other attempt repl of kind kind (on fund only, 300 sats more fee) 2 deep.
// The node refuses t1 (its input is spent). An attempt of w1 whose payload does not decode is there too.
func replacedRig(t *testing.T, kind string) (e *wEnv, fund, extra, t1, repl, child, cpfp string) {
	e = newWEnv(t)
	ctx := context.Background()
	fund = e.fund(100_000)
	t1, _ = e.settledTo("w1", 40_000)
	extra = e.fund(7_000)
	repl, child, cpfp = "b0"+t1[2:], "c0"+t1[2:], "f0"+t1[2:]
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO btc_attempts (chain, txid, owner_kind, owner_id, kind, payload, fee) SELECT chain, $2, owner_kind, owner_id, $3, payload, fee + 300 FROM btc_attempts WHERE txid=$1`, []any{t1, repl, kind}},
		{`INSERT INTO btc_attempts (chain, txid, owner_kind, owner_id, kind, payload, fee) VALUES ('btc-t', 'dd'||$1, 'withdrawal', 'w1', 'send', '{"not":"a payload"}', 1)`, []any{t1[2:]}},
		{`UPDATE btc_attempts SET payload = jsonb_set(payload, '{inputs}', payload->'inputs' || jsonb_build_array(jsonb_build_object('txid', $2::text, 'vout', 0, 'value', 7000))),
			reorg_state='reconfirming', settled_at=NULL, settled_height=NULL, settled_block_hash=NULL, last_sent_at=NULL, reorged_at=now() WHERE txid=$1`, []any{t1, extra}},
		{`INSERT INTO btc_attempts (chain, txid, owner_kind, owner_id, kind, payload, fee, raw, reorg_state, reorged_at)
			SELECT chain, $2, 'withdrawal', 'w2', 'send', jsonb_set(payload, '{inputs}', jsonb_build_array(jsonb_build_object('txid', $1::text, 'vout', 1, 'value', 1000))), 100, raw, 'reconfirming', now()
			FROM btc_attempts WHERE txid=$1`, []any{t1, child}},
		{`INSERT INTO btc_attempts (chain, txid, owner_kind, owner_id, kind, payload, fee, raw, reorg_state, reorged_at)
			SELECT chain, $2, 'withdrawal', 'w1', 'cpfp', jsonb_set(payload, '{inputs}', jsonb_build_array(jsonb_build_object('txid', $1::text, 'vout', 1, 'value', 1000))), 100, raw, 'reconfirming', now()
			FROM btc_attempts WHERE txid=$1`, []any{t1, cpfp}},
		{`UPDATE btc_utxos SET status='reserved', owner_kind='withdrawal', owner_id='w1' WHERE txid=ANY($1)`, []any{[]string{fund, extra}}},
		{`UPDATE btc_utxos SET status='reserved', owner_kind='withdrawal', owner_id='w2' WHERE txid=$1 AND vout=1`, []any{t1}},
	} {
		if _, err := e.a.pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	e.forget(t1)
	e.atHeight(repl, e.node.height()-1)
	e.node.mu.Lock()
	e.node.sendErr = &RPCError{Code: -25, Message: "bad-txns-inputs-missingorspent"}
	e.node.spent[fund+":0"] = true
	e.node.spent[t1+":1"] = true
	e.node.mu.Unlock()
	return
}

// A re-confirming send the node refuses because its inputs are spent, by the owner's own fee bump that the new chain mined: replaced, not double spent
// (an attempt of the owner whose payload does not decode is passed over). Settling the bump books its outputs; the replaced attempt's input the bump
// does not spend goes back to the shard; its change, kept for a re-driven child, is quarantined (the chain will never have it), and the child is
// obsolete, not a second loss.
func TestReconfirmFindsOurOwnReplacementInTheNewChain(t *testing.T) {
	e, fund, extra, t1, bump, child, cpfp := replacedRig(t, "send")
	ctx := context.Background()
	r := chain.ReorgAttempt{OwnerKind: "withdrawal", OwnerID: "w1", TxID: t1}
	rc, err := e.a.Reconfirm(ctx, r)
	if err != nil || rc.State != chain.ReconfirmReplaced || rc.Replacement != bump || rc.ReplacementKind != "send" || rc.FeeDelta != 300 {
		t.Fatalf("%+v %v", rc, err)
	}
	var held []string
	if err := e.commit(func(tx pgx.Tx) (err error) {
		if err := settle(ctx, e.a, tx, "withdrawal", "w1", bump); err != nil {
			return err
		}
		held, err = e.a.MarkReplaced(ctx, tx, r, bump, "send")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if st, _, _, _ := e.attempt(t1); st != "replaced" {
		t.Fatalf("t1 %s", st)
	}
	if _, settled, _, hash := e.attempt(bump); !settled || hash == "" {
		t.Fatalf("the bump is not settled")
	}
	if e.row(fund, 0) != "spent withdrawal/w1" || e.row(bump, 1) != "available" || e.row(extra, 0) != "available" {
		t.Fatalf("rows: funding %s, bump change %s, extra %s", e.row(fund, 0), e.row(bump, 1), e.row(extra, 0))
	}
	if fmt.Sprint(held) != "["+t1+":1]" || !strings.HasPrefix(e.row(t1, 1), "quarantined quarantine/bcd-") {
		t.Fatalf("t1's kept change: held %v, row %s", held, e.row(t1, 1))
	}
	var kind, source string
	if err := e.a.pool.QueryRow(ctx, `SELECT kind, source FROM btc_books_chain_diffs WHERE outpoint=$1 AND status='quarantined'`, t1+":1").Scan(&kind, &source); err != nil ||
		kind != "reorg_replaced_output" || source != "reorg" {
		t.Fatalf("record %s %s %v", kind, source, err)
	}
	// w1's own CPFP child of the replaced send: obsolete (the bump is what w1 paid with), no loss.
	fr := chain.ReorgAttempt{OwnerKind: "withdrawal", OwnerID: "w1", TxID: cpfp}
	if rc, err := e.a.Reconfirm(ctx, fr); err != nil || rc.State != chain.ReconfirmObsolete {
		t.Fatalf("w1's CPFP child: %+v %v", rc, err)
	}
	if err := e.commit(func(tx pgx.Tx) (err error) { _, err = e.a.MarkObsolete(ctx, tx, fr); return err }); err != nil {
		t.Fatal(err)
	}
	if st, _, _, _ := e.attempt(cpfp); st != "obsolete" {
		t.Fatalf("cpfp %s", st)
	}
	// w2's payment built on t1's change: it will never confirm and w2's customer is not paid: double spent (a loss ALERT), naming the dead parent.
	cr := chain.ReorgAttempt{OwnerKind: "withdrawal", OwnerID: "w2", TxID: child}
	if rc, err := e.a.Reconfirm(ctx, cr); err != nil || rc.State != chain.ReconfirmDoubleSpent || !strings.Contains(rc.Detail, "spends from our replaced "+t1) {
		t.Fatalf("another owner's child: %+v %v", rc, err)
	}
	// A bump still in the mempool: wait, never double spent.
	e.atHeight(bump, e.node.height()+1)
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_attempts SET reorg_state='reconfirming', last_sent_at=NULL WHERE txid=$1`, t1); err != nil {
		t.Fatal(err)
	}
	if rc, err := e.a.Reconfirm(ctx, r); err != nil || rc.State != chain.ReconfirmPending {
		t.Fatalf("bump in the mempool: %+v %v", rc, err)
	}
}

// A cancel of ours that the new chain mined in place of the payment: settled, and its output (back to the hot shard) quarantined for a person, not
// left available to spend.
func TestReplacementByACancelQuarantinesItsOutput(t *testing.T) {
	e, _, _, t1, cancel, _, _ := replacedRig(t, "cancel")
	ctx := context.Background()
	r := chain.ReorgAttempt{OwnerKind: "withdrawal", OwnerID: "w1", TxID: t1}
	rc, err := e.a.Reconfirm(ctx, r)
	if err != nil || rc.State != chain.ReconfirmReplaced || rc.ReplacementKind != "cancel" {
		t.Fatalf("%+v %v", rc, err)
	}
	var held []string
	if err := e.commit(func(tx pgx.Tx) (err error) {
		if err := settle(ctx, e.a, tx, "withdrawal", "w1", cancel); err != nil {
			return err
		}
		held, err = e.a.MarkReplaced(ctx, tx, r, cancel, "cancel")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(e.row(cancel, 1), "quarantined quarantine/bcd-") || len(held) != 2 {
		t.Fatalf("the cancel's output %s, held %v", e.row(cancel, 1), held)
	}
	var kind string
	if err := e.a.pool.QueryRow(ctx, `SELECT kind FROM btc_books_chain_diffs WHERE outpoint=$1 AND status='quarantined'`, cancel+":1").Scan(&kind); err != nil || kind != "reorg_cancel_mined" {
		t.Fatalf("record %s %v", kind, err)
	}
}
