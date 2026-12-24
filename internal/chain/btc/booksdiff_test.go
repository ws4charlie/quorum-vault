package btc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/pki"
	"github.com/ws4charlie/quorum-vault/internal/pki/pkitest"
)

// rolePool is a pool of the test database under a service role (qv_core: Reconcile and resolve run in the core; qv_worker: the pre-sign check).
func (e *wEnv) rolePool(cert, role string) *pgxpool.Pool {
	e.t.Helper()
	p, err := pgxpool.New(context.Background(), pkitest.WithCert(dbtest.ServiceDSN(e.t, dbtest.DSN(e.a.pool), role), pki.ZoneBusiness, cert, pki.ZoneBusiness))
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(p.Close)
	return p
}

// inTx runs f in a transaction of pool p and commits it.
func (e *wEnv) inTx(p *pgxpool.Pool, f func(pgx.Tx) error) error {
	e.t.Helper()
	ctx := context.Background()
	tx, err := p.Begin(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// noLimits: a streak quarantines at its second run, and any number per run.
var noLimits = chain.RecordOpts{Height: 100, MaxQuarantine: 1000}

// reconcileRun records one Reconcile read, as the core does (qv_core), of the given rows gone from the chain with no transaction of ours, with no
// minimum streak age and no cap.
func (e *wEnv) reconcileRun(core *pgxpool.Pool, gone map[string]string) []string {
	e.t.Helper()
	return e.reconcileRunWith(core, gone, noLimits).Quarantined
}

func (e *wEnv) reconcileRunWith(core *pgxpool.Pool, gone map[string]string, o chain.RecordOpts) chain.RecordResult {
	e.t.Helper()
	var diffs []chain.OutputDiff
	for op, st := range gone {
		diffs = append(diffs, chain.OutputDiff{Output: op, Kind: chain.DiffRowGone, Status: st})
	}
	var r chain.RecordResult
	if err := e.inTx(core, func(tx pgx.Tx) (err error) {
		r, err = e.a.RecordReconcileDiffs(context.Background(), tx, diffs, o)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e *wEnv) status(txid string) string {
	e.t.Helper()
	var st string
	if err := e.a.pool.QueryRow(context.Background(), `SELECT status FROM btc_utxos WHERE txid=$1`, txid).Scan(&st); err != nil {
		e.t.Fatal(err)
	}
	return st
}

// The two-run rule, run under the core's role: a row gone from the chain with no transaction of ours is observed by one Reconcile run and
// quarantined by the very next one, once. A row back on the chain at the second run is not quarantined (its observation is cleared), nor is a row seen
// in two runs with a run between that did not see it. A reserved row is never quarantined, nor is a row whose status changed since the read. Other
// kinds of difference quarantine nothing.
func TestReconcileQuarantinesARowGoneInTwoRunsInARow(t *testing.T) {
	e := newWEnv(t)
	core := e.rolePool("core", dbtest.RoleCore)
	gone, back, gap, held, moved := e.fund(100_000), e.fund(100_000), e.fund(100_000), e.fund(100_000), e.fund(100_000)
	ctx := context.Background()
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind='withdrawal', owner_id='w9' WHERE txid=$1`, held); err != nil {
		t.Fatal(err)
	}
	op := func(id string) string { return id + ":0" }

	// Run 1: all seen; nothing quarantined.
	if q := e.reconcileRun(core, map[string]string{op(gone): "available", op(back): "available", op(gap): "available", op(held): "reserved", op(moved): "available"}); len(q) != 0 {
		t.Fatalf("one run quarantined %v", q)
	}
	if got := e.diffOf(op(gone)); got != "available row_gone_no_attempt reconcile found= held_for=" {
		t.Fatalf("after one run: %s", got)
	}
	// Between the runs a build reserved "moved": the read of run 2 still says available, the row does not.
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind='withdrawal', owner_id='w8' WHERE txid=$1`, moved); err != nil {
		t.Fatal(err)
	}
	// Run 2: "back" is on the chain again and "gap" is not seen (a run with a different read); "gone", "held" and "moved" are seen again.
	q := e.reconcileRun(core, map[string]string{op(gone): "available", op(held): "reserved", op(moved): "available"})
	if len(q) != 1 || q[0] != op(gone) {
		t.Fatalf("run 2 quarantined %v, want only %s", q, op(gone))
	}
	if got := e.diffOf(op(gone)); got != "quarantined row_gone_no_attempt reconcile found= held_for=" {
		t.Fatalf("after two runs: %s", got)
	}
	for _, id := range []string{back, gap} {
		if st := e.status(id); st != "available" {
			t.Fatalf("%s: %s", id, st)
		}
	}
	for _, id := range []string{held, moved} {
		if st := e.status(id); st != "reserved" {
			t.Fatalf("%s: %s: a reserved row must be untouched", id, st)
		}
	}
	var cleared int
	if err := e.a.pool.QueryRow(ctx, `SELECT count(*) FROM btc_books_chain_diffs WHERE status='cleared' AND outpoint IN ($1,$2)`, op(back), op(gap)).Scan(&cleared); err != nil || cleared != 2 {
		t.Fatalf("cleared %d %v, want back and gap", cleared, err)
	}
	// Run 3: "gap" seen again after a run without it: a new streak, not quarantined. "gone" seen again: still one quarantine, no new one.
	if q := e.reconcileRun(core, map[string]string{op(gap): "available", op(gone): "quarantined"}); len(q) != 0 {
		t.Fatalf("run 3 quarantined %v", q)
	}
	if st := e.status(gap); st != "available" {
		t.Fatalf("gap: %s", st)
	}
	// Run 4: "gap" in a second run in a row: quarantined.
	if q := e.reconcileRun(core, map[string]string{op(gap): "available"}); len(q) != 1 || q[0] != op(gap) {
		t.Fatalf("run 4 quarantined %v", q)
	}
	// Other kinds: nothing.
	other := e.fund(100_000)
	for range 3 {
		if err := e.inTx(core, func(tx pgx.Tx) error {
			r, err := e.a.RecordReconcileDiffs(ctx, tx, []chain.OutputDiff{{Output: op(other), Kind: chain.DiffRowGoneOwnAttempt, Status: "available"},
				{Output: op(other), Kind: chain.DiffValue, Status: "available"}, {Output: op(other), Kind: chain.DiffQuarantinedOnChain, Status: "available"}}, noLimits)
			if len(r.Quarantined) != 0 {
				t.Fatalf("quarantined %v for another kind", r.Quarantined)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if st := e.status(other); st != "available" {
		t.Fatalf("other kinds: %s", st)
	}
	// The worker cannot count Reconcile runs.
	worker := e.rolePool("worker", dbtest.RoleWorker)
	if err := e.inTx(worker, func(tx pgx.Tx) error {
		_, err := e.a.RecordReconcileDiffs(ctx, tx, nil, noLimits)
		return err
	}); err == nil {
		t.Fatal("the worker role wrote btc_reconcile_runs")
	}
}

// No builder takes a quarantined output: with only quarantined outputs and one held by another owner, a withdrawal and a batch find nothing to pay from;
// with an available output added, they pay from it alone.
func TestQuarantinedIsNeverSelected(t *testing.T) {
	e := newWEnvWith(t, func(c *Config) { c.MaxTxFeeSats = 100_000 })
	ctx := context.Background()
	q1, q2 := e.fund(500_000), e.fund(500_000)
	for _, id := range []string{q1, q2} {
		if err := e.inTx(e.a.pool, func(tx pgx.Tx) error {
			_, _, err := e.a.QuarantineInput(ctx, tx, chain.MissingInput{Outpoint: id + ":0", Why: "spent"}, "withdrawal", "w0")
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.build("w1", 50_000, false); err == nil {
		t.Fatal("a withdrawal was built from quarantined outputs")
	}
	if b, err := e.buildBatch("bq", []BatchMember{{ID: "m", To: e.dest, Amount: 10_000}}, true); err == nil && b.Funded > 0 {
		t.Fatal("a batch was built from quarantined outputs")
	}
	free := e.fund(100_000)
	u, err := e.build("w2", 50_000, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range e.payload(u).Inputs {
		if in.TxID != free {
			t.Fatalf("the withdrawal spends %s, not the available output", in.TxID)
		}
	}
	if e.status(q1) != StatusQuarantined || e.status(q2) != StatusQuarantined {
		t.Fatal("a quarantined output changed")
	}
	// The partial index of available outputs holds none of them.
	var n int
	if err := e.a.pool.QueryRow(ctx, `SELECT count(*) FROM btc_utxos WHERE status='available' AND txid IN ($1,$2)`, q1, q2).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d quarantined rows read as available (%v)", n, err)
	}
	// The owner invariant: a quarantined row has the quarantine owner and an owner id.
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_utxos SET owner_kind='withdrawal' WHERE txid=$1`, q1); err == nil {
		t.Fatal("a quarantined row took another owner kind")
	}
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_utxos SET owner_id=NULL WHERE txid=$1`, q1); err == nil {
		t.Fatal("a quarantined row lost its owner id")
	}
}

// Resolve, under the core's role: restore is refused while the chain lacks the output and accepted once it has it (the row is available again); spent
// marks the row spent; each closes the diff record with who, why and when; each repeated changes nothing; a resolve of an output that is not
// quarantined is refused. An output that was held for a resend goes back to that hold on restore.
func TestResolveQuarantinedSpentAndRestore(t *testing.T) {
	e := newWEnv(t)
	ctx := context.Background()
	core := e.rolePool("core", dbtest.RoleCore)
	a, b, c := e.fund(100_000), e.fund(100_000), e.fund(100_000)
	e.holdFor(c, "old")
	for _, id := range []string{a, b, c} {
		if err := e.inTx(e.a.pool, func(tx pgx.Tx) error {
			_, _, err := e.a.QuarantineInput(ctx, tx, chain.MissingInput{Outpoint: id + ":0", Why: "spent"}, OwnerKindBatch, "new")
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	resolve := func(id, action string) (chain.Resolution, error) {
		t.Helper()
		e.node.mu.Lock()
		on := !e.node.spent[id+":0"]
		e.node.mu.Unlock()
		if action == chain.ResolveRestore {
			got, err := e.a.OutputOnChain(ctx, id+":0")
			if err != nil || got != on {
				t.Fatalf("OutputOnChain %v %v, want %v", got, err, on)
			}
		}
		var r chain.Resolution
		err := e.inTx(core, func(tx pgx.Tx) (err error) {
			r, err = e.a.ResolveQuarantined(ctx, tx, id+":0", action, "alice", "checked the explorer", on)
			return err
		})
		return r, err
	}
	// a: the chain does not have it: restore refused, the row stays quarantined.
	e.node.mu.Lock()
	e.node.spent[a+":0"] = true
	e.node.mu.Unlock()
	if _, err := resolve(a, chain.ResolveRestore); !errors.Is(err, chain.ErrNotOnChain) {
		t.Fatalf("restore without the output on chain: %v", err)
	}
	if e.status(a) != StatusQuarantined {
		t.Fatal("a refused restore changed the row")
	}
	// a: spent.
	r, err := resolve(a, chain.ResolveSpent)
	if err != nil || !r.Changed || r.After != "spent quarantine/"+r.Record || e.status(a) != "spent" {
		t.Fatalf("spent: %+v %v %s", r, err, e.status(a))
	}
	var res, by, why string
	if err := e.a.pool.QueryRow(ctx, `SELECT resolution, resolved_by, reason FROM btc_books_chain_diffs WHERE id=$1 AND status='resolved' AND resolved_at IS NOT NULL`, r.Record).
		Scan(&res, &by, &why); err != nil || res != "spent" || by != "alice" || why != "checked the explorer" {
		t.Fatalf("record %s: %s %s %s %v", r.Record, res, by, why, err)
	}
	if r2, err := resolve(a, chain.ResolveSpent); err != nil || r2.Changed || r2.Record != r.Record {
		t.Fatalf("spent again: %+v %v", r2, err)
	}
	if _, err := resolve(a, chain.ResolveRestore); !errors.Is(err, chain.ErrNotQuarantined) {
		t.Fatalf("restore after spent: %v", err)
	}
	// b: on chain after all: restored to available, and again changes nothing.
	r, err = resolve(b, chain.ResolveRestore)
	if err != nil || !r.Changed || e.status(b) != "available" {
		t.Fatalf("restore: %+v %v %s", r, err, e.status(b))
	}
	if r2, err := resolve(b, chain.ResolveRestore); err != nil || r2.Changed {
		t.Fatalf("restore again: %+v %v", r2, err)
	}
	if _, err := resolve(b, chain.ResolveSpent); !errors.Is(err, chain.ErrNotQuarantined) {
		t.Fatalf("spent after a restore: %v", err)
	}
	// c: held for the resend of "old" when it was quarantined: restored to that hold.
	if r, err := resolve(c, chain.ResolveRestore); err != nil || r.After != "reserved resend/old" {
		t.Fatalf("restore of a resend-held output: %+v %v", r, err)
	}
	// No such output.
	if err := e.inTx(core, func(tx pgx.Tx) error {
		_, err := e.a.ResolveQuarantined(ctx, tx, "ffff:0", chain.ResolveSpent, "alice", "x", false)
		return err
	}); !errors.Is(err, chain.ErrNoSuchOutput) {
		t.Fatalf("no such output: %v", err)
	}
}

// The migration of VB1's quarantines: a row reserved under "claimed" with a drift owner id becomes quarantined under a diff record that keeps why,
// who found it and the batch it was held for; a plain claimed row is left alone.
func TestMigrationMovesVB1DriftClaims(t *testing.T) {
	e := newWEnv(t)
	ctx := context.Background()
	d1, d2, plain := e.fund(100_000), e.fund(100_000), e.fund(100_000)
	for id, owner := range map[string]string{d1: "drift:spent:withdrawal w1", d2: "drift:missing:batch new; held for resend of old", plain: "intent-1"} {
		if _, err := e.a.pool.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind='claimed', owner_id=$2 WHERE txid=$1`, id, owner); err != nil {
			t.Fatal(err)
		}
	}
	// The data step of migrations/0058 (its last two statements), run again on these rows.
	if _, err := e.a.pool.Exec(ctx, vb1MigrationSQL(t)); err != nil {
		t.Fatal(err)
	}
	if got := e.diffOf(d1 + ":0"); got != "quarantined presign_spent migration found=withdrawal w1 held_for=" {
		t.Fatalf("d1: %s", got)
	}
	if got := e.diffOf(d2 + ":0"); got != "quarantined presign_missing migration found=batch new held_for=old" {
		t.Fatalf("d2: %s", got)
	}
	if st := e.status(plain); st != "reserved" {
		t.Fatalf("a plain claim: %s", st)
	}
}

// vb1MigrationSQL is the data step of migrations/0058: from its INSERT of diff records to the end.
func vb1MigrationSQL(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../../migrations/0058_btc_books_chain_diffs.sql")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	i := strings.Index(s, "INSERT INTO btc_books_chain_diffs")
	if i < 0 {
		t.Fatal("no data step in migrations/0058")
	}
	return s[i:]
}

// A streak quarantines only once it is old enough (MinGap) or the chain height moved on since it began: two reads back to back at one height do not.
func TestReconcileStreakNeedsTimeOrANewBlock(t *testing.T) {
	e := newWEnv(t)
	core := e.rolePool("core", dbtest.RoleCore)
	a, b := e.fund(100_000), e.fund(100_000)
	gone := map[string]string{a + ":0": "available", b + ":0": "available"}
	o := chain.RecordOpts{Height: 100, MinGap: time.Hour, MaxQuarantine: 10}
	if r := e.reconcileRunWith(core, gone, o); len(r.Quarantined) != 0 {
		t.Fatalf("run 1: %+v", r)
	}
	if r := e.reconcileRunWith(core, gone, o); len(r.Quarantined) != 0 {
		t.Fatalf("run 2 at the same height, at once: %+v", r)
	}
	// An hour later (the streak's start moved back), at the same height: a.
	if _, err := e.a.pool.Exec(context.Background(), `UPDATE btc_books_chain_diffs SET streak_since = now() - interval '2 hours' WHERE outpoint=$1`, a+":0"); err != nil {
		t.Fatal(err)
	}
	if r := e.reconcileRunWith(core, gone, o); len(r.Quarantined) != 1 || r.Quarantined[0] != a+":0" {
		t.Fatalf("run 3, a's streak old enough: %+v", r)
	}
	// A new block: b too.
	o.Height = 101
	if r := e.reconcileRunWith(core, map[string]string{b + ":0": "available"}, o); len(r.Quarantined) != 1 || r.Quarantined[0] != b+":0" {
		t.Fatalf("run 4, a new block: %+v", r)
	}
}

// A run with more outputs to quarantine than the cap quarantines none and names them (a node restored from an old snapshot); once fewer are due, they are.
func TestReconcileQuarantineCapHoldsAMassDiff(t *testing.T) {
	e := newWEnv(t)
	core := e.rolePool("core", dbtest.RoleCore)
	gone := map[string]string{}
	for range 3 {
		gone[e.fund(100_000)+":0"] = "available"
	}
	o := chain.RecordOpts{Height: 100, MaxQuarantine: 2}
	e.reconcileRunWith(core, gone, o)
	r := e.reconcileRunWith(core, gone, o)
	if len(r.Quarantined) != 0 || len(r.Capped) != 3 || e.count(StatusQuarantined) != 0 {
		t.Fatalf("3 due over a cap of 2: %+v, quarantined rows %d", r, e.count(StatusQuarantined))
	}
	o.MaxQuarantine = 3
	if r := e.reconcileRunWith(core, gone, o); len(r.Quarantined) != 3 || len(r.Capped) != 0 {
		t.Fatalf("3 due under a cap of 3: %+v", r)
	}
}

// A restore needs the output in a block: an output only in the mempool is refused like one the chain does not have.
func TestOutputOnChainNeedsAConfirmation(t *testing.T) {
	e := newWEnv(t)
	ctx := context.Background()
	id := e.fund(100_000)
	if on, err := e.a.OutputOnChain(ctx, id+":0"); err != nil || !on {
		t.Fatalf("confirmed: %v %v", on, err)
	}
	e.node.mu.Lock()
	e.node.unconfirmed[id+":0"] = true
	e.node.mu.Unlock()
	if on, err := e.a.OutputOnChain(ctx, id+":0"); err != nil || on {
		t.Fatalf("mempool only: %v %v", on, err)
	}
	e.node.mu.Lock()
	e.node.spent[id+":0"] = true
	e.node.mu.Unlock()
	if on, err := e.a.OutputOnChain(ctx, id+":0"); err != nil || on {
		t.Fatalf("spent: %v %v", on, err)
	}
}

// The own-attempt kind: a row the chain does not have that a signed attempt of ours spends is ours in flight; an attempt the zone never signed (no
// signed bytes) does not count.
func TestAttemptSpendsCountsSignedAttemptsOnly(t *testing.T) {
	e := newWEnv(t)
	ctx := context.Background()
	id := e.fund(100_000)
	other := e.fund(100_000)
	u, err := e.build("w1", 40_000, true)
	if err != nil {
		t.Fatal(err)
	}
	in := e.payload(u).Inputs[0]
	if own, err := e.a.attemptSpends(ctx, in.TxID, in.Vout); err != nil || own {
		t.Fatalf("a built, unsigned attempt: %v %v", own, err)
	}
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_attempts SET raw='\x00'::bytea, broadcast_at=now() WHERE owner_id='w1'`); err != nil {
		t.Fatal(err)
	}
	if own, err := e.a.attemptSpends(ctx, in.TxID, in.Vout); err != nil || !own {
		t.Fatalf("a signed attempt: %v %v", own, err)
	}
	spare := id
	if in.TxID == id {
		spare = other
	}
	if own, err := e.a.attemptSpends(ctx, spare, 0); err != nil || own {
		t.Fatalf("an output no attempt spends: %v %v", own, err)
	}
}

// Settle of a transaction of ours that spends a quarantined input (the check took it for drift; it was ours after all) marks it spent and closes the
// diff record as settled.
func TestSettleClosesTheRecordOfAQuarantinedInput(t *testing.T) {
	e := newWEnv(t)
	ctx := context.Background()
	e.fund(100_000)
	u, err := e.build("w1", 40_000, true)
	if err != nil {
		t.Fatal(err)
	}
	p := e.payload(u)
	op := fmt.Sprintf("%s:%d", p.Inputs[0].TxID, p.Inputs[0].Vout)
	if err := e.inTx(e.a.pool, func(tx pgx.Tx) error {
		_, _, err := e.a.QuarantineInput(ctx, tx, chain.MissingInput{Outpoint: op, Why: "spent"}, "withdrawal", "w1")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	built, _ := BuildUnsigned(p, e.a.acct)
	for range 4 {
		e.node.mine()
	}
	e.node.mu.Lock()
	e.node.txs[built.TxID] = 3 // in the block two below the tip
	tip := uint64(len(e.node.blocks) - 1)
	e.node.mu.Unlock()
	if h, err := e.a.SettledHeight(ctx); err != nil || h != 0 {
		t.Fatalf("settled height before: %d %v", h, err)
	}
	if err := e.inTx(e.a.pool, func(tx pgx.Tx) error { return settle(ctx, e.a, tx, "withdrawal", "w1", built.TxID) }); err != nil {
		t.Fatal(err)
	}
	// Settle records the block the transaction is in: Reconcile takes a node below it as behind the books (VB2-fix2).
	if h, err := e.a.SettledHeight(ctx); err != nil || h != tip-2 {
		t.Fatalf("settled height %d, want %d (%v)", h, tip-2, err)
	}
	var st, res, by string
	if err := e.a.pool.QueryRow(ctx, `SELECT d.status, d.resolution, d.resolved_by FROM btc_books_chain_diffs d WHERE d.outpoint=$1`, op).Scan(&st, &res, &by); err != nil ||
		st != "resolved" || res != "settled" || by != "settle" {
		t.Fatalf("record %s %s %s %v", st, res, by, err)
	}
	if got := e.status(p.Inputs[0].TxID); got != "spent" {
		t.Fatalf("row %s", got)
	}
}

// During a rolling deploy a worker of the version before VB2 still quarantines with a claimed drift: owner id after the migration ran: the new pre-sign
// check takes such a row as quarantined, and the next Reconcile run moves it over with a record.
func TestReconcileAdoptsALegacyDriftClaim(t *testing.T) {
	e := newWEnv(t)
	ctx := context.Background()
	core := e.rolePool("core", dbtest.RoleCore)
	id := e.fund(100_000)
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind='claimed', owner_id='drift:spent:withdrawal w1; held for resend of old' WHERE txid=$1`, id); err != nil {
		t.Fatal(err)
	}
	if err := e.inTx(e.a.pool, func(tx pgx.Tx) error {
		held, who, err := e.a.QuarantineInput(ctx, tx, chain.MissingInput{Outpoint: id + ":0", Why: "spent"}, "withdrawal", "w2")
		if !held {
			t.Fatalf("a legacy drift claim is not held (holder %q)", who)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.reconcileRun(core, nil)
	if got := e.diffOf(id + ":0"); got != "quarantined presign_spent migration found=withdrawal w1 held_for=old" {
		t.Fatalf("adopted: %s", got)
	}
	e.reconcileRun(core, nil) // again: nothing more
	var n int
	if err := e.a.pool.QueryRow(ctx, `SELECT count(*) FROM btc_books_chain_diffs WHERE outpoint=$1`, id+":0").Scan(&n); err != nil || n != 1 {
		t.Fatalf("records %d %v", n, err)
	}

	// Restored, then quarantined again by a worker of the old version: adopted again, under a record of its own (VB2-fix2).
	if err := e.inTx(e.a.pool, func(tx pgx.Tx) error {
		_, err := e.a.ResolveQuarantined(ctx, tx, id+":0", chain.ResolveRestore, "alice", "on chain", true)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	legacy := func(op, oid string) {
		t.Helper()
		if _, err := e.a.pool.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind='claimed', owner_id=$2, updated_at=now() WHERE txid || ':' || vout = $1`, op, oid); err != nil {
			t.Fatal(err)
		}
	}
	legacy(id+":0", "drift:spent:withdrawal w1; held for resend of old") // the same owner id as the first time
	e.reconcileRun(core, nil)
	if got := e.diffOf(id + ":0"); got != "quarantined presign_spent migration found=withdrawal w1 held_for=old" {
		t.Fatalf("adopted again: %s", got)
	}
	var st string
	if err := e.a.pool.QueryRow(ctx, `SELECT count(*), min(u.status) FROM btc_books_chain_diffs d JOIN btc_utxos u ON u.owner_id=d.id WHERE d.outpoint=$1 AND d.status='quarantined'`, id+":0").Scan(&n, &st); err != nil || n != 1 || st != StatusQuarantined {
		t.Fatalf("the row is not under the new record: %d %s %v", n, st, err)
	}

	// An output Reconcile has an open (observed) record for, quarantined by an old worker: adopted under that record.
	other := e.fund(50_000)
	e.reconcileRun(core, map[string]string{other + ":0": "available"})
	if got := e.diffOf(other + ":0"); !strings.HasPrefix(got, "available row_gone") {
		t.Fatalf("observed: %s", got)
	}
	legacy(other+":0", "drift:missing:withdrawal w3")
	e.reconcileRun(core, nil)
	var rec, owner string
	if err := e.a.pool.QueryRow(ctx, `SELECT d.id, u.owner_id, u.status FROM btc_books_chain_diffs d, btc_utxos u WHERE d.outpoint=$1 AND u.txid=$2 AND u.vout=0`, other+":0", other).Scan(&rec, &owner, &st); err != nil {
		t.Fatal(err)
	}
	if rec != owner || st != StatusQuarantined || !strings.HasPrefix(e.diffOf(other+":0"), "quarantined row_gone") {
		t.Fatalf("not adopted under the open record: record %s owner %s status %s (%s)", rec, owner, st, e.diffOf(other+":0"))
	}
}
