package btc

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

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

// reconcileRun records one Reconcile read, as the core does (qv_core), of the given rows gone from the chain with no transaction of ours.
func (e *wEnv) reconcileRun(core *pgxpool.Pool, gone map[string]string) []string {
	e.t.Helper()
	var diffs []chain.OutputDiff
	for op, st := range gone {
		diffs = append(diffs, chain.OutputDiff{Output: op, Kind: chain.DiffRowGone, Status: st})
	}
	var q []string
	if err := e.inTx(core, func(tx pgx.Tx) (err error) {
		_, q, err = e.a.RecordReconcileDiffs(context.Background(), tx, diffs)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	return q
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
			_, q, err := e.a.RecordReconcileDiffs(ctx, tx, []chain.OutputDiff{{Output: op(other), Kind: chain.DiffRowGoneOwnAttempt, Status: "available"},
				{Output: op(other), Kind: chain.DiffValue, Status: "available"}})
			if len(q) != 0 {
				t.Fatalf("quarantined %v for another kind", q)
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
		_, _, err := e.a.RecordReconcileDiffs(ctx, tx, nil)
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
