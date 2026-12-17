package custody

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// driftChain is a chain cell whose inputs are checked before signing (chain.InputChecker), on outputs of btc_utxos under the test chain "dx". A
// build reserves the oldest available output for the owner; the payload is the list of its outpoints. gone are the outpoints the chain does not
// have; rpcErr makes the check fail.
type driftChain struct {
	*fakeChain
	gone   map[string]string // outpoint -> missing|spent
	rpcErr error
	checks int
	// resendKind is the owner kind whose rows are quarantined whoever found them (the BTC adapter's "resend"); empty: none.
	resendKind string
}

func (d *driftChain) MissingInputs(_ context.Context, u chain.UnsignedTx) ([]chain.MissingInput, error) {
	d.checks++
	if d.rpcErr != nil {
		return nil, d.rpcErr
	}
	var ops []string
	if err := json.Unmarshal(u.Payload, &ops); err != nil {
		return nil, err
	}
	var out []chain.MissingInput
	for _, op := range ops {
		if why, ok := d.gone[op]; ok {
			out = append(out, chain.MissingInput{Outpoint: op, Why: why})
		}
	}
	return out, nil
}

// QuarantineInput sets the row quarantined as the BTC adapter does (status quarantined, owner kind quarantine); the owner id, the adapter's diff record,
// is "drift:<why>:<owner_kind> <owner_id>" here, so a test can tell who found it. An output already quarantined is held.
func (d *driftChain) QuarantineInput(ctx context.Context, tx pgx.Tx, in chain.MissingInput, ownerKind, ownerID string) (bool, string, error) {
	txid, vout, _ := strings.Cut(in.Outpoint, ":")
	tag, err := tx.Exec(ctx, `UPDATE btc_utxos SET status='quarantined', owner_kind=$3, owner_id=$4, updated_at=now() WHERE chain='dx' AND txid=$1 AND vout=$2::int
		AND (status='available' OR (status='reserved' AND ((owner_kind=$5 AND owner_id=$6) OR owner_kind=$7)))`,
		txid, vout, btc.OwnerKindQuarantine, "drift:"+in.Why+":"+ownerKind+" "+ownerID, ownerKind, ownerID, d.resendKind)
	if err != nil || tag.RowsAffected() == 1 {
		return err == nil, "", err
	}
	var who string
	err = tx.QueryRow(ctx, `SELECT CASE WHEN status='quarantined' THEN '' ELSE COALESCE(owner_kind,'') || '/' || COALESCE(owner_id,'') END FROM btc_utxos WHERE chain='dx' AND txid=$1 AND vout=$2::int`, txid, vout).Scan(&who)
	return err == nil && who == "", who, err
}

// driftEnv: a service on driftChain with outputs a, b, c (oldest first), and a build of withdrawal w1 that reserves one output.
func driftEnv(t *testing.T) (*Service, *driftChain, func(pgx.Tx) (chain.UnsignedTx, error)) {
	t.Helper()
	s, fc := newSvc(t)
	d := &driftChain{fakeChain: fc, gone: map[string]string{}}
	s.Chain = d
	for i, id := range []string{"a", "b", "c"} {
		if _, err := s.Pool.Exec(context.Background(), `INSERT INTO btc_utxos (chain, txid, vout, value, partition_id, path, created_at)
			VALUES ('dx', $1, 0, 1000, 'p', '1/0', now() + $2::interval)`, id, fmt.Sprintf("%d seconds", i)); err != nil {
			t.Fatal(err)
		}
	}
	build := func(tx pgx.Tx) (chain.UnsignedTx, error) {
		var id string
		if err := tx.QueryRow(context.Background(), `SELECT txid FROM btc_utxos WHERE chain='dx' AND status='available' ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&id); err != nil {
			return chain.UnsignedTx{}, err
		}
		if _, err := tx.Exec(context.Background(), `UPDATE btc_utxos SET status='reserved', owner_kind='withdrawal', owner_id='w1' WHERE chain='dx' AND txid=$1`, id); err != nil {
			return chain.UnsignedTx{}, err
		}
		p, _ := json.Marshal([]string{id + ":0"})
		return chain.UnsignedTx{Chain: "dx", Payload: p}, nil
	}
	return s, d, build
}

// utxoRows is every output of "dx" as "txid=status/owner_kind/owner_id".
func utxoRows(t *testing.T, s *Service) string {
	t.Helper()
	rows, err := s.Pool.Query(context.Background(), `SELECT txid || '=' || status || '/' || COALESCE(owner_kind,'') || '/' || COALESCE(owner_id,'') FROM btc_utxos WHERE chain='dx' ORDER BY txid`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var r string
		rows.Scan(&r)
		out = append(out, r)
	}
	return strings.Join(out, " ")
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &buf
}

func driftCount(kind string) int64 {
	presignDrift.Lock()
	defer presignDrift.Unlock()
	return presignDrift.n[kind]
}

// An input the chain does not have is quarantined (with the reason and the owner), the build's other reservations are given back, and the build is
// made again from the other outputs; an ALERT and the metric say so.
func TestCheckedBuildQuarantinesAMissingInputAndBuildsAgain(t *testing.T) {
	s, d, build := driftEnv(t)
	log := captureLog(t)
	d.gone["a:0"] = "spent"
	before := driftCount("withdrawal")
	var u chain.UnsignedTx
	if err := InTx(context.Background(), s.Pool, func(tx pgx.Tx) (err error) {
		u, err = checkedBuild(context.Background(), s, tx, Owner{Kind: "withdrawal", ID: "w1"}, build, sameTx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if string(u.Payload) != `["b:0"]` || d.checks != 2 {
		t.Fatalf("built %s after %d checks", u.Payload, d.checks)
	}
	if got, want := utxoRows(t, s), "a=quarantined/quarantine/drift:spent:withdrawal w1 b=reserved/withdrawal/w1 c=available//"; got != want {
		t.Fatalf("outputs %s, want %s", got, want)
	}
	if !strings.Contains(log.String(), "ALERT: BTC books vs chain drift: a:0 (withdrawal w1): spent") {
		t.Fatalf("no ALERT in %q", log.String())
	}
	if driftCount("withdrawal") != before+1 {
		t.Fatalf("metric %d, want %d", driftCount("withdrawal"), before+1)
	}
	var m bytes.Buffer
	WritePresignMetrics(&m)
	if !strings.Contains(m.String(), `qv_btc_presign_drift_total{kind="withdrawal"}`) || !strings.Contains(m.String(), `qv_btc_presign_drift_total{kind="sweep"} `) {
		t.Fatalf("metrics %s", m.String())
	}
}

// When the chain cannot be asked, nothing is built (the step fails and is retried), and nothing is quarantined.
func TestCheckedBuildOnAnRPCErrorSignsNothingAndQuarantinesNothing(t *testing.T) {
	s, d, build := driftEnv(t)
	d.gone["a:0"] = "spent"
	d.rpcErr = errors.New("connection refused")
	err := InTx(context.Background(), s.Pool, func(tx pgx.Tx) error {
		_, err := checkedBuild(context.Background(), s, tx, Owner{Kind: "withdrawal", ID: "w1"}, build, sameTx)
		return err
	})
	if !errors.Is(err, ErrChainCheckUnavailable) || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("err %v", err)
	}
	if got, want := utxoRows(t, s), "a=available// b=available// c=available//"; got != want {
		t.Fatalf("outputs %s, want %s", got, want)
	}
}

// After maxDriftBuilds builds with an input the chain does not have, the step fails with a clear error; what was quarantined stays quarantined
// although the step's own transaction is rolled back.
func TestCheckedBuildGivesUpAfterTheLimitAndKeepsTheQuarantine(t *testing.T) {
	s, d, build := driftEnv(t)
	d.gone["a:0"], d.gone["b:0"], d.gone["c:0"] = "spent", "missing", "spent"
	err := InTx(context.Background(), s.Pool, func(tx pgx.Tx) error {
		_, err := checkedBuild(context.Background(), s, tx, Owner{Kind: "withdrawal", ID: "w1"}, build, sameTx)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "books vs chain drift") || !strings.Contains(err.Error(), "nothing signed") {
		t.Fatalf("err %v", err)
	}
	want := "a=quarantined/quarantine/drift:spent:withdrawal w1 b=quarantined/quarantine/drift:missing:withdrawal w1 c=quarantined/quarantine/drift:spent:withdrawal w1"
	if got := utxoRows(t, s); got != want {
		t.Fatalf("outputs %s, want %s", got, want)
	}
}

// A chain without the check (EVM, Solana) builds once, as before.
func TestCheckedBuildWithoutAChecker(t *testing.T) {
	s, d, build := driftEnv(t)
	s.Chain = d.fakeChain
	d.gone["a:0"] = "spent"
	if err := InTx(context.Background(), s.Pool, func(tx pgx.Tx) error {
		_, err := checkedBuild(context.Background(), s, tx, Owner{Kind: "withdrawal", ID: "w1"}, build, sameTx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if d.checks != 0 || utxoRows(t, s) != "a=reserved/withdrawal/w1 b=available// c=available//" {
		t.Fatalf("checks %d, outputs %s", d.checks, utxoRows(t, s))
	}
}

// exemptChain checks inputs (and counts the checks) and builds cancels and CPFP children.
type exemptChain struct {
	*cancelChain
	checks int
}

func (c *exemptChain) MissingInputs(context.Context, chain.UnsignedTx) ([]chain.MissingInput, error) {
	c.checks++
	return []chain.MissingInput{{Outpoint: "x:0", Why: "spent"}}, nil
}
func (c *exemptChain) QuarantineInput(context.Context, pgx.Tx, chain.MissingInput, string, string) (bool, string, error) {
	return false, "", errors.New("a cancel or a CPFP child must not quarantine")
}
func (c *exemptChain) BuildCPFP(context.Context, pgx.Tx, string, string) (chain.UnsignedTx, error) {
	return chain.UnsignedTx{Chain: testChain, Digest: []byte{8, 8}, Payload: []byte(`{}`), KeyRef: chain.KeyRef{Path: "k"}}, nil
}

// A cancel spends the owner's attempt inputs, and a CPFP child our own unconfirmed change: neither is checked before signing (a check would find the
// child's parent change "missing" until it confirms).
func TestCancelAndCPFPSkipThePresignCheck(t *testing.T) {
	ctx := context.Background()
	s, fc := newSvc(t)
	c := &exemptChain{cancelChain: &cancelChain{releaseChain: &releaseChain{fakeChain: fc}}}
	s.Chain = c
	part := s.Cfg.PartitionKey("ETH", 0).String()
	o := Owner{Kind: "withdrawal", ID: "w1", PartitionID: part}
	intent, _ := json.Marshal(signjob.Intent{Kind: "withdrawal", ID: "w1", PartitionID: part, Chain: testChain})
	if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := signjob.Enqueue(ctx, tx, signjob.Job{ID: JobAt(OwnerTrack(o).FirstJob(), 0), PartitionID: part, KeyRef: "k", Chain: testChain, Intent: intent, Digest: []byte{3, 3}, Payload: []byte(`{}`)}); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE sign_jobs SET status='done' WHERE id=$1`, JobAt(OwnerTrack(o).FirstJob(), 0))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if id, err := s.EnqueueCancel(ctx, o); err != nil || id == "" {
		t.Fatalf("cancel: %q %v", id, err)
	}
	if id, err := s.EnqueueCPFP(ctx, o, 1); err != nil || id == "" {
		t.Fatalf("cpfp: %q %v", id, err)
	}
	if c.checks != 0 {
		t.Fatalf("%d presign checks on a cancel and a CPFP child", c.checks)
	}
}

// The quarantine is written in the step's own transaction: it sees the output as the build did. A rebuild (RebuildWithdrawalJob after a fee-caps
// refusal) gives the refused attempt's inputs back with UndoUnsent inside its transaction, so the drifted input is available only there; the
// quarantine must take it there, or every build takes it again (the review's P1). Here the withdrawal's committed reservation of a is undone in the
// outer transaction, as UndoUnsent does, and a is gone from the chain.
func TestCheckedBuildQuarantinesAnInputOnlyTheStepsTransactionSeesAvailable(t *testing.T) {
	s, d, build := driftEnv(t)
	ctx := context.Background()
	if _, err := s.Pool.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind='withdrawal', owner_id='w1' WHERE chain='dx' AND txid='a'`); err != nil {
		t.Fatal(err)
	}
	d.gone["a:0"] = "spent"
	undo := func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE btc_utxos SET status='available', owner_kind=NULL, owner_id=NULL WHERE chain='dx' AND owner_kind='withdrawal' AND owner_id='w1'`)
		return err
	}
	var u chain.UnsignedTx
	if err := InTx(ctx, s.Pool, func(tx pgx.Tx) (err error) {
		if err := undo(tx); err != nil {
			return err
		}
		u, err = checkedBuild(ctx, s, tx, Owner{Kind: "withdrawal", ID: "w1"}, build, sameTx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if string(u.Payload) != `["b:0"]` || d.checks != 2 {
		t.Fatalf("built %s after %d checks, want b after 2", u.Payload, d.checks)
	}
	if got, want := utxoRows(t, s), "a=quarantined/quarantine/drift:spent:withdrawal w1 b=reserved/withdrawal/w1 c=available//"; got != want {
		t.Fatalf("outputs %s, want %s", got, want)
	}

	// No other output: the build fails (too few outputs) and the step rolls back, which gives a back to the refused attempt. The quarantine is made
	// again once the step's transaction is over, so the next poll does not find a again (no retry loop, no second ALERT).
	s2, d2, _ := driftEnv(t)
	if _, err := s2.Pool.Exec(ctx, `DELETE FROM btc_utxos WHERE chain='dx' AND txid IN ('b','c')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Pool.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind='withdrawal', owner_id='w1' WHERE chain='dx' AND txid='a'`); err != nil {
		t.Fatal(err)
	}
	d2.gone["a:0"] = "spent"
	log := captureLog(t)
	before := driftCount("withdrawal")
	errNone := errors.New("too few outputs")
	only := func(tx pgx.Tx) (chain.UnsignedTx, error) {
		var id string
		if err := tx.QueryRow(ctx, `SELECT txid FROM btc_utxos WHERE chain='dx' AND status='available' LIMIT 1`).Scan(&id); err != nil {
			return chain.UnsignedTx{}, errNone
		}
		if _, err := tx.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind='withdrawal', owner_id='w1' WHERE chain='dx' AND txid=$1`, id); err != nil {
			return chain.UnsignedTx{}, err
		}
		p, _ := json.Marshal([]string{id + ":0"})
		return chain.UnsignedTx{Chain: "dx", Payload: p}, nil
	}
	for i := 0; i < 2; i++ {
		err := InTx(ctx, s2.Pool, func(tx pgx.Tx) error {
			if err := undo(tx); err != nil {
				return err
			}
			_, err := checkedBuild(ctx, s2, tx, Owner{Kind: "withdrawal", ID: "w1"}, only, sameTx)
			return err
		})
		if !errors.Is(err, errNone) {
			t.Fatalf("poll %d: err %v, want too few outputs", i, err)
		}
		if got, want := utxoRows(t, s2), "a=quarantined/quarantine/drift:spent:withdrawal w1"; got != want {
			t.Fatalf("poll %d: outputs %s, want %s", i, got, want)
		}
	}
	if n := strings.Count(log.String(), "ALERT: BTC books vs chain drift"); n != 1 || driftCount("withdrawal") != before+1 || d2.checks != 1 {
		t.Fatalf("%d ALERTs, metric +%d, %d checks: want one of each", n, driftCount("withdrawal")-before, d2.checks)
	}
}

// The quarantine holds no second connection while the step's holds one: with a pool of one connection, a drift is quarantined and the build made
// again (a second connection would wait for ever).
func TestCheckedBuildUsesOnlyTheStepsConnection(t *testing.T) {
	s, d, build := driftEnv(t)
	cfg := s.Pool.Config()
	cfg.MaxConns = 1
	one, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer one.Close()
	all := s.Pool
	s.Pool = one // the service's own pool is the one connection
	d.gone["a:0"] = "spent"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := InTx(ctx, one, func(tx pgx.Tx) error {
		_, err := checkedBuild(ctx, s, tx, Owner{Kind: "withdrawal", ID: "w1"}, build, sameTx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	s.Pool = all
	if got, want := utxoRows(t, s), "a=quarantined/quarantine/drift:spent:withdrawal w1 b=reserved/withdrawal/w1 c=available//"; got != want {
		t.Fatalf("outputs %s, want %s", got, want)
	}
}

// An input that cannot be quarantined (another owner holds the row) stops the build at once: a build made again would take it again. The error says
// it was not quarantined and who holds it; the ALERT says so too, and comes once per outpoint however often the step is retried.
func TestCheckedBuildStopsWhenAnInputCannotBeQuarantinedAndAlertsOnce(t *testing.T) {
	s, d, _ := driftEnv(t)
	ctx := context.Background()
	log := captureLog(t)
	before := driftCount("sweep")
	d.gone["a:0"] = "spent"
	if _, err := s.Pool.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind='withdrawal', owner_id='other' WHERE chain='dx' AND txid='a'`); err != nil {
		t.Fatal(err)
	}
	// The build names a without taking it (as a build forced to spend a row it does not own would).
	builds := 0
	build := func(tx pgx.Tx) (chain.UnsignedTx, error) {
		builds++
		return chain.UnsignedTx{Chain: "dx", Payload: []byte(`["a:0"]`)}, nil
	}
	for i := 0; i < 2; i++ {
		err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
			_, err := checkedBuild(ctx, s, tx, Owner{Kind: "sweep", ID: "s1"}, build, sameTx)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "not quarantined, nothing signed") || !strings.Contains(err.Error(), "held by withdrawal/other") ||
			strings.Contains(err.Error(), "; quarantined") {
			t.Fatalf("step %d: err %v", i, err)
		}
	}
	if builds != 2 || d.checks != 2 {
		t.Fatalf("%d builds and %d checks in two steps: a build was made again after an input could not be quarantined", builds, d.checks)
	}
	if n := strings.Count(log.String(), "ALERT: BTC books vs chain drift: a:0 (sweep s1): spent; not quarantined: held by withdrawal/other"); n != 1 || driftCount("sweep") != before+1 {
		t.Fatalf("%d ALERTs, metric +%d: want one of each (log %q)", n, driftCount("sweep")-before, log.String())
	}
	if got := utxoRows(t, s); !strings.HasPrefix(got, "a=reserved/withdrawal/other ") {
		t.Fatalf("outputs %s", got)
	}
}

// A batch that must spend the output held for a resend (the cancelled batch's), which the chain does not have: the build quarantines it (no resend can
// spend it), the next build cannot be forced onto it, and the batch fails cleanly; a second step (the batch discarded and built again) finds nothing to
// alert again. One ALERT, no loop.
func TestCheckedBuildQuarantinesADriftedResendHeldOutput(t *testing.T) {
	s, d, _ := driftEnv(t)
	ctx := context.Background()
	d.resendKind = "resend"
	log := captureLog(t)
	before := driftCount(OwnerKindBatch)
	if _, err := s.Pool.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind='resend', owner_id='old' WHERE chain='dx' AND txid='a'`); err != nil {
		t.Fatal(err)
	}
	d.gone["a:0"] = "spent"
	errShort := errors.New("too few outputs: a member's held output is gone")
	// As BuildBatch: the members of the cancelled batch are paid only with the outputs held for it, which the build takes over.
	build := func(tx pgx.Tx) (chain.UnsignedTx, error) {
		var id string
		if err := tx.QueryRow(ctx, `SELECT txid FROM btc_utxos WHERE chain='dx' AND owner_kind='resend' AND owner_id='old' FOR UPDATE`).Scan(&id); err != nil {
			return chain.UnsignedTx{}, errShort
		}
		if _, err := tx.Exec(ctx, `UPDATE btc_utxos SET owner_kind='batch', owner_id='b2' WHERE chain='dx' AND txid=$1`, id); err != nil {
			return chain.UnsignedTx{}, err
		}
		p, _ := json.Marshal([]string{id + ":0"})
		return chain.UnsignedTx{Chain: "dx", Payload: p}, nil
	}
	for i := 0; i < 2; i++ {
		err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
			_, err := checkedBuild(ctx, s, tx, Owner{Kind: OwnerKindBatch, ID: "b2"}, build, sameTx)
			return err
		})
		if !errors.Is(err, errShort) {
			t.Fatalf("step %d: err %v", i, err)
		}
		if got, want := utxoRows(t, s), "a=quarantined/quarantine/drift:spent:batch b2 b=available// c=available//"; got != want {
			t.Fatalf("step %d: outputs %s, want %s", i, got, want)
		}
	}
	if n := strings.Count(log.String(), "ALERT: BTC books vs chain drift: a:0 (batch b2): spent"); n != 1 || driftCount(OwnerKindBatch) != before+1 || d.checks != 1 {
		t.Fatalf("%d ALERTs, metric +%d, %d checks: want one of each", n, driftCount(OwnerKindBatch)-before, d.checks)
	}
}

// A quarantine made in a step whose context was cancelled is still made again after the rollback; a step that panics leaves nothing tracked.
func TestQuarantineReapplyOutlivesTheStepsContextAndAPanic(t *testing.T) {
	s, d, build := driftEnv(t)
	d.gone["a:0"] = "spent"
	ctx, cancel := context.WithCancel(context.Background())
	var stepTx pgx.Tx
	err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		stepTx = tx
		if _, err := checkedBuild(ctx, s, tx, Owner{Kind: "withdrawal", ID: "w1"}, build, sameTx); err != nil {
			return err
		}
		cancel() // the step fails on its context after the quarantine was made
		return ctx.Err()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	if got, want := utxoRows(t, s), "a=quarantined/quarantine/drift:spent:withdrawal w1 b=available// c=available//"; got != want {
		t.Fatalf("outputs %s, want %s", got, want)
	}
	if _, ok := pendingQuarantines.Load(stepTx); ok {
		t.Fatal("the step's entry was left")
	}

	s2, d2, build2 := driftEnv(t)
	d2.gone["a:0"] = "spent"
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("no panic")
			}
		}()
		_ = InTx(context.Background(), s2.Pool, func(tx pgx.Tx) error {
			stepTx = tx
			if _, err := checkedBuild(context.Background(), s2, tx, Owner{Kind: "withdrawal", ID: "w1"}, build2, sameTx); err != nil {
				return err
			}
			panic("boom")
		})
	}()
	if _, ok := pendingQuarantines.Load(stepTx); ok {
		t.Fatal("a panicking step left its entry")
	}
}
