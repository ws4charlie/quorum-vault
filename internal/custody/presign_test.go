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

	"github.com/jackc/pgx/v5"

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

func (d *driftChain) QuarantineInput(ctx context.Context, tx pgx.Tx, in chain.MissingInput, ownerKind, ownerID string) (bool, error) {
	txid, vout, _ := strings.Cut(in.Outpoint, ":")
	tag, err := tx.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind=$3, owner_id=$4, updated_at=now() WHERE chain='dx' AND txid=$1 AND vout=$2::int AND status='available'`,
		txid, vout, btc.OwnerKindClaimed, btc.OwnerIDDrift+in.Why+":"+ownerKind+" "+ownerID)
	return tag.RowsAffected() == 1, err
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
	if got, want := utxoRows(t, s), "a=reserved/claimed/drift:spent:withdrawal w1 b=reserved/withdrawal/w1 c=available//"; got != want {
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
	if err == nil || !strings.Contains(err.Error(), "could not be checked on chain") {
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
	want := "a=reserved/claimed/drift:spent:withdrawal w1 b=reserved/claimed/drift:missing:withdrawal w1 c=reserved/claimed/drift:spent:withdrawal w1"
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
func (c *exemptChain) QuarantineInput(context.Context, pgx.Tx, chain.MissingInput, string, string) (bool, error) {
	return false, errors.New("a cancel or a CPFP child must not quarantine")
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
