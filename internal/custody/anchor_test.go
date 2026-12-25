package custody

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// replaceChain is driftChain with the anchor rule's replacement (chain.InputReplacer): it quarantines gone non-anchor inputs as the BTC adapter does,
// reserves the oldest available output in their place and returns the outpoints as the payload. err, when set, is returned instead.
type replaceChain struct {
	*driftChain
	inputs []string // the owner's newest attempt; inputs[0] is the anchor
	err    error
}

func (r *replaceChain) DropUnsentReplacement(context.Context, pgx.Tx, string, string, bool) (bool, error) {
	return false, nil
}

func (r *replaceChain) ReplaceGoneInputs(ctx context.Context, tx pgx.Tx, ownerKind, ownerID string) (chain.UnsignedTx, []chain.MissingInput, error) {
	if r.err != nil {
		return chain.UnsignedTx{}, nil, r.err
	}
	var gone []chain.MissingInput
	kept := []string{r.inputs[0]}
	for _, op := range r.inputs[1:] {
		if why, ok := r.gone[op]; ok {
			m := chain.MissingInput{Outpoint: op, Why: why}
			if _, _, err := r.QuarantineInput(ctx, tx, m, ownerKind, ownerID); err != nil {
				return chain.UnsignedTx{}, nil, err
			}
			gone = append(gone, m)
			continue
		}
		kept = append(kept, op)
	}
	var id string
	if err := tx.QueryRow(ctx, `SELECT txid FROM btc_utxos WHERE chain='dx' AND status='available' ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&id); err != nil {
		return chain.UnsignedTx{}, nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind=$2, owner_id=$3 WHERE chain='dx' AND txid=$1`, id, ownerKind, ownerID); err != nil {
		return chain.UnsignedTx{}, nil, err
	}
	p, _ := json.Marshal(append(kept, id+":0"))
	return chain.UnsignedTx{Chain: "dx", Digest: []byte{2}, Payload: p, KeyRef: chain.KeyRef{Path: "1/0"}}, gone, nil
}

// replaceEnv: outputs a, b, c; w1's first attempt spends a (anchor) and b and is enqueued as its first job.
func replaceEnv(t *testing.T) (*Service, *replaceChain) {
	t.Helper()
	s, d, _ := driftEnv(t)
	r := &replaceChain{driftChain: d, inputs: []string{"a:0", "b:0"}}
	s.Chain = r
	ctx := context.Background()
	part := s.Cfg.PartitionKey("ETH", 0).String()
	if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind='withdrawal', owner_id='w1' WHERE chain='dx' AND txid IN ('a','b')`); err != nil {
			return err
		}
		intent, _ := json.Marshal(signjob.Intent{Kind: "withdrawal", ID: "w1"})
		return EnqueueUnsigned(ctx, tx, OwnerTrack(Owner{Kind: "withdrawal", ID: "w1"}).FirstJob(), part,
			chain.UnsignedTx{Chain: "dx", Digest: []byte{1}, Payload: []byte(`["a:0","b:0"]`), KeyRef: chain.KeyRef{PartitionID: "p", Path: "1/0"}}, intent, nil)
	}); err != nil {
		t.Fatal(err)
	}
	return s, r
}

// The gone input is quarantined and ALERTed once as books drift, a replacement under the same intent is enqueued as the track's next replacement, and
// a second call (an activity retry) enqueues nothing more.
func TestReplaceGoneInputsEnqueuesUnderTheSameIntent(t *testing.T) {
	s, r := replaceEnv(t)
	log := captureLog(t)
	r.gone["b:0"] = "spent"
	o := Owner{Kind: "withdrawal", ID: "w1", PartitionID: "p"}
	g, err := s.ReplaceGoneInputs(context.Background(), o, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if g.Job != "wd:w1:r1" || g.Park != "" {
		t.Fatalf("result %+v", g)
	}
	var first, rep signjob.Job
	InTx(context.Background(), s.Pool, func(tx pgx.Tx) (err error) {
		if first, err = signjob.Get(context.Background(), tx, "wd:w1:a1"); err != nil {
			return err
		}
		rep, err = signjob.Get(context.Background(), tx, "wd:w1:r1")
		return err
	})
	if string(rep.Intent) != string(first.Intent) || strings.ReplaceAll(string(rep.Payload), " ", "") != `["a:0","c:0"]` {
		t.Fatalf("replacement intent %s payload %s", rep.Intent, rep.Payload)
	}
	if got, want := utxoRows(t, s), "a=reserved/withdrawal/w1 b=quarantined/quarantine/drift:spent:withdrawal w1 c=reserved/withdrawal/w1"; got != want {
		t.Fatalf("outputs %s, want %s", got, want)
	}
	if n := strings.Count(log.String(), "ALERT: BTC books vs chain drift: b:0 (withdrawal w1)"); n != 1 {
		t.Fatalf("%d ALERTs in %q", n, log.String())
	}
	if g, err := s.ReplaceGoneInputs(context.Background(), o, 1, false); err != nil || g.Job != "wd:w1:r1" {
		t.Fatalf("retry: %+v %v", g, err)
	}
}

// Not anchored: nothing to do (the caller parks). Nothing gone for good: wait. The anchor spent: Park names it. Another error: returned, nothing quarantined or enqueued.
func TestReplaceGoneInputsOutcomes(t *testing.T) {
	o := Owner{Kind: "withdrawal", ID: "w1", PartitionID: "p"}
	for _, c := range []struct {
		err     error
		park    string
		wait    bool
		drift   bool
		wantErr bool
	}{
		{err: chain.ErrNotAnchored},
		{err: chain.ErrNothingGone, wait: true},
		{err: &chain.AnchorSpentError{Outpoint: "a:0"}, park: "a:0: the anchor"},
		{err: &chain.GoneNotReplacedError{Gone: []chain.MissingInput{{Outpoint: "b:0", Why: "spent"}}, Why: "a sweep's amount is the sum of its inputs"},
			park: "books vs chain drift: b:0 (spent) gone, the anchor unspent; not replaced: a sweep's amount", drift: true},
		{err: &chain.GoneNotReplacedError{Anchor: true, Gone: []chain.MissingInput{{Outpoint: "o:0", Why: "missing"}}, Why: "a reorganization took the cancel out"},
			park: "books vs chain drift: o:0 (missing) gone, the anchor: a reorganization", drift: true},
		{err: chain.ErrNotEnoughOutputs, wantErr: true},
	} {
		s, r := replaceEnv(t)
		r.err = c.err
		g, err := s.ReplaceGoneInputs(context.Background(), o, 1, false)
		if (err != nil) != c.wantErr || g.Job != "" || g.Wait != c.wait || g.Drift != c.drift || (c.park == "") != (g.Park == "") || !strings.Contains(g.Park, c.park) {
			t.Fatalf("%v: result %+v err %v", c.err, g, err)
		}
		if got, want := utxoRows(t, s), "a=reserved/withdrawal/w1 b=reserved/withdrawal/w1 c=available//"; got != want {
			t.Fatalf("%v: outputs %s", c.err, got)
		}
	}
}

// VB3b S1. A sweep-like owner (the chain asks for a cancel without the gone input, chain.GoneNotReplacedError.Cancel): the gone input is quarantined in
// the core's transaction (the build's savepoint is rolled back) and the result asks for the cancel, with the drift park text for an older caller.
// An input another owner holds is not quarantined: no cancel, park as before.
func TestReplaceGoneInputsCancelsASweepWithoutTheGoneInput(t *testing.T) {
	o := Owner{Kind: "withdrawal", ID: "w1", PartitionID: "p"}
	gone := &chain.GoneNotReplacedError{Cancel: true, Gone: []chain.MissingInput{{Outpoint: "b:0", Why: "spent"}}, Why: "a sweep's amount is the sum of its inputs"}
	s, r := replaceEnv(t)
	r.err = gone
	g, err := s.ReplaceGoneInputs(context.Background(), o, 1, false)
	if err != nil || !g.Cancel || !g.Drift || g.Job != "" || !strings.Contains(g.Park, "books vs chain drift: b:0") {
		t.Fatalf("result %+v err %v", g, err)
	}
	if got, want := utxoRows(t, s), "a=reserved/withdrawal/w1 b=quarantined/quarantine/drift:spent:withdrawal w1 c=available//"; got != want {
		t.Fatalf("outputs %s, want %s", got, want)
	}
	s, r = replaceEnv(t)
	r.err = gone
	if _, err := s.Pool.Exec(context.Background(), `UPDATE btc_utxos SET owner_id='w2' WHERE chain='dx' AND txid='b'`); err != nil {
		t.Fatal(err)
	}
	g, err = s.ReplaceGoneInputs(context.Background(), o, 1, false)
	if err != nil || g.Cancel || !g.Drift || !strings.Contains(g.Park, "could not be quarantined (held by withdrawal/w2)") {
		t.Fatalf("held elsewhere: result %+v err %v", g, err)
	}
}

// consumedChain reports every owner consumed and records what it is asked to broadcast.
type consumedChain struct {
	chain.Adapter
	sent []string
}

func (c *consumedChain) Outcome(context.Context, string, string) (chain.Outcome, error) {
	return chain.Outcome{State: chain.OutcomeConsumed, Detail: "foreign_spend: b:0"}, nil
}
func (c *consumedChain) Assemble(u chain.UnsignedTx, _ []chain.Signature) (chain.SignedTx, error) {
	return chain.SignedTx{Chain: u.Chain, Raw: u.Payload}, nil
}
func (c *consumedChain) Broadcast(_ context.Context, st chain.SignedTx) (string, error) {
	c.sent = append(c.sent, string(st.Raw))
	return "h", nil
}

// replacerConsumed is replaceChain with consumedChain's outcome and broadcast.
type replacerConsumed struct {
	*replaceChain
	c *consumedChain
}

func (r *replacerConsumed) Outcome(ctx context.Context, k, id string) (chain.Outcome, error) {
	return r.c.Outcome(ctx, k, id)
}
func (r *replacerConsumed) Assemble(u chain.UnsignedTx, s []chain.Signature) (chain.SignedTx, error) {
	return r.c.Assemble(u, s)
}
func (r *replacerConsumed) Broadcast(ctx context.Context, st chain.SignedTx) (string, error) {
	return r.c.Broadcast(ctx, st)
}

// A consumed owner's anchor replacement is sent, though the outcome is consumed; on a chain without the anchor rule a consumed owner sends nothing (an
// old attempt of a restarted workflow).
func TestSubmitJobSendsTheAnchorReplacementWhenConsumed(t *testing.T) {
	s, r := replaceEnv(t)
	r.gone["b:0"] = "spent"
	o := Owner{Kind: "withdrawal", ID: "w1", PartitionID: "p"}
	if _, err := s.ReplaceGoneInputs(context.Background(), o, 1, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool.Exec(context.Background(), `UPDATE sign_jobs SET status='done', signature='\x01' WHERE id LIKE 'wd:w1:%'`); err != nil {
		t.Fatal(err)
	}
	c := &consumedChain{}
	s.Chain = &replacerConsumed{replaceChain: r, c: c}
	if h, err := s.SubmitJob(context.Background(), "wd:w1:r1", o); err != nil || h != "h" || len(c.sent) != 1 {
		t.Fatalf("anchor rule: hash %q err %v, sent %d", h, err, len(c.sent))
	}
	s.Chain = c
	if h, err := s.SubmitJob(context.Background(), "wd:w1:r1", o); err != nil || h != "" || len(c.sent) != 1 {
		t.Fatalf("no anchor rule: hash %q err %v, sent %d", h, err, len(c.sent))
	}
}

// VB3-fix2 (P1). With the replacement budget used up, the outcome is still classified: a replacement that would be built is not (Exhausted, nothing
// quarantined, reserved or enqueued), but the anchor spent still parks, and drift still parks as drift.
func TestReplaceGoneInputsBudgetStopsOnlyAReplacement(t *testing.T) {
	o := Owner{Kind: "withdrawal", ID: "w1", PartitionID: "p"}
	s, r := replaceEnv(t)
	r.gone["b:0"] = "spent"
	g, err := s.ReplaceGoneInputs(context.Background(), o, 1, true)
	if err != nil || !g.Exhausted || g.Job != "" || g.Park != "" {
		t.Fatalf("result %+v err %v", g, err)
	}
	if got, want := utxoRows(t, s), "a=reserved/withdrawal/w1 b=reserved/withdrawal/w1 c=available//"; got != want {
		t.Fatalf("outputs %s", got)
	}
	var n int
	s.Pool.QueryRow(context.Background(), `SELECT count(*) FROM sign_jobs WHERE id LIKE 'wd:w1:r%'`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d replacement jobs", n)
	}
	for _, c := range []struct {
		err   error
		park  string
		drift bool
	}{
		{&chain.AnchorSpentError{Outpoint: "a:0"}, "a:0: the anchor", false},
		{&chain.GoneNotReplacedError{Gone: []chain.MissingInput{{Outpoint: "b:0", Why: "spent"}}, Why: "x"}, "books vs chain drift: b:0", true},
	} {
		s, r := replaceEnv(t)
		r.err = c.err
		g, err := s.ReplaceGoneInputs(context.Background(), o, 1, true)
		if err != nil || g.Exhausted || g.Drift != c.drift || !strings.Contains(g.Park, c.park) {
			t.Fatalf("%v: result %+v err %v", c.err, g, err)
		}
	}
}

// VB3-fix5. A dropped replacement's outputs are released only when every job of its group was refused by the gateway itself (no claim committed).
func TestGatewayRefusedOnly(t *testing.T) {
	rej := func(r string) signjob.Job { return signjob.Job{Status: signjob.StatusRejected, RejectReason: r} }
	marked := func(r string) signjob.Job { j := rej(r); j.NoClaim = true; return j }
	keyset := marked("keyset_state: x is free and the inputs are under a draining generation")
	for _, c := range []struct {
		name string
		jobs []signjob.Job
		want bool
	}{
		{"the gateway refused every job, with its no-claim mark", []signjob.Job{keyset, keyset}, true},
		// VB3b-fix0 4: fail closed. The same refusal text without the structured mark (an older gateway, or one that could not read its guard) keeps.
		{"the gateway's refusal text without the mark", []signjob.Job{rej("keyset_state: x is free"), keyset}, false},
		{"a reworded or truncated reason without the mark", []signjob.Job{rej("keyset_st"), rej("")}, false},
		{"a cosigner refused", []signjob.Job{rej("signer_refused: cosigner c2: keyset_state: ...")}, false},
		{"a retry of an admitted digest refused (VB3b Z2)", []signjob.Job{rej("approvals: no valid approval from a configured, enabled approver " + signjob.ClaimsHeldNote)}, false},
		{"a partial group", []signjob.Job{{Status: signjob.StatusDone}, keyset}, false},
		{"a signer failure", []signjob.Job{{Status: signjob.StatusFailed}, keyset}, false},
		{"a job still pending", []signjob.Job{keyset, {Status: "pending"}}, false},
		{"no job", nil, false},
	} {
		if got := gatewayRefusedOnly(c.jobs); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
