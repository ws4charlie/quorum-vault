package custody

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/ledger"
)

// PC2: the custody side of an abandon against a prover whose answers the test sets (the Bitcoin prover has its own tests against a node, chain/btc).

// abChain is the write-off chain with an AbandonProver whose answers the test sets, counting the calls of each check.
type abChain struct {
	btcViewChain
	prove, recheck, plan error
	ev                   chain.AbandonEvidence
	calls                map[string]int
	applied              []string // the change ids ApplyAbandonReservation ran for
	failApply            bool
	part                 string           // the partition of the release cancel
	gone                 map[string]error // BatchGone's answer per batch (PC0's proof for the batches a member was resent from); missing: gone
	onPlan               func()           // runs in PlanAbandonReservation: between the third check and the release's transaction
}

// option C: the claim release of the abandoned owner's intent (counted)
func (c *abChain) BuildClaimRelease(context.Context, pgx.Tx, string) (btc.ClaimRelease, error) {
	return btc.ClaimRelease{}, btc.ErrNoSettledVersion
}
func (c *abChain) ReleaseClaimed(context.Context, pgx.Tx, string) ([]string, error) {
	c.calls["released"]++
	return []string{"cc:1"}, nil
}
func (c *abChain) BuildAbandonRelease(_ context.Context, _ pgx.Tx, intent, kind string, version []byte, consumed string) (btc.ClaimRelease, error) {
	c.calls["build_release"]++
	if consumed != c.ev.Consumed || kind != "withdrawal" || len(version) == 0 {
		return btc.ClaimRelease{}, fmt.Errorf("build_release: %s %s %q", kind, consumed, version)
	}
	return btc.ClaimRelease{Unsigned: chain.UnsignedTx{Chain: "btc-reg", Digest: []byte{1}, Payload: []byte(`{}`), KeyRef: chain.KeyRef{PartitionID: c.part}},
		PartitionID: c.part, To: "bcrt1qshard", Held: []string{"cc:1"}, OwnerKind: kind}, nil
}

func (c *abChain) BatchGone(_ context.Context, batch, _ string) error { return c.gone[batch] }

func (c *abChain) ProveAbandon(_ context.Context, q chain.AbandonQuery) (chain.AbandonEvidence, error) {
	c.calls["prove"]++
	if q.Spender != "" && q.Spender != c.ev.Spender {
		return chain.AbandonEvidence{}, fmt.Errorf("%w: %s does not spend the input", chain.ErrAbandonRefused, q.Spender)
	}
	return c.ev, c.prove
}
func (c *abChain) RecheckAbandon(context.Context, chain.AbandonQuery, chain.AbandonEvidence) error {
	c.calls["recheck"]++
	return c.recheck
}
func (c *abChain) PlanAbandonReservation(context.Context, chain.AbandonQuery, chain.AbandonEvidence) (chain.AbandonPlan, error) {
	c.calls["plan"]++
	if c.onPlan != nil {
		c.onPlan()
	}
	return chain.AbandonPlan{Inputs: []chain.AbandonInput{{Outpoint: "aa:0", Action: chain.AbandonSpentForeign, Spender: c.ev.Spender}}}, c.plan
}
func (c *abChain) ApplyAbandonReservation(ctx context.Context, tx pgx.Tx, _ chain.AbandonQuery, _ chain.AbandonEvidence, _ chain.AbandonPlan, changeID string) error {
	c.applied = append(c.applied, changeID)
	if c.failApply {
		return errors.New("apply failed")
	}
	return nil
}

// Reservation: closed (the abandon's reservation is the prover's, faked here).
func (c *abChain) Reservation(context.Context, chain.Querier, string, string) (chain.Reservation, error) {
	return chain.Reservation{}, nil
}

var _ chain.AbandonProver = (*abChain)(nil)

type abEnv struct {
	*prEnv
	c *abChain
}

const reasonForeign = "parked: " + ParkedReasonReplacementRefused + "keyset_state: generation 1 is compromised"

// newAbEnv: withdrawal w1 broadcast and parked for row 1, its hold on c1's balance, and a prover that names S s1 at depth.
func newAbEnv(t *testing.T) *abEnv {
	t.Helper()
	e := &abEnv{prEnv: newPrEnv(t), c: &abChain{calls: map[string]int{},
		ev: chain.AbandonEvidence{Spender: "s1", Block: "b1", Height: 4990, Consumed: "aa:0"}}}
	e.s.Chain = e.c
	e.c.part = e.part
	e.withdrawal("w1", "broadcast", reasonForeign, false)
	if err := InTx(e.ctx, e.s.Pool, func(tx pgx.Tx) error {
		return e.s.Led.Hold(e.ctx, tx, ledger.HoldReq{ID: "wd-hold:w1", Account: custAcct("c1", e.s.Cfg.Chain, btc.Native), CounterAccount: wdAcct(e.s.Cfg.Chain, btc.Native),
			Amount: big.NewInt(1000), Metadata: map[string]any{"withdrawal": "w1"}})
	}); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *abEnv) propose(key string, body map[string]any) (int, map[string]any) {
	e.t.Helper()
	if body == nil {
		body = map[string]any{"note": "INC-11: S found", "incident": "INC-11 stolen hot key"}
	}
	return e.post("withdrawal", "w1", "abandon", key, body)
}

// approved proposes through the route, approves as bob and carol and records the zone's verdict for an abandon.
func (e *abEnv) approved(key string) string {
	e.t.Helper()
	code, out := e.propose(key, nil)
	if code != 201 {
		e.t.Fatalf("propose: %d %v", code, out)
	}
	cid := out["change"].(string)
	pk := &pkEnv{woEnv: e.woEnv, change: cid}
	pk.approve("bob", "carol")
	ops := []string{"bob", "carol"}
	pk.mark(true, ops, time.Now().UTC().Truncate(time.Second), e.vkey, func(c Change, at time.Time) change.Verdict {
		return change.ParkedVerdict(c.Org, c.ID, c.Hash[:], true, ops, at, change.ParkedActionAbandon)
	})
	return cid
}

func (e *abEnv) holdStatus() string {
	var st string
	e.s.Pool.QueryRow(e.ctx, `SELECT status FROM ledger_holds WHERE id='wd-hold:w1'`).Scan(&st)
	return st
}

func (e *abEnv) resolution(cid string) (string, string) {
	var st string
	var r *string
	e.s.Pool.QueryRow(e.ctx, `SELECT status, result FROM parked_resolutions WHERE change_id=$1`, cid).Scan(&st, &r)
	if r == nil {
		return st, ""
	}
	return st, *r
}

// R4: the proposal carries the proof and the incident in what the approvers sign; the hint is checked; a node that cannot answer is 503 with the height.
func TestParkedAbandonPropose(t *testing.T) {
	e := newAbEnv(t)
	code, out := e.propose("k1", nil)
	if code != 201 {
		t.Fatalf("%d %v", code, out)
	}
	c, err := e.s.GetChange(e.ctx, out["change"].(string))
	if err != nil {
		t.Fatal(err)
	}
	p, err := change.ParseParkedRelease(c.Payload)
	if err != nil || p.Action != change.ParkedActionAbandon || p.Proof == nil || p.Proof.Spender != "s1" || p.Proof.Block != "b1" || p.Proof.Height != 4990 ||
		p.Proof.Consumed != "aa:0" || p.Incident != "INC-11 stolen hot key" {
		t.Fatalf("%+v %v", p, err)
	}
	if s := change.Summarize(c.Kind, c.Payload); !strings.Contains(s.Text, "s1") || !strings.Contains(s.Text, "b1") {
		t.Fatalf("the summary does not name S: %s", s)
	}

	t.Run("no incident while S is of no owner of ours", func(t *testing.T) {
		e := newAbEnv(t)
		if code, out := e.propose("k1", map[string]any{"note": "x"}); code != 400 && code != 409 || !strings.Contains(fmt.Sprint(out), "incident") {
			t.Fatalf("%d %v", code, out)
		}
	})
	t.Run("S of another owner of ours: no incident needed, the owner named", func(t *testing.T) {
		e := newAbEnv(t)
		e.c.ev.SpenderJob = "sweep:s9:a1.0"
		code, out := e.propose("k1", map[string]any{"note": "x"})
		if code != 201 {
			t.Fatalf("%d %v", code, out)
		}
		c, _ := e.s.GetChange(e.ctx, out["change"].(string))
		if p, _ := change.ParseParkedRelease(c.Payload); p.Proof.SpenderOwner != "sweep:s9" {
			t.Fatalf("%+v", p.Proof)
		}
	})
	t.Run("a wrong hint: refused", func(t *testing.T) {
		e := newAbEnv(t)
		if code, out := e.propose("k1", map[string]any{"note": "x", "incident": "i", "spender": "s2"}); code != 409 || !strings.Contains(fmt.Sprint(out), "does not spend") {
			t.Fatalf("%d %v", code, out)
		}
	})
	t.Run("the node cannot answer: 503", func(t *testing.T) {
		e := newAbEnv(t)
		e.c.prove = fmt.Errorf("%w: rpc", chain.ErrNodeUnavailable)
		if code, out := e.propose("k1", nil); code != 503 || out["error"] != "chain_unavailable" {
			t.Fatalf("%d %v", code, out)
		}
	})
	t.Run("a bounded scan: 503 with the height to resume from", func(t *testing.T) {
		e := newAbEnv(t)
		e.c.prove = &chain.AbandonScanError{From: 100, Reached: 243}
		if code, out := e.propose("k1", nil); code != 503 || out["from"] != float64(244) {
			t.Fatalf("%d %v", code, out)
		}
	})
	t.Run("below depth: 409 not yet", func(t *testing.T) {
		e := newAbEnv(t)
		e.c.prove = fmt.Errorf("%w: 3 of 6 confirmations", chain.ErrAbandonWait)
		if code, out := e.propose("k1", nil); code != 409 || !strings.Contains(fmt.Sprint(out), "not yet") {
			t.Fatalf("%d %v", code, out)
		}
	})
	t.Run("the common input unspent: 409, propose a cancel", func(t *testing.T) {
		e := newAbEnv(t)
		e.c.prove = fmt.Errorf("%w: aa:0 is unspent", chain.ErrAbandonCancel)
		if code, out := e.propose("k1", nil); code != 409 || !strings.Contains(fmt.Sprint(out), "propose a cancel") {
			t.Fatalf("%d %v", code, out)
		}
	})
	t.Run("S is ours: 409 ours: settle as", func(t *testing.T) {
		e := newAbEnv(t)
		e.c.prove = &chain.AbandonOursError{TxID: "t9", Version: "cancel:withdrawal:w1:n2:a1"}
		if code, out := e.propose("k1", nil); code != 409 || !strings.Contains(fmt.Sprint(out), "ours: settle as t9") {
			t.Fatalf("%d %v", code, out)
		}
	})
	t.Run("a job still with the gateway: 409 not yet", func(t *testing.T) {
		e := newAbEnv(t)
		e.signJob("wd:w1:a1.0", "signing")
		if code, out := e.propose("k1", nil); code != 409 || !strings.Contains(fmt.Sprint(out), "still with the gateway") || e.c.calls["prove"] != 0 {
			t.Fatalf("%d %v", code, out)
		}
	})
	t.Run("a batch member: use reject", func(t *testing.T) {
		e := newAbEnv(t)
		e.withdrawal("w2", "approved", reasonForeign, true)
		if code, out := e.post("withdrawal", "w2", "abandon", "k1", map[string]any{"note": "x", "incident": "i"}); code != 409 || !strings.Contains(fmt.Sprint(out), "use reject") {
			t.Fatalf("%d %v", code, out)
		}
	})
}

// R5-R6: apply checks the evidence again (wait changes nothing; a failure cancels the change); the release checks it a third time and then, in one
// transaction, closes the reservation, voids the hold, fails the owner and ends the resolution "abandoned".
func TestParkedAbandonApplyAndRelease(t *testing.T) {
	e := newAbEnv(t)
	cid := e.approved("k1")
	e.c.recheck = fmt.Errorf("%w: rpc", chain.ErrNodeUnavailable)
	if out, err := e.s.ApplyParkedRelease(e.ctx, cid); err != nil || out != ParkedAwaitingChain {
		t.Fatalf("apply with the node down: %s %v", out, err)
	}
	if st, _ := e.resolution(cid); st != "" || e.reasonOf("withdrawals", "failure_reason", "w1") != reasonForeign {
		t.Fatal("a wait changed something")
	}
	e.c.recheck = nil
	if out, err := e.s.ApplyParkedRelease(e.ctx, cid); err != nil || out != ParkedApplied {
		t.Fatalf("apply: %s %v", out, err)
	}
	// the third check waits, then releases
	e.c.recheck = fmt.Errorf("%w: rpc", chain.ErrNodeUnavailable)
	if out, err := e.s.ReleaseAbandon(e.ctx, cid); err != nil || out.Status != AbandonWait || len(e.c.applied) != 0 || e.holdStatus() != "pending" {
		t.Fatalf("release with the node down: %+v %v", out, err)
	}
	e.c.recheck = nil
	n := e.c.calls["recheck"]
	out, err := e.s.ReleaseAbandon(e.ctx, cid)
	if err != nil || out.Status != ResolutionAbandoned || e.c.calls["recheck"] != n+1 || len(e.c.applied) != 1 {
		t.Fatalf("release: %+v %v (%v)", out, err, e.c.calls)
	}
	if e.holdStatus() != "voided" {
		t.Fatalf("hold %s", e.holdStatus())
	}
	var ws string
	e.s.Pool.QueryRow(e.ctx, `SELECT status FROM withdrawals WHERE id='w1'`).Scan(&ws)
	if st, r := e.resolution(cid); st != ResolutionAbandoned || ws != "failed" || !strings.Contains(r, "s1 consumed aa:0 in block b1") || !strings.Contains(r, "INC-11") {
		t.Fatalf("%s %s %s", st, ws, r)
	}
	if e.count(`SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='parked.resolution_ended' AND payload->>'status'='abandoned'`) != 1 {
		t.Fatal("no audit event")
	}
	// the abandon outcome is its own metric label
	if err := e.s.parkedMetrics(e.ctx); err != nil {
		t.Fatal(err)
	}
	var w strings.Builder
	writeParkedMetrics(&w)
	if want := `qv_parked_resolutions{chain="` + e.s.Cfg.Chain + `",status="abandoned"} 1`; !strings.Contains(w.String(), want+"\n") {
		t.Fatalf("missing %s in\n%s", want, w.String())
	}
	// a repeat (a restart after the release) changes nothing
	if out, err := e.s.ReleaseAbandon(e.ctx, cid); err != nil || out.Status != "" || len(e.c.applied) != 1 {
		t.Fatalf("repeat: %+v %v", out, err)
	}
}

func TestParkedAbandonRefusals(t *testing.T) {
	t.Run("a reorg at apply: the change is cancelled", func(t *testing.T) {
		e := newAbEnv(t)
		cid := e.approved("k1")
		e.c.recheck = fmt.Errorf("%w: S is no longer in block b1 (a reorg)", chain.ErrAbandonRefused)
		if out, err := e.s.ApplyParkedRelease(e.ctx, cid); err != nil || out != ParkedCancelled {
			t.Fatalf("%s %v", out, err)
		}
		if e.count(`SELECT count(*) FROM outbox WHERE payload->>'type'='change.cancelled' AND payload->>'detail' LIKE '%a reorg%'`) != 1 {
			t.Fatal("no reason")
		}
	})
	t.Run("ours at apply (a mined R): cancelled, ours: settle as", func(t *testing.T) {
		e := newAbEnv(t)
		cid := e.approved("k1")
		e.c.recheck = &chain.AbandonOursError{TxID: "r1", Version: "claim-release:w1:a1"}
		if out, err := e.s.ApplyParkedRelease(e.ctx, cid); err != nil || out != ParkedCancelled {
			t.Fatalf("%s %v", out, err)
		}
		if e.count(`SELECT count(*) FROM outbox WHERE payload->>'type'='change.cancelled' AND payload->>'detail' LIKE 'ours: settle as r1%'`) != 1 {
			t.Fatal("no ours reason")
		}
	})
	t.Run("refused at the third check, and ours at the third check: nothing released", func(t *testing.T) {
		for _, err := range []error{fmt.Errorf("%w: reorg", chain.ErrAbandonRefused), &chain.AbandonOursError{TxID: "t9", Version: "wd:w1:a1"}} {
			e := newAbEnv(t)
			cid := e.approved("k1")
			if out, err := e.s.ApplyParkedRelease(e.ctx, cid); err != nil || out != ParkedApplied {
				t.Fatalf("%s %v", out, err)
			}
			e.c.recheck = err
			out, rerr := e.s.ReleaseAbandon(e.ctx, cid)
			if rerr != nil || (out.Status != AbandonRefused && out.Status != AbandonOurs) || len(e.c.applied) != 0 || e.holdStatus() != "pending" {
				t.Fatalf("%+v %v", out, rerr)
			}
		}
	})
	t.Run("Gate B4: the value moved by a transaction that did not sign it: refused with its own reason, no change; at the release refused, nothing voided", func(t *testing.T) {
		ue := &chain.AbandonUnprovableError{Account: "A1", Value: "V1", Movers: []string{"sigX"}}
		e := newAbEnv(t)
		e.c.prove = ue
		code, out := e.propose("k1", nil)
		if code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "sigX") || !strings.Contains(fmt.Sprint(out["error"]), "not provable") || strings.Contains(fmt.Sprint(out["error"]), "cannot answer") {
			t.Fatalf("%d %v", code, out)
		}
		if e.count(`SELECT count(*) FROM change_requests`) != 0 || e.holdStatus() != "pending" {
			t.Fatal("a change was made or the hold moved")
		}
		// the same answer at the third check of an applied abandon: the resolution ends refused, the owner stays parked, the hold stays
		e2 := newAbEnv(t)
		cid := e2.approved("k2")
		if o, err := e2.s.ApplyParkedRelease(e2.ctx, cid); err != nil || o != ParkedApplied {
			t.Fatalf("%s %v", o, err)
		}
		e2.c.recheck = ue
		r, err := e2.s.ReleaseAbandon(e2.ctx, cid)
		if err != nil || r.Status != AbandonRefused || !strings.Contains(r.Why, "sigX") || len(e2.c.applied) != 0 || e2.holdStatus() != "pending" {
			t.Fatalf("%+v %v", r, err)
		}
		if st := e2.s.mustWdStatus(t, "w1"); st != "broadcast" {
			t.Fatalf("the withdrawal is %s, want it untouched", st)
		}
	})
	t.Run("the reservation fails to close: one transaction, nothing released", func(t *testing.T) {
		e := newAbEnv(t)
		cid := e.approved("k1")
		if out, err := e.s.ApplyParkedRelease(e.ctx, cid); err != nil || out != ParkedApplied {
			t.Fatalf("%s %v", out, err)
		}
		e.c.failApply = true
		if _, err := e.s.ReleaseAbandon(e.ctx, cid); err == nil {
			t.Fatal("no error")
		}
		if st, _ := e.resolution(cid); st != ResolutionOpen || e.holdStatus() != "pending" {
			t.Fatalf("partly released: %s %s", st, e.holdStatus())
		}
	})
	t.Run("a job enqueued after apply: the release waits", func(t *testing.T) {
		e := newAbEnv(t)
		cid := e.approved("k1")
		if out, err := e.s.ApplyParkedRelease(e.ctx, cid); err != nil || out != ParkedApplied {
			t.Fatalf("%s %v", out, err)
		}
		e.signJob("cancel:withdrawal:w1:a1.0", "pending")
		if out, err := e.s.ReleaseAbandon(e.ctx, cid); err != nil || out.Status != AbandonWait || len(e.c.applied) != 0 {
			t.Fatalf("%+v %v", out, err)
		}
	})
}

// PC2-fix1b P3-1: the versions re-read under the owner's lock are compared with the ones the plan was made from: a change between (here a
// new attempt, already ended) waits, nothing applied; the next run proves again and releases.
func TestParkedAbandonVersionsChangedBeforeTheRelease(t *testing.T) {
	e := newAbEnv(t)
	e.signJob("wd:w1:a1.0", "failed")
	cid := e.approved("k1")
	if out, err := e.s.ApplyParkedRelease(e.ctx, cid); err != nil || out != ParkedApplied {
		t.Fatalf("apply: %s %v", out, err)
	}
	e.c.onPlan = func() {
		e.signJob("wd:w1:a2.0", "failed")
	}
	out, err := e.s.ReleaseAbandon(e.ctx, cid)
	if err != nil || out.Status != AbandonWait || !strings.Contains(out.Why, "versions changed") || len(e.c.applied) != 0 || e.holdStatus() != "pending" {
		t.Fatalf("versions changed under the lock: %+v %v (applied %v, hold %s)", out, err, e.c.applied, e.holdStatus())
	}
	e.c.onPlan = nil
	if out, err := e.s.ReleaseAbandon(e.ctx, cid); err != nil || out.Status != ResolutionAbandoned || len(e.c.applied) != 1 {
		t.Fatalf("the next run: %+v %v", out, err)
	}
}

// signJob writes a sign job of the withdrawal's partition with the status.
func (e *abEnv) signJob(id, status string) {
	e.t.Helper()
	if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status) VALUES ($1, $2, '1/0', $3, '{"id":"w1"}', '\x01', '{}', $4)`,
		id, e.part, e.s.Cfg.Chain, status); err != nil {
		e.t.Fatal(err)
	}
}

// abBatch: batch B1 broadcast and parked; members m1 and m2 in it with holds; m2 was resent from B0, a cancelled batch.
func newAbBatch(t *testing.T) *abEnv {
	t.Helper()
	e := &abEnv{prEnv: newPrEnv(t), c: &abChain{calls: map[string]int{}, gone: map[string]error{},
		ev: chain.AbandonEvidence{Spender: "s1", Block: "b1", Height: 4990, Consumed: "aa:0"}}}
	e.s.Chain = e.c
	e.batch("B0", "broadcast", "")
	if _, err := e.s.Pool.Exec(e.ctx, `UPDATE btc_batches SET status='cancelled', cancel_tx='k0' WHERE id='B0'`); err != nil {
		t.Fatal(err)
	}
	e.batch("B1", "broadcast", reasonForeign)
	for i, m := range []string{"m1", "m2"} {
		e.withdrawal(m, "broadcast", "", false)
		resend := ""
		if m == "m2" {
			resend = "B0"
		}
		if _, err := e.s.Pool.Exec(e.ctx, `UPDATE withdrawals SET batch_id='B1', resend_of=NULLIF($2,'') WHERE id=$1`, m, resend); err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO btc_batch_items (batch_id, withdrawal_id, position, vout, amount, resend_of) VALUES ('B1', $1, $2, $2, 1000, NULLIF($3,''))`, m, i, resend); err != nil {
			t.Fatal(err)
		}
		if err := InTx(e.ctx, e.s.Pool, func(tx pgx.Tx) error {
			return e.s.Led.Hold(e.ctx, tx, ledger.HoldReq{ID: "wd-hold:" + m, Account: custAcct("c1", e.s.Cfg.Chain, btc.Native), CounterAccount: wdAcct(e.s.Cfg.Chain, btc.Native),
				Amount: big.NewInt(1000), Metadata: map[string]any{"withdrawal": m}})
		}); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *abEnv) batchApplied() string {
	e.t.Helper()
	code, out := e.post("batch", "B1", "abandon", "kb", map[string]any{"note": "INC-12", "incident": "INC-12"})
	if code != 201 {
		e.t.Fatalf("propose: %d %v", code, out)
	}
	cid := out["change"].(string)
	pk := &pkEnv{woEnv: e.woEnv, change: cid}
	pk.approve("bob", "carol")
	ops := []string{"bob", "carol"}
	pk.mark(true, ops, time.Now().UTC().Truncate(time.Second), e.vkey, func(c Change, at time.Time) change.Verdict {
		return change.ParkedVerdict(c.Org, c.ID, c.Hash[:], true, ops, at, change.ParkedActionAbandon)
	})
	if o, err := e.s.ApplyParkedRelease(e.ctx, cid); err != nil || o != ParkedApplied {
		e.t.Fatalf("apply: %s %v", o, err)
	}
	return cid
}

func (e *abEnv) state(table, id string) string {
	var st string
	e.s.Pool.QueryRow(e.ctx, `SELECT status FROM `+table+` WHERE id=$1`, id).Scan(&st)
	return st
}

func (e *abEnv) hold(id string) string {
	var st string
	e.s.Pool.QueryRow(e.ctx, `SELECT status FROM ledger_holds WHERE id=$1`, "wd-hold:"+id).Scan(&st)
	return st
}

// B1 (a): every member voided (never resent; resend_of kept) and the batch row abandoned in one transaction; an earlier cancelled batch must be proven
// gone (PC0) for each member resent from it, else wait or refuse naming the member and the batch; never part of a batch.
func TestParkedAbandonBatch(t *testing.T) {
	untouched := func(t *testing.T, e *abEnv, cid string) {
		t.Helper()
		if e.state("btc_batches", "B1") != "broadcast" || e.state("withdrawals", "m1") != "broadcast" || e.state("withdrawals", "m2") != "broadcast" ||
			e.hold("m1") != "pending" || e.hold("m2") != "pending" || len(e.c.applied) != 0 {
			t.Fatalf("partly abandoned: B1 %s m1 %s/%s m2 %s/%s", e.state("btc_batches", "B1"), e.state("withdrawals", "m1"), e.hold("m1"), e.state("withdrawals", "m2"), e.hold("m2"))
		}
		if st, _ := e.resolution(cid); st != ResolutionOpen {
			t.Fatalf("resolution %s", st)
		}
	}
	t.Run("all proven: every member voided, the batch abandoned", func(t *testing.T) {
		e := newAbBatch(t)
		cid := e.batchApplied()
		out, err := e.s.ReleaseAbandon(e.ctx, cid)
		if err != nil || out.Status != ResolutionAbandoned {
			t.Fatalf("%+v %v", out, err)
		}
		if e.state("btc_batches", "B1") != BatchAbandoned || e.state("withdrawals", "m1") != "failed" || e.state("withdrawals", "m2") != "failed" ||
			e.hold("m1") != "voided" || e.hold("m2") != "voided" {
			t.Fatal("not abandoned")
		}
		var resend string
		e.s.Pool.QueryRow(e.ctx, `SELECT COALESCE(resend_of,'') FROM withdrawals WHERE id='m2'`).Scan(&resend)
		if resend != "B0" {
			t.Fatalf("resend_of dropped: %q", resend)
		}
		if e.count(`SELECT count(*) FROM withdrawals WHERE status='approved'`) != 0 {
			t.Fatal("a member was resent")
		}
	})
	t.Run("an earlier batch not proven gone: refused naming the member and the batch", func(t *testing.T) {
		e := newAbBatch(t)
		cid := e.batchApplied()
		e.c.gone["B0"] = fmt.Errorf("%w: batch B0: a version may have paid", chain.ErrBatchMayHavePaid)
		out, err := e.s.ReleaseAbandon(e.ctx, cid)
		if err != nil || out.Status != AbandonRefused || !strings.Contains(out.Why, "member m2 of batch B1") || !strings.Contains(out.Why, "B0") {
			t.Fatalf("%+v %v", out, err)
		}
		untouched(t, e, cid)
	})
	t.Run("the node cannot answer for an earlier batch: wait", func(t *testing.T) {
		e := newAbBatch(t)
		cid := e.batchApplied()
		e.c.gone["B0"] = fmt.Errorf("%w: rpc", chain.ErrNodeUnavailable)
		if out, err := e.s.ReleaseAbandon(e.ctx, cid); err != nil || out.Status != AbandonWait || !strings.Contains(out.Why, "member m2") {
			t.Fatalf("%+v %v", out, err)
		}
		untouched(t, e, cid)
	})
	t.Run("one member's void fails: nothing changes (one transaction)", func(t *testing.T) {
		e := newAbBatch(t)
		cid := e.batchApplied()
		if _, err := e.s.Pool.Exec(e.ctx, `DELETE FROM ledger_holds WHERE id='wd-hold:m2'`); err != nil {
			t.Skip("holds cannot be removed here:", err)
		}
		if _, err := e.s.ReleaseAbandon(e.ctx, cid); err == nil {
			t.Fatal("no error")
		}
		if e.state("btc_batches", "B1") != "broadcast" || e.state("withdrawals", "m1") != "broadcast" || e.hold("m1") != "pending" {
			t.Fatal("partly abandoned")
		}
	})
}

// PC2 option C (B5): the release cancel of an abandoned owner's intent is built only after the abandon ENDED, with S re-checked at depth at the build
// and again before the held outputs become available.
func TestParkedAbandonOptionC(t *testing.T) {
	ended := func(t *testing.T) *abEnv {
		t.Helper()
		e := newAbEnv(t)
		// the owner's send job of intent w1 (decided: the abandon does not wait for it)
		if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status) VALUES ('wd:w1:a1.0', $1, '1/0', $2, '{"ID":"w1"}', '\x01', '{"v":1}', 'done')`,
			e.part, e.s.Cfg.Chain); err != nil {
			t.Fatal(err)
		}
		return e
	}
	release := func(e *abEnv) (ClaimRelease, error) {
		return e.s.ReleaseBTCClaim(e.ctx, "w1", "ops", "INC-11 option C")
	}
	t.Run("before the abandon ended: no release", func(t *testing.T) {
		e := ended(t)
		if _, err := release(e); err == nil || e.c.calls["build_release"] != 0 {
			t.Fatalf("built before the abandon ended: %v", err)
		}
	})
	t.Run("after it ended: built with S re-checked, released with S re-checked", func(t *testing.T) {
		e := ended(t)
		cid := e.approved("k1")
		if out, err := e.s.ApplyParkedRelease(e.ctx, cid); err != nil || out != ParkedApplied {
			t.Fatalf("%s %v", out, err)
		}
		if out, err := e.s.ReleaseAbandon(e.ctx, cid); err != nil || out.Status != ResolutionAbandoned {
			t.Fatalf("%+v %v", out, err)
		}
		n := e.c.calls["recheck"]
		out, err := release(e)
		if err != nil || out.State != "pending" || out.Job != "claim-release:w1:a1" || e.c.calls["recheck"] != n+1 || e.c.calls["build_release"] != 1 {
			t.Fatalf("build: %+v %v (%v)", out, err, e.c.calls)
		}
		if _, err := e.s.Pool.Exec(e.ctx, `UPDATE sign_jobs SET status='done' WHERE id LIKE 'claim-release:w1:a1%'`); err != nil {
			t.Fatal(err)
		}
		// S no longer holds: nothing becomes available
		e.c.recheck = fmt.Errorf("%w: S is no longer in block b1 (a reorg)", chain.ErrAbandonRefused)
		if _, err := release(e); err == nil || !strings.Contains(err.Error(), "no longer holds") || e.c.calls["released"] != 0 {
			t.Fatalf("released with S gone: %v", err)
		}
		e.c.recheck = fmt.Errorf("%w: rpc", chain.ErrNodeUnavailable)
		if _, err := release(e); err == nil || !strings.Contains(err.Error(), "ask again later") || e.c.calls["released"] != 0 {
			t.Fatalf("node down: %v", err)
		}
		e.c.recheck = nil
		if out, err := release(e); err != nil || out.State != "released" || e.c.calls["released"] != 1 {
			t.Fatalf("release: %+v %v", out, err)
		}
	})
	t.Run("S no longer holds at the build: nothing enqueued", func(t *testing.T) {
		e := ended(t)
		cid := e.approved("k1")
		e.s.ApplyParkedRelease(e.ctx, cid)
		if out, err := e.s.ReleaseAbandon(e.ctx, cid); err != nil || out.Status != ResolutionAbandoned {
			t.Fatalf("%+v %v", out, err)
		}
		e.c.recheck = &chain.AbandonOursError{TxID: "r1", Version: "claim-release:w1:a1"}
		if _, err := release(e); err == nil || e.c.calls["build_release"] != 0 || e.count(`SELECT count(*) FROM sign_jobs WHERE id LIKE 'claim-release:%'`) != 0 {
			t.Fatalf("built: %v", err)
		}
	})
}

func (s *Service) mustWdStatus(t *testing.T, id string) string {
	t.Helper()
	var st string
	if err := s.Pool.QueryRow(context.Background(), `SELECT status FROM withdrawals WHERE id=$1`, id).Scan(&st); err != nil {
		t.Fatal(err)
	}
	return st
}

// PC2-fix1b (spec): the enumeration. For every owner kind and both parked reasons, over the owner's send and cancel track states and every answer of
// the prover: the owner ends and its hold (a withdrawal's) is voided ONLY when no job is pending or signing and the prover names S at depth (of no owner
// of ours, or of another owner of ours); never while a job is with the gateway, whether the job is there at the proposal or arrives after the approval.
// Table-driven over the custody fake prover on the Bitcoin core: each prover's own chain answers (BTC, EVM, Solana) are tested in its package.
func TestParkedAbandonEnumeration(t *testing.T) {
	type answer struct {
		name  string
		err   error
		job   string // SpenderJob: S is another owner's
		named bool   // S named at depth: the abandon may end the owner
	}
	answers := []answer{
		{"S of no owner of ours at depth", nil, "", true},
		{"S of another owner of ours at depth", nil, "sweep:x9:a1.0", true},
		{"S below depth", fmt.Errorf("%w: 1 of 3 confirmations", chain.ErrAbandonWait), "", false},
		{"refused", fmt.Errorf("%w: no transaction spends it", chain.ErrAbandonRefused), "", false},
		{"ours", &chain.AbandonOursError{TxID: "s1", Version: "wd:o:a1"}, "", false},
		{"the common input unspent (cancel)", fmt.Errorf("%w: unspent", chain.ErrAbandonCancel), "", false},
		{"node down", fmt.Errorf("%w: rpc", chain.ErrNodeUnavailable), "", false},
	}
	states := []string{"", "done", "failed", "pending", "signing"}
	live := func(s string) bool { return s == "pending" || s == "signing" }
	for _, kind := range change.ParkedOwnerKinds {
		t.Run(kind, func(t *testing.T) {
			e := &abEnv{prEnv: newPrEnv(t), c: &abChain{calls: map[string]int{}, gone: map[string]error{}}}
			e.s.Chain = e.c
			e.c.part = e.part
			n := 0
			for _, reason := range []string{reasonRow1, reasonRow2} {
				for _, send := range states {
					for _, cancel := range []string{"", "done", "pending"} {
						for _, late := range []bool{false, true} { // late: the live job arrives after the approval, before apply
							for _, a := range answers {
								if (live(send) || live(cancel)) && !a.named {
									continue // with a job live the prover is not the deciding part: only the answer that would end the owner is tried
								}
								if late && !(live(send) || live(cancel)) {
									continue
								}
								n++
								id := fmt.Sprintf("o%d", n)
								name := fmt.Sprintf("%s/send=%q/cancel=%q/late=%v/%s", reason[:20], send, cancel, late, a.name)
								status := "broadcast"
								if kind == OwnerKindBatch {
									status = "signing"
								}
								e.owner(kind, id, status, reason)
								hold := "wd-hold:" + id
								if kind == "withdrawal" {
									if err := InTx(e.ctx, e.s.Pool, func(tx pgx.Tx) error {
										return e.s.Led.Hold(e.ctx, tx, ledger.HoldReq{ID: hold, Account: custAcct("c1", e.s.Cfg.Chain, btc.Native), CounterAccount: wdAcct(e.s.Cfg.Chain, btc.Native),
											Amount: big.NewInt(10), Metadata: map[string]any{"withdrawal": id}})
									}); err != nil {
										t.Fatal(err)
									}
								}
								o := Owner{Kind: kind, ID: id}
								job := func(track Track, st string) {
									if st == "" {
										return
									}
									if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status) VALUES ($1, $2, '1/0', $3, $4::jsonb, '\x01', '{}', $5)`,
										string(track)+":a1.0", e.part, e.s.Cfg.Chain, fmt.Sprintf(`{"ID":%q}`, id), st); err != nil {
										t.Fatal(err)
									}
								}
								jobs := func() { job(OwnerTrack(o), send); job(CancelTrack(o), cancel) }
								if !late {
									jobs()
								}
								e.c.prove, e.c.recheck, e.c.plan = a.err, a.err, nil
								e.c.ev = chain.AbandonEvidence{Spender: "s-" + id, Block: "b1", Height: 4990, Consumed: "aa:0", SpenderJob: a.job}
								ended := false
								code, out := e.post(kind, id, "abandon", "k-"+id, map[string]any{"note": "INC-11: S found", "incident": "INC-11 stolen hot key"})
								if code == 201 {
									cid := out["change"].(string)
									pk := &pkEnv{woEnv: e.woEnv, change: cid}
									pk.approve("bob", "carol")
									ops := []string{"bob", "carol"}
									pk.mark(true, ops, time.Now().UTC().Truncate(time.Second), e.vkey, func(c Change, at time.Time) change.Verdict {
										return change.ParkedVerdict(c.Org, c.ID, c.Hash[:], true, ops, at, change.ParkedActionAbandon)
									})
									if late {
										jobs()
									}
									if res, err := e.s.ApplyParkedRelease(e.ctx, cid); err != nil {
										t.Fatalf("%s: apply: %v", name, err)
									} else if res == ParkedApplied {
										if ro, err := e.s.ReleaseAbandon(e.ctx, cid); err != nil {
											t.Fatalf("%s: release: %v", name, err)
										} else {
											ended = ro.Status == ResolutionAbandoned
										}
									}
								}
								want := a.named && !live(send) && !live(cancel)
								if ended != want {
									t.Fatalf("%s: ended %v, want %v (propose %d %v)", name, ended, want, code, out)
								}
								table, _, _, _ := ownerTable(kind)
								var st string
								if err := e.s.Pool.QueryRow(e.ctx, `SELECT status FROM `+table+` WHERE id=$1`, id).Scan(&st); err != nil {
									t.Fatal(err)
								}
								terminal := false
								for _, x := range ownerSpecs[kind].terminal {
									terminal = terminal || x == st
								}
								if terminal != want {
									t.Fatalf("%s: the owner is %s (terminal %v), want terminal %v", name, st, terminal, want)
								}
								if kind == "withdrawal" {
									var hs string
									_ = e.s.Pool.QueryRow(e.ctx, `SELECT status FROM ledger_holds WHERE id=$1`, hold).Scan(&hs)
									if (hs == "voided") != want {
										t.Fatalf("%s: the hold is %s, want voided %v", name, hs, want)
									}
								}
								if !terminal { // the kinds other than withdrawal and batch allow one open owner per partition: end this one before the next case
									if _, err := e.s.Pool.Exec(e.ctx, `UPDATE `+table+` SET status=$2 WHERE id=$1`, id, ownerSpecs[kind].terminal[0]); err != nil {
										t.Fatal(err)
									}
								}
							}
						}
					}
				}
			}
			t.Logf("%s: %d cases", kind, n)
		})
	}
}
