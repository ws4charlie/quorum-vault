package custody

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// PC1-fix1a: which renewal EnqueueResolutionCancel makes, read from every job of every cancel attempt. The zone side of each case (that the gateway and
// the cosigners take the renewal) is in internal/gateway/parked_renew_test.go, with the real decider.

type rnJob struct {
	id, status, why string
}

// rnEnv is a BTC core with an owner's cancel track written job by job.
type rnEnv struct {
	*woEnv
	o    Owner
	part string
}

func newRnEnv(t *testing.T) *rnEnv {
	e := &rnEnv{woEnv: newWoEnv(t)}
	if err := e.s.Pool.QueryRow(e.ctx, `SELECT id FROM partitions LIMIT 1`).Scan(&e.part); err != nil {
		t.Fatal(err)
	}
	e.o = Owner{Kind: "withdrawal", ID: "w1", PartitionID: e.part}
	return e
}

const rnTrack = "cancel:withdrawal:w1"

// put writes the jobs; an attempt's jobs share its intent (ID = the attempt's track, NotAfter 0, as EnqueueCancel writes it) and payload.
func (e *rnEnv) put(t *testing.T, jobs ...rnJob) {
	t.Helper()
	for i, j := range jobs {
		in, _ := json.Marshal(signjob.Intent{Kind: "cancel", ID: rnTrack, PartitionID: e.part, Chain: e.s.Cfg.Chain, Asset: "BTC", To: "bcrt1qx", Amount: "0"})
		if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status, reject_reason, created_at)
			VALUES ($1,$2,'k',$3,$4::jsonb,$5,'{"tx":"K"}'::jsonb,$6,NULLIF($7,''), now() - make_interval(secs => $8))`,
			j.id, e.part, e.s.Cfg.Chain, string(in), []byte("digest-"+j.id), j.status, j.why, 100-i); err != nil {
			t.Fatal(err)
		}
	}
}

// renew is the renewal loop's call; start is the one real try of a ParkedResolve start (first).
func (e *rnEnv) renew(t *testing.T) ResolutionCancel { t.Helper(); return e.ask(t, false) }
func (e *rnEnv) start(t *testing.T) ResolutionCancel { t.Helper(); return e.ask(t, true) }

func (e *rnEnv) ask(t *testing.T, first bool) ResolutionCancel {
	t.Helper()
	rc, err := e.s.EnqueueResolutionCancel(e.ctx, e.o, first)
	if err != nil {
		t.Fatal(err)
	}
	return rc
}

// copied requires the renewal's jobs to be the source attempt's, job by job: the same digest and payload, and the given intent.
func (e *rnEnv) copied(t *testing.T, rc ResolutionCancel, src string, inputs int) signjob.Intent {
	t.Helper()
	var in signjob.Intent
	for i := 0; i < inputs; i++ {
		var sd, nd []byte
		var sp, np, si, ni string
		var st string
		if err := e.s.Pool.QueryRow(e.ctx, `SELECT s.digest, n.digest, s.payload::text, n.payload::text, s.intent::text, n.intent::text, n.status FROM sign_jobs s, sign_jobs n WHERE s.id=$1 AND n.id=$2`,
			JobAt(src, i), JobAt(rc.Job, i)).Scan(&sd, &nd, &sp, &np, &si, &ni, &st); err != nil {
			t.Fatalf("input %d of %s: %v", i, rc.Job, err)
		}
		if string(sd) != string(nd) || sp != np || st != signjob.StatusPending {
			t.Fatalf("input %d: digest %q -> %q, payload %s -> %s, status %s", i, sd, nd, sp, np, st)
		}
		_ = json.Unmarshal([]byte(ni), &in)
		if rc.Case == RenewB && si != ni {
			t.Fatalf("case b changed the intent: %s -> %s", si, ni)
		}
	}
	var more int
	_ = e.s.Pool.QueryRow(e.ctx, `SELECT count(*) FROM sign_jobs WHERE id=$1`, JobAt(rc.Job, inputs)).Scan(&more)
	if more != 0 {
		t.Fatalf("the renewal has more than %d inputs", inputs)
	}
	return in
}

// The zone's own words (internal/gateway/parked_renew_test.go asserts each of them on the real decider).
const (
	gwRefused      = "keyset_state: generation 1 is compromised and its successor is not active, and the intent has expired" // keysetLag in the gateway
	cosRefused     = "signer_refused: party B: authorizer on B refused: keyset_state: generation 1 is compromised and its successor is not active, and the intent has expired"
	cosClaimless   = "signer_refused: party B: authorizer on B refused: replay_cancel_claims: aa:0 is not claimed by any signed intent: a cancel only spends what an attempt claimed"
	gwSecondIntent = "replay_intent_conflict: digest was signed for intent " + rnTrack + " [claims held]"
	gwDrainClaim   = "keyset_state: aa:0 is claimed by a drain: a compromised key's cancel does not take over a drain"
)

func TestParkedRenewalCases(t *testing.T) {
	a1 := rnTrack + ":a1"
	t.Run("gateway refusal: case a, a new intent with a NotAfter", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "rejected", gwRefused})
		rc := e.renew(t)
		if rc.Case != RenewA || rc.Job != rnTrack+":n2:a1" || rc.Track != rnTrack+":n2" {
			t.Fatalf("%+v", rc)
		}
		in := e.copied(t, rc, a1, 1)
		if in.ID != rc.Job || in.NotAfter < time.Now().Add(CancelWindow-time.Minute).Unix() {
			t.Fatalf("intent %+v", in)
		}
		// the renewal is live now: asked again, it is followed, not renewed twice
		if again := e.renew(t); again.Case != RenewFollow || again.Job != rc.Job {
			t.Fatalf("again %+v", again)
		}
	})
	t.Run("signer_refused: case b, the same intent bytes", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "rejected", cosRefused})
		rc := e.renew(t)
		if rc.Case != RenewB {
			t.Fatalf("%+v", rc)
		}
		e.copied(t, rc, a1, 1)
	})
	t.Run("refused again: renewed again as b, numbered on", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "rejected", cosRefused}, rnJob{rnTrack + ":n2:a1", "rejected", cosRefused})
		rc := e.renew(t)
		if rc.Case != RenewB || rc.Job != rnTrack+":n3:a1" {
			t.Fatalf("%+v", rc)
		}
		e.copied(t, rc, a1, 1)
	})
	t.Run("two inputs, input 0 done and input 1 rejected by the gateway: case b", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "done", ""}, rnJob{a1 + ".1", "rejected", gwRefused})
		rc := e.renew(t)
		if rc.Case != RenewB {
			t.Fatalf("%+v", rc)
		}
		e.copied(t, rc, a1, 2)
	})
	t.Run("attempt 1 signer_refused, attempt 2 gateway-refused: case b with attempt 1's intent", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "rejected", cosRefused})
		// attempt 2 under a new intent, refused by the gateway (the claims are the cancel's: replay_nonce_cancelled)
		in2, _ := json.Marshal(signjob.Intent{Kind: "cancel", ID: rnTrack + ":n2:a1", PartitionID: e.part, Chain: e.s.Cfg.Chain, Asset: "BTC", To: "bcrt1qx", Amount: "0", NotAfter: 1})
		if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status, reject_reason)
			VALUES ($1,$2,'k',$3,$4::jsonb,'d2','{"tx":"K"}'::jsonb,'rejected',$5)`, rnTrack+":n2:a1", e.part, e.s.Cfg.Chain, string(in2), gwSecondIntent); err != nil {
			t.Fatal(err)
		}
		if rc := e.renew(t); rc.Final != gwSecondIntent {
			t.Fatalf("the loop renewed a refusal that is not the lag: %+v", rc)
		}
		rc := e.start(t)
		if rc.Case != RenewB || rc.Job != rnTrack+":n3:a1" {
			t.Fatalf("%+v", rc)
		}
		if in := e.copied(t, rc, a1, 1); in.ID != rnTrack {
			t.Fatalf("the renewal carries intent %q, want attempt 1's %q", in.ID, rnTrack)
		}
	})
	t.Run("a job still signing: no renewal", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "rejected", cosRefused}, rnJob{a1 + ".1", "signing", ""})
		if rc := e.renew(t); !rc.Wait || rc.Job != "" {
			t.Fatalf("%+v", rc)
		}
		if n := e.count(`SELECT count(*) FROM sign_jobs WHERE starts_with(id, '` + rnTrack + `:n')`); n != 0 {
			t.Fatalf("%d renewal jobs", n)
		}
	})
	t.Run("all inputs done: followed, never renewed", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "done", ""}, rnJob{a1 + ".1", "done", ""})
		if rc := e.renew(t); rc.Case != RenewFollow || rc.Job != a1 || rc.Track != rnTrack {
			t.Fatalf("%+v", rc)
		}
	})
	t.Run("failed: today's retry first, then case b once it is exhausted", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "failed", "signer timeout"})
		if rc := e.renew(t); rc.Case != RenewFollow || rc.Job != a1 {
			t.Fatalf("failed a1: %+v", rc)
		}
		e.put(t, rnJob{rnTrack + ":a2", "failed", "signer timeout"})
		rc := e.renew(t)
		if rc.Case != RenewB {
			t.Fatalf("exhausted: %+v", rc)
		}
		e.copied(t, rc, a1, 1)
	})
	t.Run("a refusal a renewal cannot get past: final", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "rejected", "replay_cancel_claims: not the claims of one signed intent"})
		if rc := e.renew(t); rc.Final == "" || rc.Job != "" {
			t.Fatalf("%+v", rc)
		}
	})
	t.Run("(i) a claimless cosigner refused (replay_cancel_claims): the loop does not renew; the next start's real try is case b", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "rejected", cosClaimless})
		if rc := e.renew(t); rc.Final != cosClaimless {
			t.Fatalf("loop: %+v", rc)
		}
		rc := e.start(t)
		if rc.Case != RenewB || rc.Job != rnTrack+":n2:a1" {
			t.Fatalf("start: %+v", rc)
		}
		e.copied(t, rc, a1, 1)
	})
	t.Run("(ii) a1 gateway-expired, n2 signer_refused, a restart: case b with n2's intent, no :a3", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "rejected", gwRefused})
		n2 := rnTrack + ":n2:a1"
		in2, _ := json.Marshal(signjob.Intent{Kind: "cancel", ID: n2, PartitionID: e.part, Chain: e.s.Cfg.Chain, Asset: "BTC", To: "bcrt1qx", Amount: "0", NotAfter: time.Now().Add(time.Hour).Unix()})
		if _, err := e.s.Pool.Exec(e.ctx, `INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status, reject_reason)
			VALUES ($1,$2,'k',$3,$4::jsonb,'d2','{"tx":"K"}'::jsonb,'rejected',$5)`, n2, e.part, e.s.Cfg.Chain, string(in2), cosClaimless); err != nil {
			t.Fatal(err)
		}
		rc := e.start(t)
		if rc.Case != RenewB || rc.Job != rnTrack+":n3:a1" {
			t.Fatalf("%+v", rc)
		}
		if in := e.copied(t, rc, n2, 1); in.ID != n2 {
			t.Fatalf("the renewal carries intent %q, want n2's", in.ID)
		}
		if n := e.count(`SELECT count(*) FROM sign_jobs WHERE id = $1`, rnTrack+":a3"); n != 0 {
			t.Fatal("an :a3 attempt was built")
		}
	})
	t.Run("claimed by a drain: never renewed by the loop", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "rejected", gwDrainClaim})
		if rc := e.renew(t); rc.Final != gwDrainClaim {
			t.Fatalf("%+v", rc)
		}
	})
	t.Run("two rejected inputs, one the lag and one not: no renewal by the loop", func(t *testing.T) {
		e := newRnEnv(t)
		e.put(t, rnJob{a1, "rejected", gwRefused}, rnJob{a1 + ".1", "rejected", gwDrainClaim})
		if rc := e.renew(t); rc.Final != gwDrainClaim {
			t.Fatalf("%+v", rc)
		}
	})
	t.Run("an empty cancel track at the start: EnqueueCancel", func(t *testing.T) {
		e := newRnEnv(t)
		if rc := e.start(t); !rc.NoTrack {
			t.Fatalf("%+v", rc)
		}
	})
}

// EVM: a nonce handed over to the drain while the resolution waited is nothing to free; no cancel is asked for (it would be refused as claimed by a drain).
func TestParkedRenewalEVMHandedOver(t *testing.T) {
	ctx := context.Background()
	s, _, put := compromisedWorld(t)
	// the owner's transfer refused by a rule (nothing claimed), its cancel refused by the gateway as the lag: no signature can exist
	put("sweep", "sw1", 3, "allocated", "own=rejected", "cancel=rejected")
	s.Pool.Exec(ctx, `UPDATE sign_jobs SET reject_reason='keyset_state: compromised' WHERE id='sweep:sw1:a1'`)
	s.Pool.Exec(ctx, `UPDATE sign_jobs SET reject_reason=$1 WHERE id='cancel:sweep:sw1:a1'`, gwRefused)
	o := Owner{Kind: "sweep", ID: "sw1", PartitionID: s.Cfg.PartitionKey("ETH", 0).String()}
	for _, first := range []bool{false, true} {
		rc, err := s.EnqueueResolutionCancel(ctx, o, first)
		if err != nil || !rc.Handed || rc.Job != "" {
			t.Fatalf("first=%v: %+v %v", first, rc, err)
		}
	}
	// PC1-fix3: the hand-over comes before the loop's Final check: a cancel refused for a reason that is not the lag, on a nonce the drain can take, is
	// nothing to free, not refused
	put("sweep", "sw2", 4, "allocated", "own=rejected", "cancel=rejected")
	s.Pool.Exec(ctx, `UPDATE sign_jobs SET reject_reason='keyset_state: compromised' WHERE id IN ('sweep:sw2:a1', 'cancel:sweep:sw2:a1')`)
	if rc, err := s.EnqueueResolutionCancel(ctx, Owner{Kind: "sweep", ID: "sw2", PartitionID: o.PartitionID}, false); err != nil || !rc.Handed || rc.Final != "" {
		t.Fatalf("a non-lag refusal on a nonce the drain can take: %+v %v", rc, err)
	}
	var kind string
	s.Pool.QueryRow(ctx, `SELECT owner_kind FROM evm_nonce_allocations WHERE nonce=3`).Scan(&kind)
	if kind != "hole" {
		t.Fatalf("nonce 3 is %s, want a hole for the drain", kind)
	}
	var n int
	s.Pool.QueryRow(ctx, `SELECT count(*) FROM sign_jobs WHERE starts_with(id, 'cancel:sweep:sw1:n')`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d cancel renewals asked for", n)
	}
}

// fix3a: the start's real try waits while a sibling is still signing (a Wait enqueues nothing, so it is still the real try), and once the sibling is
// refused the next first call is case b, even though the old refusal (replay_cancel_claims) would be Final in the loop.
func TestParkedRenewalStartWaitsForASibling(t *testing.T) {
	e := newRnEnv(t)
	a1 := rnTrack + ":a1"
	e.put(t, rnJob{a1, "rejected", cosClaimless}, rnJob{a1 + ".1", "signing", ""})
	if rc := e.start(t); !rc.Wait {
		t.Fatalf("with a sibling signing: %+v", rc)
	}
	if _, err := e.s.Pool.Exec(e.ctx, `UPDATE sign_jobs SET status='rejected', reject_reason=$2 WHERE id=$1`, a1+".1", cosClaimless); err != nil {
		t.Fatal(err)
	}
	rc := e.start(t)
	if rc.Case != RenewB || rc.Job != rnTrack+":n2:a1" {
		t.Fatalf("after the sibling is refused: %+v", rc)
	}
	e.copied(t, rc, a1, 2)
}

// capEnv is an owner (withdrawal w1) with an open resolution, the clock 73 h after it started.
func newCapEnv(t *testing.T) (*rnEnv, *prEnv, string) {
	pe := newPrEnv(t)
	pe.withdrawal("w1", "broadcast", reasonRow1, false)
	cid := pe.proposeApproved("withdrawal", "w1", "cap-1")
	if out, err := pe.s.ApplyParkedRelease(pe.ctx, cid); err != nil || out != ParkedApplied {
		t.Fatalf("apply: %s %v", out, err)
	}
	e := &rnEnv{woEnv: pe.woEnv, part: pe.part, o: Owner{Kind: "withdrawal", ID: "w1", PartitionID: pe.part}}
	e.s.Now = func() time.Time { return time.Now().Add(ResolutionRenewCap + time.Hour) }
	return e, pe, cid
}

// fix3a: the automatic renewal ends 72 h after the resolution started, where a renewal would be enqueued: never while a job is with the gateway, never
// for a fully signed attempt; the start's real try is always allowed, and a new proposal starts again.
func TestParkedRenewalCap(t *testing.T) {
	a1 := rnTrack + ":a1"
	t.Run("before the cap the lag is renewed", func(t *testing.T) {
		e, _, _ := newCapEnv(t)
		e.s.Now = time.Now
		e.put(t, rnJob{a1, "rejected", cosRefused})
		if rc := e.renew(t); rc.Case != RenewB || rc.Expired {
			t.Fatalf("%+v", rc)
		}
	})
	t.Run("past the cap with the lag: expired, the owner parked again; a new proposal is case b", func(t *testing.T) {
		e, pe, cid := newCapEnv(t)
		e.put(t, rnJob{a1, "rejected", cosRefused})
		rc := e.renew(t)
		if !rc.Expired || rc.Final != cosRefused || rc.Job != "" {
			t.Fatalf("%+v", rc)
		}
		if n := e.count(`SELECT count(*) FROM sign_jobs WHERE starts_with(id, $1)`, rnTrack+":n"); n != 0 {
			t.Fatalf("%d renewal jobs past the cap", n)
		}
		if err := e.s.EndResolution(e.ctx, cid, ResolutionExpired, "the successor was not active for 72 h: "+rc.Final); err != nil {
			t.Fatal(err)
		}
		r := pe.reasonOf("withdrawals", "failure_reason", "w1")
		if !strings.HasPrefix(r, reasonRow1) || !strings.Contains(r, "[resolution "+cid+" expired: the successor was not active for 72 h: "+cosRefused) {
			t.Fatalf("the owner's reason: %q", r)
		}
		cid2 := pe.proposeApproved("withdrawal", "w1", "cap-2")
		if out, err := pe.s.ApplyParkedRelease(pe.ctx, cid2); err != nil || out != ParkedApplied {
			t.Fatalf("the new proposal's apply: %s %v", out, err)
		}
		if rc := e.start(t); rc.Case != RenewB || rc.Job != rnTrack+":n2:a1" {
			t.Fatalf("the new resolution's real try: %+v", rc)
		}
	})
	t.Run("past the cap with a job signing: waits", func(t *testing.T) {
		e, _, _ := newCapEnv(t)
		e.put(t, rnJob{a1, "rejected", cosRefused}, rnJob{a1 + ".1", "signing", ""})
		if rc := e.renew(t); !rc.Wait || rc.Expired {
			t.Fatalf("%+v", rc)
		}
	})
	t.Run("past the cap with all inputs signed: followed", func(t *testing.T) {
		e, _, _ := newCapEnv(t)
		e.put(t, rnJob{a1, "rejected", cosRefused}, rnJob{rnTrack + ":n2:a1", "done", ""})
		if rc := e.renew(t); rc.Case != RenewFollow || rc.Job != rnTrack+":n2:a1" || rc.Expired {
			t.Fatalf("%+v", rc)
		}
	})
	t.Run("past the cap, the start's real try is allowed", func(t *testing.T) {
		e, _, _ := newCapEnv(t)
		e.put(t, rnJob{a1, "rejected", cosRefused})
		if rc := e.start(t); rc.Case != RenewB || rc.Expired {
			t.Fatalf("%+v", rc)
		}
	})
}
