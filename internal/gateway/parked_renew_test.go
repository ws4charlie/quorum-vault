package gateway

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// PC1-fix1a, the zone side of the renewal of a refused cancel under a parked resolution (custody.EnqueueResolutionCancel). The real decider, with the
// gateway's guard and a cosigner's guard kept apart. A renewal is the SAME payload (the same digests) again under a new job id:
//   - case a (nothing got past the gateway): a new intent, with a NotAfter;
//   - case b (a job got past the gateway): the intent bytes of that attempt, unchanged.

// renewRig is a Bitcoin zone with one cosigner: a withdrawal signed before the mark claimed coins 1 and 2 in both guards.
type renewRig struct {
	*btcGenRig
	cos *Guard
	cd  *Decider // the cosigner
	gd  *Decider // the gateway's decisions without signing (a reservation the cosigner then refuses)
	pub *ecdsa.PublicKey
	ins []btc.PayloadInput
}

func newRenewRig(t *testing.T) *renewRig {
	r := &renewRig{btcGenRig: newBTCGenRig(t)}
	r.cos = mustGuard(t, r.harness)
	r.cd = NewDecider(r.cfg, r.gw.codecs, r.cos, ModeCosigner, r.clock)
	r.gd = NewDecider(r.cfg, r.gw.codecs, r.guard, ModeGateway, r.clock)
	raw, _ := r.acct.PubAt(1, []uint32{1, 0})
	r.pub = mustParseCompressed(t, raw)
	r.ins = coins100(1, 2)
	w := r.wd1("w0", r.ins)
	for _, j := range w {
		if _, err := r.cd.Decide(context.Background(), j, r.pub); err != nil {
			t.Fatal(err)
		}
	}
	r.signs(w, 1)
	return r
}

// mark marks generation 1 compromised in the guards (successor 2 registered), without activating it.
func (r *renewRig) mark(guards ...*Guard) {
	r.t.Helper()
	r.candidate(guards...)
	r.step(btcTreeID, KeysetMarkCompromised, 1, func(c *KeysetChange) { c.Successor, c.Caps = 2, map[string]string{"BTC": "3000000"} }, guards...)
}

// k is the owner's cancel of coins 1 and 2 to generation 1's shard, under the intent id and not_after, its jobs named id, id.1.
func (r *renewRig) k(id, intentID string, notAfter int64) []signjob.Job {
	var sum uint64
	for _, in := range r.ins {
		sum += in.Value
	}
	p := btc.Payload{Version: 2, Inputs: r.ins, Outputs: []btc.PayloadOutput{{Address: r.hot0, Value: sum - 1000}}}
	js := r.jobs(id, signjob.Intent{Kind: "cancel", ID: intentID, PartitionID: btcPartition, To: r.hot0, Amount: "0", NotAfter: notAfter}, p)
	// as the business database hands them to the gateway (jsonb): the payload hash the guard records is of these bytes
	for i := range js {
		for _, b := range []*[]byte{&js[i].Payload, &js[i].Intent} {
			var norm string
			if err := r.biz.QueryRow(context.Background(), `SELECT $1::jsonb::text`, string(*b)).Scan(&norm); err != nil {
				r.t.Fatal(err)
			}
			*b = []byte(norm)
		}
	}
	return js
}

// renewed is the jobs again under a new job id: what EnqueueResolutionCancel enqueues (the same intent bytes for case b).
func renewed(js []signjob.Job, id string) []signjob.Job {
	out := make([]signjob.Job, len(js))
	for i, j := range js {
		j.ID = id
		if i > 0 {
			j.ID = fmt.Sprintf("%s.%d", id, i)
		}
		out[i] = j
	}
	return out
}

// reserved: the gateway reserves the job's digest (it would sign now), then the cosigner refuses it: signer_refused, nothing signed.
func (r *renewRig) reservedThenCosignerRefuses(j signjob.Job) string {
	r.t.Helper()
	v, err := r.gd.Decide(context.Background(), j, r.pub)
	if err != nil || !v.NeedSign {
		r.t.Fatalf("gateway on %s: %v", j.ID, err)
	}
	_, err = r.cd.Decide(context.Background(), j, r.pub)
	why, ok := IsRejection(err)
	if !ok {
		r.t.Fatalf("the cosigner took %s: %v", j.ID, err)
	}
	return why
}

// cosignerTakes requires the cosigner to admit every job.
func (r *renewRig) cosignerTakes(js []signjob.Job) {
	r.t.Helper()
	for _, j := range js {
		if v, err := r.cd.Decide(context.Background(), j, r.pub); err != nil || !v.NeedSign {
			r.t.Fatalf("cosigner on %s: %v", j.ID, err)
		}
	}
}

func TestParkedRenewalZone(t *testing.T) {
	ctx := context.Background()
	t.Run("gateway refusal: case a (a new intent, not_after) waits for the successor, then signs", func(t *testing.T) {
		r := newRenewRig(t)
		r.mark(r.guard, r.cos)
		// EnqueueCancel's first cancel of a send that was signed: not_after 0, so with the successor not active the gateway refuses it as expired
		k1 := r.k("cancel:withdrawal:w0:a1", "cancel:withdrawal:w0", 0)
		if why := r.rejects(k1[:1], ReasonKeyset); !strings.Contains(why, "and the intent has expired") {
			t.Fatalf("K1: %q", why)
		}
		ka := r.k("cancel:withdrawal:w0:n2:a1", "cancel:withdrawal:w0:n2:a1", r.clock().Add(24*time.Hour).Unix())
		if d := r.run(ka[0]); d.Outcome != OutcomeRetry {
			t.Fatalf("case a before the successor is active: %s %q, want a wait", d.Outcome, d.Reason)
		}
		r.activate2(r.guard, r.cos)
		r.signs(renewed(ka, "cancel:withdrawal:w0:n2:a1b"), 1)
		r.cosignerTakes(ka)
	})
	t.Run("signer_refused: case b (the same intent bytes) signs once the cosigner has the mark", func(t *testing.T) {
		r := newRenewRig(t)
		r.compromisedActive(r.guard)
		r.cos2Claimless(t)
		k := r.k("cancel:withdrawal:w1:a1", "cancel:withdrawal:w1", r.clock().Add(24*time.Hour).Unix())
		if why := r.reservedThenCosignerRefuses(k[0]); !strings.HasPrefix(why, ReasonCancelClaims+":") || !strings.Contains(why, "is not claimed by any signed intent") {
			t.Fatalf("the claimless cosigner refused with %q", why) // the reason the core sees after "signer_refused: ..." (custody parked_renew_test)
		}
		r.compromisedActive(r.cos)
		kb := renewed(k, "cancel:withdrawal:w1:n2:a1")
		// the gateway's reservation for the digest has no signature: inside the sign timeout it is another worker's; after it, signed again
		if _, err := r.gd.Decide(ctx, kb[0], r.pub); err == nil {
			t.Fatal("the renewal was admitted inside the sign timeout of the refused reservation")
		}
		r.advance(r.cfg.SignTimeout + time.Second)
		r.signs(kb, 1)
		r.cosignerTakes(kb)
	})
	t.Run("signer_refused with not_after passed, the successor active: case b signs", func(t *testing.T) {
		r := newRenewRig(t)
		r.compromisedActive(r.guard)
		r.mark(r.cos)
		k := r.k("cancel:withdrawal:w0:a1", "cancel:withdrawal:w0", r.clock().Add(time.Hour).Unix())
		v, err := r.gd.Decide(ctx, k[0], r.pub)
		if err != nil || !v.NeedSign {
			t.Fatal(err)
		}
		if _, err := r.cd.Decide(ctx, k[0], r.pub); err == nil {
			t.Fatal("the cosigner without the successor admitted the cancel")
		} else if _, rej := IsRejection(err); rej {
			t.Fatalf("before not_after the cosigner waits, it does not refuse: %v", err)
		}
		r.advance(2 * time.Hour)
		if _, err := r.cd.Decide(ctx, k[0], r.pub); err == nil {
			t.Fatal("admitted")
		} else if why, rej := IsRejection(err); !rej || !strings.Contains(why, "expired") {
			t.Fatalf("after not_after: %v", err)
		}
		r.activate2(r.cos)
		kb := renewed(k, "cancel:withdrawal:w0:n2:a1")
		r.signs(kb, 1) // not_after passed long ago: read only while the successor is not active
		r.cosignerTakes(kb)
	})
	t.Run("the same with the successor not active: refused, renewed again later, signs", func(t *testing.T) {
		r := newRenewRig(t)
		r.compromisedActive(r.guard)
		r.mark(r.cos)
		k := r.k("cancel:withdrawal:w0:a1", "cancel:withdrawal:w0", r.clock().Add(time.Hour).Unix())
		if v, err := r.gd.Decide(ctx, k[0], r.pub); err != nil || !v.NeedSign {
			t.Fatal(err)
		}
		r.advance(2 * time.Hour)
		r.cosignerRefuses(t, k[0])
		kb := renewed(k, "cancel:withdrawal:w0:n2:a1")
		r.signs(kb[:1], 1) // the gateway: the stale reservation is signed again
		r.cosignerRefuses(t, kb[0])
		r.activate2(r.cos)
		kc := renewed(k, "cancel:withdrawal:w0:n3:a1")
		if d := r.run(kc[0]); d.Outcome != OutcomeReplayed { // signed for the last renewal: the same signature again, never a second one
			t.Fatalf("input 0 of the second renewal: %s %q", d.Outcome, d.Reason)
		}
		r.signs(kc[1:], 1)
		r.cosignerTakes(kc)
	})
	t.Run("two inputs, input 0 done and input 1 refused: case b replays input 0 and signs input 1", func(t *testing.T) {
		r := newRenewRig(t)
		r.compromisedActive(r.guard)
		k := r.k("cancel:withdrawal:w0:a1", "cancel:withdrawal:w0", r.clock().Add(time.Hour).Unix())
		r.cosignerTakes(k[:1]) // the cosigner has no mark yet and holds the claims: a cancel of its own claims, as always
		d0 := r.run(k[0])
		if d0.Outcome != OutcomeSigned {
			t.Fatalf("input 0: %s %q", d0.Outcome, d0.Reason)
		}
		r.mark(r.cos)
		if v, err := r.gd.Decide(ctx, k[1], r.pub); err != nil || !v.NeedSign {
			t.Fatal(err)
		}
		r.advance(2 * time.Hour)
		r.cosignerRefuses(t, k[1])
		r.activate2(r.cos)
		kb := renewed(k, "cancel:withdrawal:w0:n2:a1")
		b0 := r.run(kb[0])
		if b0.Outcome != OutcomeReplayed || string(b0.Sig) != string(d0.Sig) {
			t.Fatalf("input 0 again: %s, the same signature %v", b0.Outcome, string(b0.Sig) == string(d0.Sig))
		}
		r.signs(kb[1:], 1)
		r.cosignerTakes(kb)
	})
	t.Run("attempt 1 signer_refused, attempt 2 a new intent refused by the gateway: attempt 1's intent signs", func(t *testing.T) {
		r := newRenewRig(t)
		r.compromisedActive(r.guard)
		r.cos2Claimless(t)
		k := r.k("cancel:withdrawal:w1:a1", "cancel:withdrawal:w1", r.clock().Add(24*time.Hour).Unix())
		if why := r.reservedThenCosignerRefuses(k[0]); !strings.Contains(why, "is not claimed by any signed intent") {
			t.Fatalf("the claimless cosigner refused with %q", why)
		}
		// a new intent at the same coins: the gateway holds them for attempt 1's intent
		k2 := r.k("cancel:withdrawal:w1:n2:a1", "cancel:withdrawal:w1:n2:a1", r.clock().Add(24*time.Hour).Unix())
		if d := r.run(k2[0]); d.Outcome != OutcomeRejected || !strings.HasPrefix(d.Reason, zoneSecondIntentReason) {
			t.Fatalf("a second intent at the cancel's coins: %s %q, want %q", d.Outcome, d.Reason, zoneSecondIntentReason)
		}
		r.compromisedActive(r.cos)
		r.advance(r.cfg.SignTimeout + time.Second)
		kb := renewed(k, "cancel:withdrawal:w1:n3:a1")
		r.signs(kb, 1)
		r.cosignerTakes(kb)
	})
}

// cos2Claimless makes the cosigner a guard that never saw the withdrawal (no claim) and has no mark: it refuses the cancel (EveryPairOfViews).
func (r *renewRig) cos2Claimless(t *testing.T) {
	r.cos = mustGuard(t, r.harness)
	r.cd = NewDecider(r.cfg, r.gw.codecs, r.cos, ModeCosigner, r.clock)
}

// cosignerRefuses requires the cosigner to refuse the job as the keyset lag past not_after.
func (r *renewRig) cosignerRefuses(t *testing.T, j signjob.Job) {
	t.Helper()
	if _, err := r.cd.Decide(context.Background(), j, r.pub); err == nil {
		t.Fatalf("the cosigner admitted %s", j.ID)
	} else if why, rej := IsRejection(err); !rej || !strings.HasPrefix(why, ReasonKeyset+":") || !strings.Contains(why, "and the intent has expired") {
		t.Fatalf("the cosigner on %s: %v, want the keyset lag past not_after", j.ID, err)
	}
}

// zoneSecondIntentReason is how the gateway refuses a new cancel intent at coins an earlier cancel intent holds (the reason custody's tests use).
const zoneSecondIntentReason = "replay_intent_conflict: digest was signed for intent "

// A compromised key's cancel of coins a drain claimed is refused for good (the reason custody's tests use for "never renewed").
func TestParkedRenewalZoneDrainClaimIsPermanent(t *testing.T) {
	r := newBTCGenRig(t)
	ins := coins100(1)
	r.signs(r.wd1("w0", ins), 1)
	r.compromisedActive()
	r.signs(r.drainOf("d0", coins100(2)), 1)
	why := r.rejects(r.cancelOf("n0", coins100(2), r.hot0), ReasonKeyset)
	if !strings.Contains(why, "is claimed by a drain") {
		t.Fatalf("%q", why)
	}
	r.advance(48 * time.Hour)
	if why2 := r.rejects(r.cancelOf("n1", coins100(2), r.hot0), ReasonKeyset); !strings.Contains(why2, "is claimed by a drain") {
		t.Fatalf("later: %q", why2)
	}
}

// normJobs gives the jobs as the business database hands them to the gateway (jsonb), so a decision outside RunOnce records the same payload hash.
func normJobs(h *harness, js ...signjob.Job) []signjob.Job {
	h.t.Helper()
	for i := range js {
		for _, b := range []*[]byte{&js[i].Payload, &js[i].Intent} {
			var norm string
			if err := h.biz.QueryRow(context.Background(), `SELECT $1::jsonb::text`, string(*b)).Scan(&norm); err != nil {
				h.t.Fatal(err)
			}
			*b = []byte(norm)
		}
	}
	return js
}

// EVM, case b: the cosigner refused the compromised generation's cancel as expired (the successor not active there); once it is, the same job bytes under a
// new job id are signed by the gateway (its stale reservation) and taken by the cosigner, not_after long past. The core renews EVM cancels as case b on
// this test (custody.EnqueueResolutionCancel); case a is the renewal EnqueueCancel already makes.
func TestParkedRenewalZoneEVMCaseB(t *testing.T) {
	ctx := context.Background()
	r := newKSRig(t)
	cos := mustGuard(t, r.harness)
	cd := NewDecider(r.cfg, r.gw.codecs, cos, ModeCosigner, r.clock)
	gd := NewDecider(r.cfg, r.gw.codecs, r.guard, ModeGateway, r.clock)
	pub := r.signer.PublicKey()
	w := normJobs(r.harness, r.withdrawalShard1("w0", 100, 0))[0]
	if _, err := cd.Decide(ctx, w, pub); err != nil {
		t.Fatal(err)
	}
	r.mustSign(w)
	r.compromised(r.guard)
	r.candidate(testShardID, 2, addrG2, cos)
	r.step(testShardID, KeysetMarkCompromised, 1, func(c *KeysetChange) { c.Successor = 2; ethCaps("5000", "5000000")(c) }, cos)
	k := normJobs(r.harness, r.cancelJob("n0", 0))[0]
	if v, err := gd.Decide(ctx, k, pub); err != nil || !v.NeedSign {
		t.Fatalf("gateway: %v", err)
	}
	if _, err := cd.Decide(ctx, k, pub); !errors.Is(err, ErrKeysetLag) {
		t.Fatalf("cosigner before not_after: %v, want a wait", err)
	}
	r.advance(2 * time.Hour)
	if _, err := cd.Decide(ctx, k, pub); err == nil {
		t.Fatal("admitted")
	} else if why, rej := IsRejection(err); !rej || !strings.Contains(why, "expired") {
		t.Fatalf("cosigner after not_after: %v", err)
	}
	r.step(testShardID, KeysetActivate, 2, nil, cos)
	kb := k
	kb.ID = k.ID + ":n2"
	r.mustSign(kb)
	if v, err := cd.Decide(ctx, kb, pub); err != nil || !v.NeedSign {
		t.Fatalf("cosigner on the renewal: %v", err)
	}
}
