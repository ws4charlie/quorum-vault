package gateway

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// The anchor rule (VB3, design §1): an intent whose first digest asks for it (anchor_rule) is anchored at that digest's input 0. Every later digest spends
// the anchor as input 0 under the same sender, may take inputs nobody holds, never one another intent holds, and pays more than every earlier digest. A
// cancel of it spends the anchor and any of its other inputs. An intent recorded without it keeps the same-set rule.

func anchored(p btc.Payload) btc.Payload { p.AnchorRule = true; return p }

// withInputs is p with other inputs and the change set so the fee is fee (the payment stays 100_000).
func (b *btcH) withInputs(p btc.Payload, fee uint64, ins ...btc.PayloadInput) btc.Payload {
	q := p
	q.Inputs = append([]btc.PayloadInput{}, ins...)
	var sum uint64
	for _, in := range ins {
		sum += in.Value
	}
	q.Outputs = []btc.PayloadOutput{p.Outputs[0], {Address: b.hot0, Value: sum - 100_000 - fee}}
	return q
}

func (b *btcH) anchorOf(intentID string) string {
	b.t.Helper()
	var a *string
	if err := b.guardDB.QueryRow(context.Background(), `SELECT anchor FROM signed_intents WHERE intent_id=$1`, intentID).Scan(&a); err != nil {
		b.t.Fatal(err)
	}
	if a == nil {
		return ""
	}
	return *a
}

func (b *btcH) claimOwner(claim string) string {
	b.t.Helper()
	var id string
	if err := b.guardDB.QueryRow(context.Background(), `SELECT intent_id FROM exclusive_claims WHERE chain=$1 AND claim=$2`, btcChain, claim).Scan(&id); err != nil {
		return ""
	}
	return id
}

func op(in btc.PayloadInput) string { return fmt.Sprintf("%s:%d", in.TxID, in.Vout) }

func TestBTCAnchorReplacementTakesAFreeInput(t *testing.T) {
	b := newBTCHarness(t)
	in := wdIntent("w1", b.other, 100_000)
	a, x := btcIn(1, 0, 150_000, 1, 0), btcIn(2, 0, 150_000, 1, 0)
	p := anchored(b.withInputs(b.twoInputs(150_000, 150_000, b.other, 0), 20_000, a, x))
	b.mustSignAll(b.jobs("w1", in, p, "auto"))
	if got := b.anchorOf("w1"); got != op(a) {
		t.Fatalf("anchor %q, want %q", got, op(a))
	}

	// x is gone from the chain: the replacement keeps the anchor and takes a free input instead, for a higher fee. Signed, both inputs.
	free := btcIn(9, 0, 160_000, 1, 0)
	r1 := anchored(b.withInputs(p, 25_000, a, free))
	b.mustSignAll(b.jobs("r1", in, r1, "auto"))
	if got := b.claimOwner(op(free)); got != "w1" {
		t.Fatalf("the free input is held by %q, not the intent", got)
	}
	// Every earlier input stays the intent's: a later digest may spend x again, if it pays more than every earlier one.
	r2 := anchored(b.withInputs(p, 26_000, a, x, free))
	b.mustSignAll(b.jobs("r2", in, r2, "auto"))
	// A digest without anchor_rule is still judged by the anchor the intent recorded.
	r3 := b.withInputs(p, 27_000, a, free)
	b.mustSignAll(b.jobs("r3", in, r3, "auto"))
}

func TestBTCAnchorRefusals(t *testing.T) {
	b := newBTCHarness(t)
	in := wdIntent("w1", b.other, 100_000)
	a, x := btcIn(1, 0, 150_000, 1, 0), btcIn(2, 0, 150_000, 1, 0)
	p := anchored(b.withInputs(b.twoInputs(150_000, 150_000, b.other, 0), 20_000, a, x))
	b.mustSignAll(b.jobs("w1", in, p, "auto"))
	held := btcIn(5, 0, 150_000, 1, 0) // another intent's input
	b.mustSignAll(b.jobs("w2", wdIntent("w2", b.other, 100_000), anchored(b.withInputs(p, 20_000, held, btcIn(6, 0, 150_000, 1, 0))), "auto"))

	free := btcIn(9, 0, 150_000, 1, 0)
	// The anchor missing, or not input 0.
	b.mustRefuse(b.jobs("m1", in, anchored(b.withInputs(p, 25_000, x, free)), "auto")[0], ReasonAnchor)
	b.mustRefuse(b.jobs("m2", in, anchored(b.withInputs(p, 25_000, free, a)), "auto")[0], ReasonAnchor)
	// The attack: a disjoint transaction for the intent (it could confirm next to the first and pay the withdrawal twice).
	b.mustRefuse(b.jobs("m3", in, anchored(b.withInputs(p, 25_000, btcIn(7, 0, 150_000, 1, 0), btcIn(8, 0, 150_000, 1, 0))), "auto")[0], ReasonAnchor)
	// An input another intent holds.
	b.mustRefuse(b.jobs("m4", in, anchored(b.withInputs(p, 25_000, a, held)), "auto")[0], ReasonNonceTaken)
	// A fee that is not higher than every earlier digest's: equal, lower.
	b.mustRefuse(b.jobs("m5", in, anchored(b.withInputs(p, 20_000, a, free)), "auto")[0], ReasonFeeNotHigher)
	b.mustRefuse(b.jobs("m6", in, anchored(b.withInputs(p, 19_000, a, free)), "auto")[0], ReasonFeeNotHigher)
	// None of the refused digests took the free input.
	if got := b.claimOwner(op(free)); got != "" {
		t.Fatalf("a refused digest left the free input held by %q", got)
	}
	// A cancel takes no anchor of its own.
	cp := btc.Payload{Version: 2, AnchorRule: true, Inputs: []btc.PayloadInput{a, x}, Outputs: []btc.PayloadOutput{{Address: b.hot0, Value: 290_000}}}
	b.mustRefuse(b.jobs("k1", signjob.Intent{Kind: "cancel", ID: "cancel-k1", PartitionID: btcPartition, To: b.hot0, Amount: "0"}, cp)[0], ReasonAnchor)
}

// A cancel of an anchored intent spends the anchor and may leave out an input (one gone from the chain); it takes what it spends, and the intent
// cannot be signed again. Without the anchor it is refused.
func TestBTCAnchorCancelIsASubsetWithTheAnchor(t *testing.T) {
	b := newBTCHarness(t)
	in := wdIntent("w1", b.other, 100_000)
	a, x, y := btcIn(1, 0, 150_000, 1, 0), btcIn(2, 0, 150_000, 1, 0), btcIn(3, 0, 150_000, 1, 0)
	p := anchored(b.withInputs(b.twoInputs(150_000, 150_000, b.other, 0), 20_000, a, x))
	b.mustSignAll(b.jobs("w1", in, p, "auto"))
	b.mustSignAll(b.jobs("r1", in, anchored(b.withInputs(p, 25_000, a, y)), "auto")) // the intent holds a, x, y
	cancel := func(id string, ins ...btc.PayloadInput) []signjob.Job {
		var sum uint64
		for _, i := range ins {
			sum += i.Value
		}
		cp := btc.Payload{Version: 2, Inputs: ins, Outputs: []btc.PayloadOutput{{Address: b.hot0, Value: sum - 10_000}}}
		return b.jobs(id, signjob.Intent{Kind: "cancel", ID: "cancel-" + id, PartitionID: btcPartition, To: b.hot0, Amount: "0"}, cp)
	}
	b.mustRefuse(cancel("k1", x, y)[0], ReasonCancelClaims)                           // no anchor
	b.mustRefuse(cancel("k2", a, btcIn(30, 0, 150_000, 1, 0))[0], ReasonCancelClaims) // an input nobody claimed
	b.mustSignAll(cancel("k3", a, y))                                                 // x left out
	if got := b.claimOwner(op(a)); got != "cancel-k3" {
		t.Fatalf("the anchor is held by %q after the cancel", got)
	}
	if got := b.claimOwner(op(x)); got != "w1" {
		t.Fatalf("the input the cancel left out is held by %q", got)
	}
	b.mustRefuse(b.jobs("r2", in, anchored(b.withInputs(p, 30_000, a, x)), "auto")[0], ReasonNonceCancel)
}

// An intent recorded without the anchor rule (every intent before the upgrade, and one whose first digest did not ask) keeps the same-set rule, also
// when a later digest asks for the anchor rule, and its cancel spends exactly its inputs.
func TestBTCPreUpgradeIntentKeepsTheSameSet(t *testing.T) {
	b := newBTCHarness(t)
	in := wdIntent("w1", b.other, 100_000)
	a, x := btcIn(1, 0, 150_000, 1, 0), btcIn(2, 0, 150_000, 1, 0)
	p := b.withInputs(b.twoInputs(150_000, 150_000, b.other, 0), 20_000, a, x)
	b.mustSignAll(b.jobs("w1", in, p, "auto"))
	if got := b.anchorOf("w1"); got != "" {
		t.Fatalf("anchor %q recorded for an intent that did not ask", got)
	}
	free := btcIn(9, 0, 150_000, 1, 0)
	b.mustRefuse(b.jobs("r1", in, b.withInputs(p, 25_000, a, free), "auto")[0], ReasonNonceChanged)
	b.mustRefuse(b.jobs("r2", in, anchored(b.withInputs(p, 25_000, a, free)), "auto")[0], ReasonNonceChanged)
	cp := btc.Payload{Version: 2, Inputs: []btc.PayloadInput{a}, Outputs: []btc.PayloadOutput{{Address: b.hot0, Value: 140_000}}}
	b.mustRefuse(b.jobs("k1", signjob.Intent{Kind: "cancel", ID: "cancel-k1", PartitionID: btcPartition, To: b.hot0, Amount: "0"}, cp)[0], ReasonCancelClaims)
}

// A consolidation (and a sweep) records its anchor, but its amount is the sum of its inputs, so a replacement keeps the same set. A bad input there is
// left out by a cancel that spends the anchor.
func TestBTCAnchoredConsolidationKeepsTheSameSetButItsCancelMayLeaveOut(t *testing.T) {
	b := newBTCHarness(t)
	a, x, y := btcIn(21, 0, 80_000, 1, 0), btcIn(22, 0, 80_000, 1, 0), btcIn(23, 0, 80_000, 1, 0)
	co := btc.Payload{Version: 2, AnchorRule: true, Inputs: []btc.PayloadInput{a, x, y}, Outputs: []btc.PayloadOutput{{Address: b.hot0, Value: 239_000}}}
	in := signjob.Intent{Kind: "consolidate", ID: "c1", To: b.hot0, Amount: "240000"}
	b.mustSignAll(b.jobs("c1", in, co))
	if got := b.anchorOf("c1"); got != op(a) {
		t.Fatalf("anchor %q", got)
	}
	swap := btc.Payload{Version: 2, AnchorRule: true, Inputs: []btc.PayloadInput{a, x, btcIn(24, 0, 80_000, 1, 0)}, Outputs: []btc.PayloadOutput{{Address: b.hot0, Value: 238_000}}}
	b.mustRefuse(b.jobs("c1r", in, swap)[0], ReasonNonceChanged)
	cp := btc.Payload{Version: 2, Inputs: []btc.PayloadInput{x, y}, Outputs: []btc.PayloadOutput{{Address: b.hot0, Value: 150_000}}}
	b.mustRefuse(b.jobs("k1", signjob.Intent{Kind: "cancel", ID: "cancel-k1", PartitionID: btcPartition, To: b.hot0, Amount: "0"}, cp)[0], ReasonCancelClaims)
	cp.Inputs = []btc.PayloadInput{a, y} // x gone: left out
	b.mustSignAll(b.jobs("k2", signjob.Intent{Kind: "cancel", ID: "cancel-k2", PartitionID: btcPartition, To: b.hot0, Amount: "0"}, cp))
}

// VB3-fix4 (P2). The gateway commits a replacement's claims before the rest of the group signs: when the group stops (a cosigner refuses, a signer
// fails, only some inputs signed), the free input stays held by the intent. Another owner's spend of it is refused, so core keeps it reserved for the
// owner (chain/btc TestDropUnsentReplacementThenCancelSpendsWhatTheZoneHolds); the intent's next replacement reuses it and is signed.
func TestBTCAnchorFreeInputStaysTheIntentsAfterAPartialGroup(t *testing.T) {
	b := newBTCHarness(t)
	in := wdIntent("w1", b.other, 100_000)
	a, x := btcIn(1, 0, 150_000, 1, 0), btcIn(2, 0, 150_000, 1, 0)
	p := anchored(b.withInputs(b.twoInputs(150_000, 150_000, b.other, 0), 20_000, a, x))
	b.mustSignAll(b.jobs("w1", in, p, "auto"))
	free := btcIn(9, 0, 160_000, 1, 0)
	r1 := b.jobs("r1", in, anchored(b.withInputs(p, 25_000, a, free)), "auto")
	b.mustSignAll(r1[:1]) // the group stops after the first input
	if got := b.claimOwner(op(free)); got != "w1" {
		t.Fatalf("the free input is held by %q after the partial group", got)
	}
	b.mustRefuse(b.jobs("w2", wdIntent("w2", b.other, 100_000), anchored(b.withInputs(p, 20_000, free, btcIn(6, 0, 150_000, 1, 0))), "auto")[0], ReasonNonceTaken)
	b.mustSignAll(b.jobs("r2", in, anchored(b.withInputs(p, 26_000, a, free)), "auto"))
}

// VB3b Z2. A digest the gateway admitted (its claims are taken) whose signer then failed is retried and refused before replay (here: no valid
// approval). The refusal says the claims stand ([claims held]), so the core keeps the transaction's free inputs reserved. A refusal of a digest never
// reserved carries no such note.
func TestBTCRefusalOfAReservedDigestSaysTheClaimsAreHeld(t *testing.T) {
	b := newBTCHarness(t)
	in := wdIntent("w1", b.other, 100_000)
	a, x := btcIn(1, 0, 150_000, 1, 0), btcIn(2, 0, 150_000, 1, 0)
	p := anchored(b.withInputs(b.twoInputs(150_000, 150_000, b.other, 0), 20_000, a, x))
	b.mustSignAll(b.jobs("w1", in, p, "auto"))
	free := btcIn(9, 0, 160_000, 1, 0)
	r1 := anchored(b.withInputs(p, 25_000, a, free))
	b.tree.fail.Store(true)
	if d := b.run(b.jobs("r1", in, r1, "auto")[0]); d.Outcome == OutcomeSigned || d.Outcome == OutcomeRejected {
		t.Fatalf("the failing signer: %s %s", d.Outcome, d.Reason)
	}
	b.tree.fail.Store(false)
	if got := b.claimOwner(op(free)); got != "w1" {
		t.Fatalf("the admitted digest's free input is held by %q", got)
	}
	// The retry, without a valid approval: refused, and the reason says the claims stand.
	retry := b.jobs("r1b", in, r1)[0]
	d := b.run(retry)
	if d.Outcome != OutcomeRejected || !strings.HasPrefix(d.Reason, ReasonApprovals+":") || !strings.HasSuffix(d.Reason, signjob.ClaimsHeldNote) {
		t.Fatalf("the retry: %s %q", d.Outcome, d.Reason)
	}
	// A digest never reserved, refused the same way: no note.
	r2 := anchored(b.withInputs(p, 26_000, a, btcIn(8, 0, 160_000, 1, 0)))
	if d := b.run(b.jobs("r2", in, r2)[0]); d.Outcome != OutcomeRejected || strings.Contains(d.Reason, signjob.ClaimsHeldNote) {
		t.Fatalf("a fresh digest: %s %q", d.Outcome, d.Reason)
	}
	// VB3b-fix0 4: the structured mark on the job row, which alone lets the core release: on the fresh digest's refusal, not on the retry's.
	for id, want := range map[string]bool{"r1b": false, "r2": true} {
		j, err := signjob.Get(context.Background(), b.biz, id)
		if err != nil || j.Status != signjob.StatusRejected || j.NoClaim != want {
			t.Fatalf("job %s: %s no_claim %v (%v), want %v", id, j.Status, j.NoClaim, err, want)
		}
	}
}

// VB3b Z1. An anchored intent's replacement was admitted (its free input claimed) but never signed (the gateway's signer failed; a cosigner admits
// and never stores). The operator's cancel of the intent, from the signed version, spends the anchor and the signed version's inputs. Once the cancel
// is signed (the gateway: when it stores the signature; a cosigner: when it admits it), the intent's other claim, the free input, is released, and
// a new intent takes it. Before that the new intent is refused. In the gateway and in a cosigner.
func TestBTCAnchoredCancelReleasesTheIntentsOtherClaims(t *testing.T) {
	for _, tc := range []struct{ name, shape string }{{"gateway", "anchor+x"}, {"cosigner", "anchor+x"}, {"gateway", "anchor-alone"}, {"cosigner", "anchor-alone"}} {
		name := tc.name
		t.Run(name+"/"+tc.shape, func(t *testing.T) {
			b := newBTCHarness(t)
			var cos *Decider
			var cosGuard *Guard
			pool := b.guardDB
			decideCos := func(j signjob.Job) error {
				path, err := btc.ParsePath(j.KeyRef)
				if err != nil {
					t.Fatal(err)
				}
				key, err := b.tree.At(context.Background(), path)
				if err != nil {
					t.Fatal(err)
				}
				_, err = cos.Decide(context.Background(), j, key.PublicKey())
				return err
			}
			sign := b.mustSignAll
			refuse := b.mustRefuse
			if name == "cosigner" {
				cosGuard = mustGuard(t, b.harness)
				cos = NewDecider(b.cfg, b.gw.codecs, cosGuard, ModeCosigner, b.clock)
				pool = cosGuard.pool
				sign = func(js []signjob.Job) {
					t.Helper()
					for _, j := range js {
						if err := decideCos(j); err != nil {
							t.Fatalf("cosigner, job %s: %v", j.ID, err)
						}
					}
				}
				refuse = func(j signjob.Job, code string) {
					t.Helper()
					if why, _ := IsRejection(decideCos(j)); !strings.HasPrefix(why, code+":") {
						t.Fatalf("cosigner, job %s: %q, want %s", j.ID, why, code)
					}
				}
			}
			claim := func(c string) (string, string) {
				t.Helper()
				var id, kind string
				if err := pool.QueryRow(context.Background(), `SELECT intent_id, kind FROM exclusive_claims WHERE chain=$1 AND claim=$2`, btcChain, c).Scan(&id, &kind); err != nil {
					t.Fatal(err)
				}
				return id, kind
			}
			in := wdIntent("w1", b.other, 100_000)
			a, x := btcIn(1, 0, 150_000, 1, 0), btcIn(2, 0, 150_000, 1, 0)
			p := anchored(b.withInputs(b.twoInputs(150_000, 150_000, b.other, 0), 20_000, a, x))
			sign(b.jobs("w1", in, p, "auto"))
			free := btcIn(9, 0, 160_000, 1, 0)
			r1 := b.jobs("r1", in, anchored(b.withInputs(p, 25_000, a, free)), "auto")
			if name == "gateway" {
				b.tree.fail.Store(true)
				if d := b.run(r1[0]); d.Outcome == OutcomeSigned {
					t.Fatalf("the failing signer signed")
				}
				b.tree.fail.Store(false)
			} else {
				sign(r1[:1])
			}
			if id, kind := claim(op(free)); id != "w1" || kind == ClaimReleased {
				t.Fatalf("before the cancel the free input is %s/%s", id, kind)
			}
			other := btcIn(8, 0, 150_000, 1, 0)
			w2 := anchored(b.withInputs(p, 20_000, free, other))
			refuse(b.jobs("w2a", wdIntent("w2", b.other, 100_000), w2, "auto")[0], ReasonNonceTaken)
			// The cancel of w1, from its signed version: the anchor and x; or the release cancel of VB3b C3 (w1's send settled): the anchor alone.
			cp := btc.Payload{Version: 2, Inputs: []btc.PayloadInput{a, x}, Outputs: []btc.PayloadOutput{{Address: b.hot0, Value: 290_000}}}
			if tc.shape == "anchor-alone" {
				cp = btc.Payload{Version: 2, Inputs: []btc.PayloadInput{a}, Outputs: []btc.PayloadOutput{{Address: b.hot0, Value: 149_000}}}
			}
			sign(b.jobs("k1", signjob.Intent{Kind: "cancel", ID: "cancel-w1", PartitionID: btcPartition, To: b.hot0, Amount: "0"}, cp))
			if id, kind := claim(op(free)); id != "w1" || kind != ClaimReleased {
				t.Fatalf("after the cancel the free input is %s/%s, want released by w1", id, kind)
			}
			if id, kind := claim(op(a)); id != "cancel-w1" || kind != "cancel" {
				t.Fatalf("the anchor is %s/%s", id, kind)
			}
			// A new intent takes the released input.
			sign(b.jobs("w2", wdIntent("w2", b.other, 100_000), w2, "auto"))
			if id, kind := claim(op(free)); id != "w2" || kind != "withdrawal" {
				t.Fatalf("the free input is %s/%s, want taken by w2", id, kind)
			}
			// w1 itself cannot take it back: its anchor is the cancel's.
			refuse(b.jobs("r2", in, anchored(b.withInputs(p, 30_000, a, free)), "auto")[0], ReasonNonceCancel)
		})
	}
}
