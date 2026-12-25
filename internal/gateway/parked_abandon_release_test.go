package gateway

import (
	"context"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// PC2 B5 (option C): after an abandon of an anchored owner, the coins it left claimed are freed by the existing VB3b release cancel: R, a cancel of the
// intent that spends the anchor alone (never broadcast), or K', a subset version of the intent's cancel K. The main case is a compromised generation (the
// coins must reach the drain), so the zone must sign R and K' under it, within its cancel limits. The real decider, in the gateway's guard and in a
// cosigner's guard, kept apart.

// releaseRig: an anchored withdrawal w0 (anchor coin 1, coin 2) signed in both guards under generation 1, then generation 1 compromised, its successor
// active in both.
type releaseRig struct {
	*renewRig
	a, x btc.PayloadInput
}

func newReleaseRig(t *testing.T) *releaseRig {
	r := &releaseRig{renewRig: &renewRig{btcGenRig: newBTCGenRig(t)}}
	r.cos = mustGuard(t, r.harness)
	r.cd = NewDecider(r.cfg, r.gw.codecs, r.cos, ModeCosigner, r.clock)
	raw, _ := r.acct.PubAt(1, []uint32{1, 0})
	r.pub = mustParseCompressed(t, raw)
	r.ins = coins100(1, 2)
	r.a, r.x = r.ins[0], r.ins[1]
	p := anchored(btc.Payload{Version: 2, Inputs: r.ins, Outputs: []btc.PayloadOutput{{Address: r.any, Value: 100_000}, {Address: r.hot0, Value: 600_000 - 100_000 - 1000}}})
	w := r.jobs("w0", wdIntent("w-w0", r.any, 100_000), p, "auto")
	r.cosignerTakes(w)
	r.signs(w, 1)
	r.compromisedActive(r.guard, r.cos)
	return r
}

// cancel is a cancel of the intent "cancel-w0" spending ins, to generation 1's shard, at 1000 sats of fee.
func (r *releaseRig) cancel(id string, ins ...btc.PayloadInput) []signjob.Job {
	var sum uint64
	for _, in := range ins {
		sum += in.Value
	}
	p := btc.Payload{Version: 2, Inputs: ins, Outputs: []btc.PayloadOutput{{Address: r.hot0, Value: sum - 1000}}}
	return r.jobs(id, signjob.Intent{Kind: "cancel", ID: "cancel-w0", PartitionID: btcPartition, To: r.hot0, Amount: "0", NotAfter: r.clock().Add(24 * 3600e9).Unix()}, p)
}

// claimIn is the claim of in, in g: its intent and kind ("" when there is none).
func (r *releaseRig) claimIn(g *Guard, in btc.PayloadInput) (string, string) {
	r.t.Helper()
	var id, kind string
	err := g.pool.QueryRow(context.Background(), `SELECT intent_id, kind FROM exclusive_claims WHERE chain=$1 AND claim=$2`, btcChain, op(in)).Scan(&id, &kind)
	if err != nil {
		r.t.Fatalf("claim of %s: %v", op(in), err)
	}
	return id, kind
}

func (r *releaseRig) releasedIn(g *Guard, who string) {
	r.t.Helper()
	if id, kind := r.claimIn(g, r.x); id != "w-w0" || kind != ClaimReleased {
		r.t.Fatalf("%s: coin 2 is %s/%s, want released by w-w0", who, id, kind)
	}
	if id, kind := r.claimIn(g, r.a); id != "cancel-w0" || kind != "cancel" {
		r.t.Fatalf("%s: the anchor is %s/%s, want the cancel's", who, id, kind)
	}
}

func TestParkedAbandonReleaseUnderACompromisedGeneration(t *testing.T) {
	t.Run("R: a new cancel of the intent, the anchor alone, signs in the gateway and the cosigner; the other claim is released", func(t *testing.T) {
		r := newReleaseRig(t)
		rel := r.cancel("rel", r.a)
		r.cosignerTakes(rel)
		r.signs(rel, 1)
		r.releasedIn(r.guard, "gateway")
		r.releasedIn(r.cos, "cosigner")
		// the freed coin goes to the drain (the successor's shard), in both guards
		d := r.drainOf("d1", []btc.PayloadInput{r.x})
		r.cosignerTakes(d)
		r.signs(d, 1)
	})
	t.Run("K': the subset version of the intent's cancel K, the anchor alone, signs in both (counted once, as K)", func(t *testing.T) {
		r := newReleaseRig(t)
		k := r.cancel("k", r.a, r.x)
		r.cosignerTakes(k)
		r.signs(k, 1)
		kp := r.cancel("kp", r.a)
		r.cosignerTakes(kp)
		r.signs(kp, 1)
		if id, kind := r.claimIn(r.guard, r.a); id != "cancel-w0" || kind != "cancel" {
			t.Fatalf("the anchor is %s/%s", id, kind)
		}
	})
	t.Run("R to the successor's shard is refused: value never leaves the compromised key by a cancel", func(t *testing.T) {
		r := newReleaseRig(t)
		p := btc.Payload{Version: 2, Inputs: []btc.PayloadInput{r.a}, Outputs: []btc.PayloadOutput{{Address: r.hot2, Value: r.a.Value - 1000}}}
		r.rejects(r.jobs("rel2", signjob.Intent{Kind: "cancel", ID: "cancel-w0", PartitionID: btcPartition, To: r.hot2, Amount: "0", NotAfter: r.clock().Add(24 * 3600e9).Unix()}, p), ReasonTx)
	})
}
