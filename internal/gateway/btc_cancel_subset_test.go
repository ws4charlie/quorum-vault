package gateway

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// zoneSide drives one zone party with the real decider: the gateway (it signs, and stores each signature at Finish) or a cosigner (it admits).
type zoneSide struct {
	b      *btcH
	name   string
	sign   func(js []signjob.Job)
	refuse func(j signjob.Job, code string)
	// fail makes the next jobs reserved but not signed (the gateway's signer fails); a cosigner admits them (it never stores a signature).
	fail  func(js []signjob.Job)
	claim func(c string) (string, string)
}

func newZoneSide(t *testing.T, name string) *zoneSide {
	b := newBTCHarnessSoft(t)
	z := &zoneSide{b: b, name: name, sign: b.mustSignAll, refuse: b.mustRefuse}
	pool := b.guardDB
	z.fail = func(js []signjob.Job) {
		t.Helper()
		b.tree.fail.Store(true)
		for _, j := range js {
			if d := b.run(j); d.Outcome == OutcomeSigned || d.Outcome == OutcomeRejected {
				t.Fatalf("the failing signer, job %s: %s %s", j.ID, d.Outcome, d.Reason)
			}
		}
		b.tree.fail.Store(false)
	}
	if name == "cosigner" {
		g := mustGuard(t, b.harness)
		cos := NewDecider(b.cfg, b.gw.codecs, g, ModeCosigner, b.clock)
		pool = g.pool
		decide := func(j signjob.Job) error {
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
		z.sign = func(js []signjob.Job) {
			t.Helper()
			for _, j := range js {
				if err := decide(j); err != nil {
					t.Fatalf("cosigner, job %s: %v", j.ID, err)
				}
			}
		}
		z.fail = z.sign
		z.refuse = func(j signjob.Job, code string) {
			t.Helper()
			if why, _ := IsRejection(decide(j)); !strings.HasPrefix(why, code+":") {
				t.Fatalf("cosigner, job %s: %q, want %s", j.ID, why, code)
			}
		}
	}
	z.claim = func(c string) (string, string) {
		t.Helper()
		var id, kind string
		if err := pool.QueryRow(context.Background(), `SELECT intent_id, kind FROM exclusive_claims WHERE chain=$1 AND claim=$2`, btcChain, c).Scan(&id, &kind); err != nil {
			t.Fatal(err)
		}
		return id, kind
	}
	return z
}

func (z *zoneSide) wantClaim(t *testing.T, in btc.PayloadInput, id, kind string) {
	t.Helper()
	if gi, gk := z.claim(op(in)); gi != id || gk != kind {
		t.Fatalf("%s: %s is %s/%s, want %s/%s", z.name, op(in), gi, gk, id, kind)
	}
}

// cancelOf is a cancel payload of ins back to the shard, at fee.
func (z *zoneSide) cancelOf(fee uint64, ins ...btc.PayloadInput) btc.Payload {
	var sum uint64
	for _, in := range ins {
		sum += in.Value
	}
	return btc.Payload{Version: 2, Inputs: append([]btc.PayloadInput{}, ins...), Outputs: []btc.PayloadOutput{{Address: z.b.hot0, Value: sum - fee}}}
}

func (z *zoneSide) cancelIntent() signjob.Intent {
	return signjob.Intent{Kind: "cancel", ID: "cancel-w1", PartitionID: btcPartition, To: z.b.hot0, Amount: "0"}
}

// VB3b-fix1a/fix1b (Z3): the cancel K of an anchored intent w1 holds w1's anchor a. A version K' of K's own intent that spends a subset of what K holds
// now, a first, is signed; then K's other claims are released (the gateway when it stores the signature, a cosigner at its admit) and another intent
// takes them. The five rows of the case table, in the gateway and in a cosigner, with the real decider.
func TestBTCCancelSubsetReleasesTheCancelsOtherClaims(t *testing.T) {
	for _, side := range []string{"gateway", "cosigner"} {
		setup := func(t *testing.T) (*zoneSide, signjob.Intent, btc.Payload, btc.PayloadInput, btc.PayloadInput, btc.PayloadInput) {
			z := newZoneSide(t, side)
			b := z.b
			in := wdIntent("w1", b.other, 100_000)
			a, x := btcIn(1, 0, 150_000, 1, 0), btcIn(2, 0, 150_000, 1, 0)
			p := anchored(b.withInputs(b.twoInputs(150_000, 150_000, b.other, 0), 20_000, a, x))
			z.sign(b.jobs("w1", in, p, "auto"))
			return z, in, p, a, x, btcIn(9, 0, 160_000, 1, 0)
		}
		n := 0
		y := func(z *zoneSide, p btc.Payload, ins ...btc.PayloadInput) []signjob.Job {
			n++
			return z.b.jobs(fmt.Sprintf("w2-%d", n), wdIntent("w2", z.b.other, 100_000), anchored(z.b.withInputs(p, 20_000, ins...)), "auto")
		}
		other := btcIn(8, 0, 150_000, 1, 0)

		t.Run(side+"/row 1: v2 with F signed, K spends A+F, the release K' spends A alone", func(t *testing.T) {
			z, in, p, a, _, free := setup(t)
			z.sign(z.b.jobs("v2", in, anchored(z.b.withInputs(p, 25_000, a, free)), "auto"))
			k := z.cancelOf(10_000, a, free)
			z.sign(z.b.jobs("k", z.cancelIntent(), k))
			z.wantClaim(t, free, "cancel-w1", "cancel")
			z.refuse(y(z, p, free, other)[0], ReasonNonceCancel) // K holds F
			// K' spends A alone at a lower fee (limit 1: no fee raise for the anchor alone): signed; F released under K.
			z.sign(z.b.jobs("k1", z.cancelIntent(), z.cancelOf(1_000, a)))
			z.wantClaim(t, free, "cancel-w1", ClaimReleased)
			z.wantClaim(t, a, "cancel-w1", "cancel")
			z.sign(y(z, p, free, other))
			z.wantClaim(t, free, "w2", "withdrawal")
			// w1 can no longer be bumped (row 5: after a rollback its paid version is resent as it is).
			z.refuse(z.b.jobs("v3", in, anchored(z.b.withInputs(p, 30_000, a, btcIn(2, 0, 150_000, 1, 0))), "auto")[0], ReasonNonceCancel)
		})

		t.Run(side+"/row 2: v2 never in the zone, K spends A alone", func(t *testing.T) {
			z, _, p, a, _, free := setup(t)
			z.sign(z.b.jobs("k", z.cancelIntent(), z.cancelOf(1_000, a)))
			z.sign(y(z, p, free, other)) // F was never claimed
			z.wantClaim(t, free, "w2", "withdrawal")
		})

		t.Run(side+"/row 3: K reserved, unsigned; then signed; then K'", func(t *testing.T) {
			z, in, p, a, _, free := setup(t)
			z.sign(z.b.jobs("v2", in, anchored(z.b.withInputs(p, 25_000, a, free)), "auto"))
			k := z.b.jobs("k", z.cancelIntent(), z.cancelOf(10_000, a, free))
			z.fail(k)
			z.refuse(y(z, p, free, other)[0], ReasonNonceCancel)
			z.b.advance(z.b.cfg.SignTimeout + time.Second)                        // the gateway's reservation is stale: the retry may sign
			z.sign(z.b.jobs("kb", z.cancelIntent(), z.cancelOf(10_000, a, free))) // the retry of the same digests signs
			z.sign(z.b.jobs("k1", z.cancelIntent(), z.cancelOf(1_000, a)))
			z.wantClaim(t, free, "cancel-w1", ClaimReleased)
			z.sign(y(z, p, free, other))
		})

		t.Run(side+"/row 4: K1 spends A+x+F, K2 leaves F out and must raise the fee", func(t *testing.T) {
			z, in, p, a, x, free := setup(t)
			z.sign(z.b.jobs("v2", in, anchored(z.b.withInputs(p, 25_000, a, x, free)), "auto"))
			z.sign(z.b.jobs("k", z.cancelIntent(), z.cancelOf(10_000, a, x, free)))
			// Limit 1: a subset that is not the anchor alone raises the fee.
			z.refuse(z.b.jobs("k2low", z.cancelIntent(), z.cancelOf(9_000, a, x))[0], ReasonFeeNotHigher)
			z.sign(z.b.jobs("k2", z.cancelIntent(), z.cancelOf(11_000, a, x)))
			z.wantClaim(t, free, "cancel-w1", ClaimReleased)
			z.wantClaim(t, x, "cancel-w1", "cancel")
			// The anchor must come first, and only what K still holds: a version with F again is refused.
			z.refuse(z.b.jobs("k3", z.cancelIntent(), z.cancelOf(12_000, x, a))[0], ReasonNonceChanged)
			z.refuse(z.b.jobs("k4", z.cancelIntent(), z.cancelOf(12_000, a, free))[0], ReasonNonceChanged)
			z.sign(y(z, p, free, other))
		})

		t.Run(side+"/a non-cancel or a cancel without the anchor gets no subset", func(t *testing.T) {
			z, in, p, a, x, _ := setup(t)
			// w1 is anchored and keeps its anchor rule: a version without a is refused as before.
			z.refuse(z.b.jobs("v2", in, anchored(z.b.withInputs(p, 25_000, x, a)), "auto")[0], ReasonAnchor)
			// The cancel of a payment without the anchor rule (it holds no anchor): a subset is refused as before.
			c5, c6 := btcIn(5, 0, 150_000, 1, 0), btcIn(6, 0, 150_000, 1, 0)
			pz := z.b.withInputs(p, 20_000, c5, c6)
			pz.AnchorRule = false
			z.sign(z.b.jobs("wz", wdIntent("wz", z.b.other, 100_000), pz, "auto"))
			cz := signjob.Intent{Kind: "cancel", ID: "cancel-z", PartitionID: btcPartition, To: z.b.hot0, Amount: "0"}
			z.sign(z.b.jobs("c", cz, z.cancelOf(10_000, c5, c6)))
			z.refuse(z.b.jobs("c1", cz, z.cancelOf(1_000, c5))[0], ReasonNonceChanged)
		})
	}
}

// VB3b-fix1b limit 3: no stale reservation comes back. After K' released F, a retry of K's old digest that spends F is refused (nonce_cancel):
// K reserved but unsigned; the same with F already taken by another intent; and the unsigned input of a partly signed K. In both parties.
func TestBTCCancelSubsetRetryOfAReleasedDigestIsRefused(t *testing.T) {
	for _, side := range []string{"gateway", "cosigner"} {
		for _, c := range []string{"reserved", "taken by Y", "partly signed"} {
			t.Run(side+"/"+c, func(t *testing.T) {
				z := newZoneSide(t, side)
				b := z.b
				in := wdIntent("w1", b.other, 100_000)
				a, x := btcIn(1, 0, 150_000, 1, 0), btcIn(2, 0, 150_000, 1, 0)
				p := anchored(b.withInputs(b.twoInputs(150_000, 150_000, b.other, 0), 20_000, a, x))
				z.sign(b.jobs("w1", in, p, "auto"))
				free := btcIn(9, 0, 160_000, 1, 0)
				z.sign(b.jobs("v2", in, anchored(b.withInputs(p, 25_000, a, free)), "auto"))
				k := b.jobs("k", z.cancelIntent(), z.cancelOf(10_000, a, free))
				switch c {
				case "partly signed":
					z.sign(k[:1])
					z.fail(k[1:])
				default:
					z.fail(k)
				}
				z.sign(b.jobs("k1", z.cancelIntent(), z.cancelOf(1_000, a)))
				z.wantClaim(t, free, "cancel-w1", ClaimReleased)
				if c == "taken by Y" {
					z.sign(b.jobs("y", wdIntent("w2", b.other, 100_000), anchored(b.withInputs(p, 20_000, free, btcIn(8, 0, 150_000, 1, 0))), "auto"))
				}
				retry := b.jobs("kr", z.cancelIntent(), z.cancelOf(10_000, a, free))
				z.refuse(retry[1], ReasonNonceCancel)
				if c != "partly signed" {
					z.refuse(retry[0], ReasonNonceCancel)
				}
			})
		}
	}
}
