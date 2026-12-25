package cosigner_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
	wire "github.com/ws4charlie/quorum-vault/mpc-party/api/cosigner"
)

// The anchor rule (VB3) in party B, with its own guard database: the same decider as the gateway, so the same rule. A rogue gateway cannot get a
// disjoint transaction for an anchored intent, a cancel without its anchor, or an input another intent holds past it.

// payWith pays 100_000 to e.other from ins with the fee fee (the change to the omnibus shard), asking for the anchor rule.
func (e *btcEnv) payWith(fee uint64, ins ...btc.PayloadInput) btc.Payload {
	var sum uint64
	for _, in := range ins {
		sum += in.Value
	}
	return btc.Payload{Version: 2, AnchorRule: true, Inputs: ins, Outputs: []btc.PayloadOutput{{Address: e.other, Value: 100_000}, {Address: e.hot0, Value: sum - 100_000 - fee}}}
}

func (e *btcEnv) allowAll(id string, in signjob.Intent, p btc.Payload) {
	e.t.Helper()
	for i := range p.Inputs {
		e.allow(e.request(id, in, p, i, nil))
	}
}

func TestCosignerBTCAnchorRule(t *testing.T) {
	e := newBTCEnv(t)
	in := wd("w1", e.other)
	a, x, free := bin(1, 150_000, 1, 0), bin(2, 150_000, 1, 0), bin(9, 160_000, 1, 0)
	e.allowAll("w1", in, e.payWith(20_000, a, x))
	held := bin(5, 150_000, 1, 0)
	e.allowAll("w2", wd("w2", e.other), e.payWith(20_000, held, bin(6, 150_000, 1, 0)))

	e.refuse(e.request("m1", in, e.payWith(25_000, x, free), 0, nil), gateway.ReasonAnchor)                                      // no anchor
	e.refuse(e.request("m2", in, e.payWith(25_000, bin(7, 150_000, 1, 0), bin(8, 150_000, 1, 0)), 0, nil), gateway.ReasonAnchor) // disjoint
	e.refuse(e.request("m3", in, e.payWith(25_000, a, held), 0, nil), gateway.ReasonNonceTaken)                                  // another intent's input
	e.refuse(e.request("m4", in, e.payWith(20_000, a, free), 0, nil), gateway.ReasonFeeNotHigher)                                // equal fee
	e.allowAll("r1", in, e.payWith(25_000, a, free))                                                                             // the anchor and a free input

	cancel := func(id string, ins ...btc.PayloadInput) wire.Request {
		var sum uint64
		for _, i := range ins {
			sum += i.Value
		}
		p := btc.Payload{Version: 2, Inputs: ins, Outputs: []btc.PayloadOutput{{Address: e.hot0, Value: sum - 10_000}}}
		return e.request(id, signjob.Intent{Kind: "cancel", ID: "cancel-" + id, To: e.hot0, Amount: "0"}, p, 0, nil)
	}
	e.refuse(cancel("k1", x, free), gateway.ReasonCancelClaims) // without the anchor
	e.allow(cancel("k2", a, free))                              // x (gone) left out
}

// An intent party B recorded without the anchor rule keeps the same-set rule; that is also what a party of the version before applies to every intent.
func TestCosignerBTCPreUpgradeIntentKeepsTheSameSet(t *testing.T) {
	e := newBTCEnv(t)
	in := wd("w1", e.other)
	p := e.pay(150_000, 150_000, e.other, 180_000)
	e.allowAll("w1", in, p)
	e.refuse(e.request("r1", in, e.payWith(25_000, p.Inputs[0], bin(9, 150_000, 1, 0)), 0, nil), gateway.ReasonNonceChanged)
}

// prevPayload is the Bitcoin payload as a zone party of the version before VB3 decodes it: the same fields, without anchor_rule, read strictly.
type prevPayload struct {
	Version    int32               `json:"version"`
	LockTime   uint32              `json:"locktime"`
	Inputs     []btc.PayloadInput  `json:"inputs"`
	Outputs    []btc.PayloadOutput `json:"outputs"`
	FeeCapsSeq int64               `json:"fee_caps_seq,omitempty"`
}

// A mixed-version zone fails closed: a party that was not upgraded refuses any payload that asks for the anchor rule, so it signs no anchored digest
// (neither the first nor a replacement with another input set), and the business side may turn anchor mode on only once every party runs this version.
// A payload that does not ask is byte for byte what it was, and the party of the version before reads it as before.
func TestCosignerBTCMixedVersionZoneFailsClosed(t *testing.T) {
	e := newBTCEnv(t)
	strict := func(p btc.Payload) error {
		raw, _ := p.Encode()
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var old prevPayload
		return dec.Decode(&old)
	}
	if err := strict(e.payWith(20_000, bin(1, 150_000, 1, 0), bin(2, 150_000, 1, 0))); err == nil {
		t.Fatal("a party of the version before reads an anchor-rule payload")
	}
	if err := strict(e.pay(150_000, 150_000, e.other, 180_000)); err != nil {
		t.Fatalf("a payload without the anchor rule changed for a party of the version before: %v", err)
	}
}
