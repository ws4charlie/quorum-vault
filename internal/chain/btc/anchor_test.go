package btc

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

func anchorEnv(t *testing.T) *wEnv {
	return newWEnvWith(t, func(c *Config) { c.AnchorMode = true })
}

func (e *wEnv) replaceGone(kind, id string) (chain.UnsignedTx, []chain.MissingInput, error) {
	var u chain.UnsignedTx
	var gone []chain.MissingInput
	err := e.commit(func(tx pgx.Tx) (err error) {
		u, gone, err = e.a.ReplaceGoneInputs(context.Background(), tx, kind, id)
		return
	})
	return u, gone, err
}

// Off by default: input 0 is the oldest and the payload asks for no anchor rule.
func TestAnchorModeOffBuildsAsBefore(t *testing.T) {
	e := newWEnv(t)
	a, b := e.fund(100_000), e.fund(100_000)
	e.node.depth[b+":0"] = 50
	u, err := e.build("w1", 150_000, true)
	if err != nil {
		t.Fatal(err)
	}
	p := e.payload(u)
	if p.AnchorRule || p.Inputs[0].TxID != a {
		t.Fatalf("anchor_rule %v, input 0 %s", p.AnchorRule, p.Inputs[0].TxID)
	}
}

// With anchor mode on, the deepest input is input 0 and the payload asks for the rule; with no input deep enough it is built without it.
func TestAnchorModePutsTheDeepestInputFirst(t *testing.T) {
	e := anchorEnv(t)
	a, b, c := e.fund(60_000), e.fund(60_000), e.fund(60_000)
	e.node.depth[a+":0"], e.node.depth[b+":0"], e.node.depth[c+":0"] = 3, 40, 7
	u, err := e.build("w1", 150_000, true)
	if err != nil {
		t.Fatal(err)
	}
	p := e.payload(u)
	if !p.AnchorRule || p.Inputs[0].TxID != b {
		t.Fatalf("anchor_rule %v, input 0 %s, want %s", p.AnchorRule, p.Inputs[0].TxID, b)
	}

	f := anchorEnv(t)
	x, y := f.fund(100_000), f.fund(100_000)
	f.node.depth[x+":0"], f.node.depth[y+":0"] = 1, 1 // below spend_confirmations (2)
	u, err = f.build("w1", 150_000, true)
	if err != nil {
		t.Fatal(err)
	}
	if p := f.payload(u); p.AnchorRule {
		t.Fatal("no input is deep enough, yet the payload asks for the anchor rule")
	}
}

// A non-anchor input spent by a foreign transaction is quarantined with a diff record, a free output takes its place, the anchor and the good input
// are kept, the payment is the same and the fee is higher.
func TestReplaceGoneInputsSwapsTheBadInput(t *testing.T) {
	e := anchorEnv(t)
	a, b, c := e.fund(60_000), e.fund(60_000), e.fund(60_000)
	free := e.fund(80_000)
	e.node.depth[a+":0"] = 30
	u0, err := e.build("w1", 150_000, true)
	if err != nil {
		t.Fatal(err)
	}
	p0 := e.payload(u0)
	var oldFee int64
	e.a.pool.QueryRow(context.Background(), `SELECT fee FROM btc_attempts WHERE owner_id='w1'`).Scan(&oldFee)
	e.node.spent[b+":0"] = true
	u, gone, err := e.replaceGone("withdrawal", "w1")
	if err != nil {
		t.Fatal(err)
	}
	if len(gone) != 1 || gone[0].Outpoint != b+":0" || gone[0].Why != "missing" {
		t.Fatalf("gone %+v", gone)
	}
	p := e.payload(u)
	if !p.AnchorRule || p.Inputs[0].TxID != a {
		t.Fatalf("anchor lost: %+v", p.Inputs)
	}
	ins := map[string]bool{}
	for _, in := range p.Inputs {
		ins[in.TxID] = true
	}
	if ins[b] || !ins[c] || !ins[free] {
		t.Fatalf("inputs %v: want the bad one out, the good one and the free one in", ins)
	}
	if p.Outputs[0] != p0.Outputs[0] {
		t.Fatalf("payment changed: %+v vs %+v", p.Outputs[0], p0.Outputs[0])
	}
	var fee int64
	e.a.pool.QueryRow(context.Background(), `SELECT fee FROM btc_attempts WHERE owner_id='w1' AND txid=$1`, mustTxID(t, e, u)).Scan(&fee)
	if fee <= oldFee {
		t.Fatalf("fee %d not above %d", fee, oldFee)
	}
	if got := e.diffOf(b + ":0"); got[:len(StatusQuarantined)] != StatusQuarantined {
		t.Fatalf("bad input: %s", got)
	}
	if e.status(free) != "reserved" {
		t.Fatalf("free output %s", e.status(free))
	}
}

// The anchor spent by a foreign transaction is an AnchorSpentError naming it; nothing is quarantined or built.
func TestReplaceGoneInputsAnchorSpent(t *testing.T) {
	e := anchorEnv(t)
	a, b := e.fund(100_000), e.fund(100_000)
	e.node.depth[a+":0"] = 30
	if _, err := e.build("w1", 150_000, true); err != nil {
		t.Fatal(err)
	}
	e.node.spent[a+":0"], e.node.spent[b+":0"] = true, true
	_, _, err := e.replaceGone("withdrawal", "w1")
	var as *chain.AnchorSpentError
	if !errors.As(err, &as) || as.Outpoint != a+":0" {
		t.Fatalf("err %v", err)
	}
	if e.status(b) != "reserved" || e.attemptRows() != 1 {
		t.Fatalf("something changed: %s, %d attempts", e.status(b), e.attemptRows())
	}
}

// Not anchored (mode off, a sweep kind) → ErrNotAnchored; nothing gone, or only an output of a transaction still in the mempool → ErrNothingGone; no
// free output → nothing quarantined.
func TestReplaceGoneInputsRefusals(t *testing.T) {
	e := newWEnv(t)
	e.fund(100_000)
	e.fund(100_000)
	if _, err := e.build("w1", 150_000, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.replaceGone("withdrawal", "w1"); !errors.Is(err, chain.ErrNotAnchored) {
		t.Fatalf("mode off: %v", err)
	}
	if _, _, err := e.replaceGone("rebalance", "w1"); !errors.Is(err, chain.ErrNotAnchored) {
		t.Fatalf("rebalance: %v", err)
	}

	f := anchorEnv(t)
	a, b := f.fund(100_000), f.fund(100_000)
	f.node.depth[a+":0"] = 30
	if _, err := f.build("w1", 150_000, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.replaceGone("withdrawal", "w1"); !errors.Is(err, chain.ErrNothingGone) {
		t.Fatalf("nothing gone: %v", err)
	}
	f.node.spent[b+":0"] = true
	f.node.txs[b] = 0 // its transaction is still in the mempool: not gone for good
	if _, _, err := f.replaceGone("withdrawal", "w1"); !errors.Is(err, chain.ErrNothingGone) {
		t.Fatalf("an input of a mempool transaction: %v", err)
	}
	delete(f.node.txs, b)
	if _, _, err := f.replaceGone("withdrawal", "w1"); !errors.Is(err, chain.ErrNotEnoughOutputs) {
		t.Fatalf("no free output: %v", err)
	}
	if f.status(b) != "reserved" {
		t.Fatalf("the bad input was quarantined though nothing was built: %s", f.status(b))
	}
}

// VB3-fix1. A batch that pays members of a cancelled batch again is anchored at the cancel's held output, even when another input is deeper: the zone
// checks the resend at the first digest only, and every later digest keeps only the anchor. Held output not deep enough, or the members of two cancelled
// batches in one: built without the rule.
func TestAnchoredResendBatchIsAnchoredAtTheHeldOutput(t *testing.T) {
	env := func(t *testing.T) *wEnv {
		return newWEnvWith(t, func(c *Config) { c.AnchorMode, c.MaxTxFeeSats = true, 100_000 })
	}
	resend := []BatchMember{{ID: "a", To: "", Amount: 30_000, ResendOf: "old"}, {ID: "c", To: "", Amount: 30_000}}
	withDest := func(e *wEnv, ms []BatchMember) []BatchMember {
		out := append([]BatchMember{}, ms...)
		for i := range out {
			out[i].To = e.dest
		}
		return out
	}

	e := env(t)
	other, held := e.fund(100_000), e.fund(40_000) // the held output alone cannot pay: the batch spends both
	e.node.depth[other+":0"], e.node.depth[held+":0"] = 50, 3
	e.holdFor(held, "old")
	b, err := e.buildBatch("new", withDest(e, resend), true)
	if err != nil {
		t.Fatal(err)
	}
	if p := e.payload(b.Tx); !p.AnchorRule || len(p.Inputs) != 2 || p.Inputs[0].TxID != held {
		t.Fatalf("anchor_rule %v, input 0 %s: want the held output %s", p.AnchorRule, p.Inputs[0].TxID, held)
	}
	// The held output gone (a reorganization took the cancel out): the batch is not rebuilt around it, it parks.
	e.node.spent[held+":0"] = true
	var as *chain.AnchorSpentError
	if _, _, err := e.replaceGone(OwnerKindBatch, "new"); !errors.As(err, &as) || as.Outpoint != held+":0" {
		t.Fatalf("the held output gone: %v", err)
	}

	f := env(t)
	other, held = f.fund(100_000), f.fund(100_000)
	f.node.depth[other+":0"], f.node.depth[held+":0"] = 50, 1
	f.holdFor(held, "old")
	if b, err = f.buildBatch("new", withDest(f, resend), true); err != nil {
		t.Fatal(err)
	}
	if p := f.payload(b.Tx); p.AnchorRule {
		t.Fatalf("anchored at %s though the held output is not deep enough", p.Inputs[0].TxID)
	}

	g := env(t)
	h1, h2 := g.fund(100_000), g.fund(100_000)
	g.node.depth[h1+":0"], g.node.depth[h2+":0"] = 50, 50
	g.holdFor(h1, "old")
	g.holdFor(h2, "old2")
	two := []BatchMember{{ID: "a", Amount: 30_000, ResendOf: "old"}, {ID: "b", Amount: 30_000, ResendOf: "old2"}}
	if b, err = g.buildBatch("new", withDest(g, two), true); err != nil {
		t.Fatal(err)
	}
	if p := g.payload(b.Tx); p.AnchorRule {
		t.Fatal("anchored though the batch pays the members of two cancelled batches")
	}
}

// An output of a cancel this cell signed is never swapped out by ReplaceGoneInputs, even when it is not the anchor (a batch signed before VB3-fix1):
// the send parks as drift, naming it, and nothing is quarantined.
func TestReplaceGoneInputsNeverDropsACancelOutput(t *testing.T) {
	e := anchorEnv(t)
	a, b := e.fund(100_000), e.fund(100_000)
	e.fund(100_000) // free
	e.node.depth[a+":0"] = 30
	if _, err := e.build("w1", 150_000, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.a.pool.Exec(context.Background(), `INSERT INTO btc_attempts (chain, txid, owner_kind, owner_id, kind, payload, fee) VALUES ($1,$2,'batch','old','cancel','{}'::jsonb,1000)`,
		e.cfg.Chain, b); err != nil {
		t.Fatal(err)
	}
	e.node.spent[b+":0"] = true
	var nr *chain.GoneNotReplacedError
	if _, _, err := e.replaceGone("withdrawal", "w1"); !errors.As(err, &nr) || len(nr.Gone) != 1 || nr.Gone[0].Outpoint != b+":0" || !strings.Contains(nr.Why, "cancel") {
		t.Fatalf("err %v", err)
	}
	if e.status(b) != "reserved" || e.attemptRows() != 2 {
		t.Fatalf("something changed: %s, %d attempts", e.status(b), e.attemptRows())
	}
}

// VB3-fix1 (P2). An anchored consolidation (or sweep, or drain) with a gone input and its anchor unspent is not rebuilt (its amount is the sum of its
// inputs): a GoneNotReplacedError (drift) naming the input, nothing quarantined. Its anchor gone: an AnchorSpentError.
func TestReplaceGoneInputsKindsBoundToTheirInputsAreDrift(t *testing.T) {
	e := anchorEnv(t)
	a, b := e.fund(100_000), e.fund(100_000)
	e.fund(100_000) // free
	e.node.depth[a+":0"] = 30
	if _, err := e.build("w1", 150_000, true); err != nil {
		t.Fatal(err)
	}
	// The attempt as a consolidation's (the replace path reads only the owner's newest send).
	if _, err := e.a.pool.Exec(context.Background(), `UPDATE btc_attempts SET owner_kind=$1 WHERE owner_id='w1'`, OwnerKindConsolidate); err != nil {
		t.Fatal(err)
	}
	e.node.spent[b+":0"] = true
	var nr *chain.GoneNotReplacedError
	if _, _, err := e.replaceGone(OwnerKindConsolidate, "w1"); !errors.As(err, &nr) || len(nr.Gone) != 1 || nr.Gone[0].Outpoint != b+":0" {
		t.Fatalf("err %v", err)
	}
	if e.status(b) != "reserved" || e.attemptRows() != 1 {
		t.Fatalf("something changed: %s, %d attempts", e.status(b), e.attemptRows())
	}
	e.node.spent[a+":0"] = true
	var as *chain.AnchorSpentError
	if _, _, err := e.replaceGone(OwnerKindConsolidate, "w1"); !errors.As(err, &as) || as.Outpoint != a+":0" {
		t.Fatalf("anchor gone: %v", err)
	}
}
