package btc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/partition"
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
	// The node no longer has the cancel whose output is the anchor (VB3-fix3 P3-1):
	//   - nothing visible took the cancel's inputs: drift, "a reorganization or a double spend";
	//   - the old batch confirmed in its place: drift, it says so;
	//   - an input of the cancel is spent in a block and the old batch is not confirmed: a foreign spend, a possible compromise.
	cin := btcTxID(0xC1)
	e.attemptRow(OwnerKindBatch, held, "old", "cancel", `{"version":2,"inputs":[{"txid":"`+cin+`","vout":0,"value":1,"path":[1,0],"sequence":1}],"outputs":[]}`)
	e.attemptRow(OwnerKindBatch, btcTxID(0xB1), "old", "send", `{}`)
	e.node.spent[held+":0"] = true
	var nr *chain.GoneNotReplacedError
	if _, _, err := e.replaceGone(OwnerKindBatch, "new"); !errors.As(err, &nr) || !nr.Anchor || nr.Gone[0].Outpoint != held+":0" || !strings.Contains(nr.Why, "a reorganization or a double spend") {
		t.Fatalf("the cancel gone, nothing visible: %v", err)
	}
	e.node.txs[btcTxID(0xB1)] = 2
	if _, _, err := e.replaceGone(OwnerKindBatch, "new"); !errors.As(err, &nr) || !nr.Anchor || !strings.Contains(nr.Why, "batch old confirmed in its place") {
		t.Fatalf("the old batch confirmed: %v", err)
	}
	delete(e.node.txs, btcTxID(0xB1))
	// Another version of the old batch's cancel confirmed (it spent the cancel's input): ours, drift, not a foreign spend (VB3-fix4 P3-2).
	e.attemptRow(OwnerKindBatch, btcTxID(0xC2), "old", "cancel", `{}`)
	e.node.spent[cin+":0"], e.node.txs[cin], e.node.txs[btcTxID(0xC2)] = true, 4, 2
	if _, _, err := e.replaceGone(OwnerKindBatch, "new"); !errors.As(err, &nr) || !nr.Anchor || !strings.Contains(nr.Why, "another version") {
		t.Fatalf("another cancel version confirmed: %v", err)
	}
	delete(e.node.txs, btcTxID(0xC2))
	if _, err := e.a.pool.Exec(context.Background(), `DELETE FROM btc_attempts WHERE txid=$1`, btcTxID(0xC2)); err != nil {
		t.Fatal(err)
	}
	var as0 *chain.AnchorSpentError
	if _, _, err := e.replaceGone(OwnerKindBatch, "new"); !errors.As(err, &as0) || as0.Outpoint != held+":0" {
		t.Fatalf("the cancel's input spent outside: %v", err)
	}
	delete(e.node.spent, cin+":0")
	delete(e.node.txs, cin)
	e.node.txs[held] = 3
	var as *chain.AnchorSpentError
	if _, _, err := e.replaceGone(OwnerKindBatch, "new"); !errors.As(err, &as) || as.Outpoint != held+":0" {
		t.Fatalf("the held output spent in a block: %v", err)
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

// VB3-fix2 (P3-2). The output of a cancelled batch's cancel that a resend batch spends is never swapped out, even when it is not the anchor (a batch
// signed before VB3-fix1): drift, naming it, nothing quarantined. Any other coin that was once a cancel's output is an ordinary coin and is swapped.
func TestReplaceGoneInputsNeverDropsAResendOutput(t *testing.T) {
	e := newWEnvWith(t, func(c *Config) { c.AnchorMode, c.MaxTxFeeSats = true, 100_000 })
	other, held := e.fund(100_000), e.fund(40_000)
	e.fund(100_000) // free
	e.holdFor(held, "old")
	e.cancelAttempt(held, "old")
	b, err := e.buildBatch("new", []BatchMember{{ID: "a", To: e.dest, Amount: 30_000, ResendOf: "old"}, {ID: "c", To: e.dest, Amount: 30_000}}, true)
	if err != nil {
		t.Fatal(err)
	}
	// As a batch signed before the fix: anchored at the other input, the held output second.
	p := e.payload(b.Tx)
	p.Inputs[0], p.Inputs[1] = p.Inputs[1], p.Inputs[0]
	raw, _ := json.Marshal(p)
	if _, err := e.a.pool.Exec(context.Background(), `UPDATE btc_attempts SET payload=$1::jsonb WHERE owner_id='new'`, raw); err != nil {
		t.Fatal(err)
	}
	if p.Inputs[0].TxID != other {
		t.Fatalf("inputs %+v", p.Inputs)
	}
	e.node.spent[held+":0"] = true
	var nr *chain.GoneNotReplacedError
	if _, _, err := e.replaceGone(OwnerKindBatch, "new"); !errors.As(err, &nr) || nr.Anchor || nr.Gone[0].Outpoint != held+":0" || !strings.Contains(nr.Why, "batch old") {
		t.Fatalf("err %v", err)
	}
	if e.attemptRows() != 2 {
		t.Fatalf("%d attempts", e.attemptRows())
	}

	// A withdrawal spending a coin that was once a cancel's output: an ordinary coin, swapped like any other.
	f := anchorEnv(t)
	a, x := f.fund(100_000), f.fund(100_000)
	f.fund(100_000) // free
	f.node.depth[a+":0"] = 30
	f.cancelAttempt(x, "w0")
	if _, err := f.build("w1", 150_000, true); err != nil {
		t.Fatal(err)
	}
	f.node.spent[x+":0"] = true
	if _, gone, err := f.replaceGone("withdrawal", "w1"); err != nil || len(gone) != 1 || gone[0].Outpoint != x+":0" {
		t.Fatalf("an old cancel output in a withdrawal: gone %v err %v", gone, err)
	}
	// A batch spending a withdrawal's old cancel output: an ordinary coin too (only a batch's cancel output is held for a resend).
	g := newWEnvWith(t, func(c *Config) { c.AnchorMode, c.MaxTxFeeSats = true, 100_000 })
	ga, gx := g.fund(50_000), g.fund(50_000)
	g.fund(100_000) // free
	g.node.depth[ga+":0"] = 30
	g.cancelAttemptOf("withdrawal", gx, "w0")
	if _, err := g.buildBatch("b1", []BatchMember{{ID: "m", To: g.dest, Amount: 60_000}}, true); err != nil {
		t.Fatal(err)
	}
	if p := g.payload(mustBatchTx(t, g, "b1")); len(p.Inputs) != 2 || p.Inputs[0].TxID != ga {
		t.Fatalf("batch inputs %+v", p.Inputs)
	}
	g.node.spent[gx+":0"] = true
	if _, gone, err := g.replaceGone(OwnerKindBatch, "b1"); err != nil || len(gone) != 1 || gone[0].Outpoint != gx+":0" {
		t.Fatalf("a withdrawal's old cancel output in a batch: gone %v err %v", gone, err)
	}
}

// mustBatchTx is the newest send of batch id as the unsigned transaction payload() reads.
func mustBatchTx(t *testing.T, e *wEnv, id string) chain.UnsignedTx {
	t.Helper()
	var raw []byte
	if err := e.a.pool.QueryRow(context.Background(), `SELECT payload FROM btc_attempts WHERE owner_id=$1 AND kind='send' ORDER BY created_at DESC LIMIT 1`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return chain.UnsignedTx{Payload: raw}
}

// cancelAttempt records txid as the cancel of owner (a batch), as buildCancel does.
func (e *wEnv) cancelAttempt(txid, owner string) { e.cancelAttemptOf(OwnerKindBatch, txid, owner) }

func (e *wEnv) cancelAttemptOf(kind, txid, owner string) {
	e.attemptRow(kind, txid, owner, "cancel", "{}")
}

// attemptRow records an attempt of owner (kind, id) as txid with the payload.
func (e *wEnv) attemptRow(kind, txid, owner, akind, payload string) {
	e.t.Helper()
	if _, err := e.a.pool.Exec(context.Background(), `INSERT INTO btc_attempts (chain, txid, owner_kind, owner_id, kind, payload, fee) VALUES ($1,$2,$3,$4,$5,$6::jsonb,1000)`,
		e.cfg.Chain, txid, kind, owner, akind, payload); err != nil {
		e.t.Fatal(err)
	}
}

// VB3-fix1/fix2 (P2), VB3b S1. A real anchored consolidation and a real anchored sweep (one output each) with a gone input and the anchor unspent are
// not rebuilt (their amount is the sum of their inputs): a GoneNotReplacedError (drift) naming the input, asking for a cancel, with the gone input
// quarantined and no attempt built. The anchor gone: an AnchorSpentError. Otherwise the cancel spends the anchor and the good inputs, leaving out the
// gone one, to one output back to a shard; it settles: the good inputs spent, the gone one still quarantined, the cancel's output available. And a
// real drain (BuildDrain, generation 1 draining).
func TestReplaceGoneInputsKindsBoundToTheirInputsAreDrift(t *testing.T) {
	check := func(t *testing.T, e *wEnv, kind, id string, u chain.UnsignedTx) {
		t.Helper()
		p := e.payload(u)
		if !p.AnchorRule || len(p.Outputs) != 1 || len(p.Inputs) < 2 {
			t.Fatalf("%s: anchor_rule %v, %d outputs, %d inputs", kind, p.AnchorRule, len(p.Outputs), len(p.Inputs))
		}
		anchor, bad := p.Inputs[0], p.Inputs[1]
		rows := e.attemptRows()
		e.node.spent[op(bad)] = true
		var nr *chain.GoneNotReplacedError
		if _, _, err := e.replaceGone(kind, id); !errors.As(err, &nr) || nr.Anchor || !nr.Cancel || len(nr.Gone) != 1 || nr.Gone[0].Outpoint != op(bad) || !strings.Contains(nr.Why, "sum of its inputs") {
			t.Fatalf("%s: err %v", kind, err)
		}
		if e.status(bad.TxID) != "reserved" || e.attemptRows() != rows {
			t.Fatalf("%s: %s, %d attempts", kind, e.status(bad.TxID), e.attemptRows())
		}
		// The caller (custody.ReplaceGoneInputs) quarantines the gone input.
		if err := e.commit(func(tx pgx.Tx) error {
			_, _, err := e.a.QuarantineInput(context.Background(), tx, nr.Gone[0], kind, id)
			return err
		}); err != nil || e.status(bad.TxID) != StatusQuarantined {
			t.Fatalf("%s: quarantine: %v %s", kind, err, e.status(bad.TxID))
		}
		e.node.spent[op(anchor)] = true
		var as *chain.AnchorSpentError
		if _, _, err := e.replaceGone(kind, id); !errors.As(err, &as) || as.Outpoint != op(anchor) {
			t.Fatalf("%s: anchor gone: %v", kind, err)
		}
		delete(e.node.spent, op(anchor))
		var cu chain.UnsignedTx
		if err := e.commit(func(tx pgx.Tx) (err error) { cu, err = e.a.BuildCancel(context.Background(), tx, kind, id); return err }); err != nil {
			t.Fatalf("%s: cancel: %v", kind, err)
		}
		cp := e.payload(cu)
		if len(cp.Inputs) != len(p.Inputs)-1 || op(cp.Inputs[0]) != op(anchor) || len(cp.Outputs) != 1 || slices.ContainsFunc(cp.Inputs, func(in PayloadInput) bool { return op(in) == op(bad) }) {
			t.Fatalf("%s: cancel inputs %v outputs %v", kind, cp.Inputs, cp.Outputs)
		}
		ct := mustTxID(t, e, cu)
		e.settleAttempt(kind, id, ct)
		if e.status(anchor.TxID) != "spent" || e.status(bad.TxID) != StatusQuarantined || e.status(ct) != "available" {
			t.Fatalf("%s: after the cancel settled: anchor %s, bad %s, the cancel's output %s", kind, e.status(anchor.TxID), e.status(bad.TxID), e.status(ct))
		}
	}
	{
		e := newWEnvWith(t, func(c *Config) {
			c.ConsolidateAbove, c.ConsolidateMaxFeeRate, c.SweepMaxFeeRate, c.AnchorMode = 6, 20, 30, true
		})
		for i := 0; i < 8; i++ {
			e.fund(10_000)
		}
		c := e.plan()
		u, err := e.consolidate("c1", c.Amount.Int64())
		if err != nil {
			t.Fatal(err)
		}
		check(t, e, OwnerKindConsolidate, "c1", u)
	}
	{ // a real drain: generation 1 draining into an active generation 2, its hot shard moved to the successor's
		e := newWEnvWith(t, func(c *Config) { c.AnchorMode = true })
		e.registerTree(secondXpub(t))
		e.setTree(func(ctx context.Context, tx pgx.Tx, id partition.ShardID) error {
			if _, err := partition.StartDraining(ctx, tx, "t", id, 1); err != nil {
				return err
			}
			_, err := partition.Activate(ctx, tx, "t", id, 2)
			return err
		})
		e.fund(100_000)
		e.fund(100_000)
		to, err := e.a.shardOfGen(wPart, 2)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := e.a.PlanDrain(context.Background(), wPart, e.hot)
		if err != nil {
			t.Fatal(err)
		}
		var u chain.UnsignedTx
		if err := e.commit(func(tx pgx.Tx) (err error) {
			u, err = e.a.BuildDrain(context.Background(), tx, DrainRequest{ID: "d1", PartitionID: wPart, From: e.hot, To: to.address, Amount: plan.Amount})
			return
		}); err != nil {
			t.Fatal(err)
		}
		check(t, e, OwnerKindDrain, "d1", u)
	}
	e := newWEnvWith(t, func(c *Config) { c.AnchorMode = true })
	addr := e.depositAddr(4)
	e.recordDeposit(addr, 500_000)
	e.recordDeposit(addr, 500_000)
	u, err := e.buildSweep("s1", addr, 1_000_000)
	if err != nil {
		t.Fatal(err)
	}
	check(t, e, "sweep", "s1", u)
}

func op(in PayloadInput) string { return fmt.Sprintf("%s:%d", in.TxID, in.Vout) }

func btcTxID(b byte) string { return strings.Repeat(fmt.Sprintf("%02x", b), 32) }

// VB3-fix3 (P2). A replacement the zone refused is undone: its attempt goes, the free output it reserved is available again, the gone input stays
// quarantined. Then the cancel is built from the send the zone signed, leaving out the quarantined input and keeping the anchor: the subset the zone
// accepts for an anchored intent (gateway TestBTCZoneCancelAfterARefusedReplacement).
func TestDropUnsentReplacementThenCancelSpendsWhatTheZoneHolds(t *testing.T) {
	e := anchorEnv(t)
	a, b := e.fund(100_000), e.fund(100_000)
	free := e.fund(100_000)
	e.node.depth[a+":0"] = 30
	u0, err := e.build("w1", 150_000, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.a.pool.Exec(context.Background(), `UPDATE btc_attempts SET broadcast_at=now() WHERE txid=$1`, mustTxID(t, e, u0)); err != nil {
		t.Fatal(err)
	}
	e.node.spent[b+":0"] = true
	if _, _, err := e.replaceGone("withdrawal", "w1"); err != nil {
		t.Fatal(err)
	}
	if e.status(free) != "reserved" || e.attemptRows() != 2 {
		t.Fatalf("the replacement: %s, %d attempts", e.status(free), e.attemptRows())
	}
	drop := func() bool { return e.drop("w1", false) }
	if !drop() {
		t.Fatal("nothing dropped")
	}
	// VB3-fix4: the free output stays reserved for the owner (the zone may hold it claimed for the intent; set available it would be refused to
	// every other owner).
	if e.status(free) != "reserved" || e.ownerOf(free) != "withdrawal w1" || e.status(a) != "reserved" || e.attemptRows() != 1 ||
		e.diffOf(b + ":0")[:len(StatusQuarantined)] != StatusQuarantined {
		t.Fatalf("after the drop: free %s (%s), anchor %s, %d attempts, gone %s", e.status(free), e.ownerOf(free), e.status(a), e.attemptRows(), e.diffOf(b+":0"))
	}
	if drop() { // the newest send is the broadcast first one: it stays
		t.Fatal("dropped the first send")
	}
	// The next replacement takes the owner's spare output first, not a newly available one.
	other := e.fund(100_000)
	u2, _, err := e.replaceGone("withdrawal", "w1")
	if err != nil {
		t.Fatal(err)
	}
	if ins := e.payload(u2).Inputs; len(ins) != 2 || ins[0].TxID != a || ins[1].TxID != free || e.status(other) != "available" {
		t.Fatalf("second replacement inputs %+v, other %s", ins, e.status(other))
	}
	if !drop() {
		t.Fatal("second replacement not dropped")
	}
	var c chain.UnsignedTx
	if err := e.commit(func(tx pgx.Tx) (err error) {
		c, err = e.a.buildCancel(context.Background(), tx, "withdrawal", "w1")
		return
	}); err != nil {
		t.Fatal(err)
	}
	if p := e.payload(c); len(p.Inputs) != 1 || p.Inputs[0].TxID != a {
		t.Fatalf("cancel inputs %+v: want the anchor alone", p.Inputs)
	}
	// VB3-fix5: the cancel settles; the free output the dropped replacement kept, which no attempt spends, is available again.
	if n := e.reservedUnder(); e.status(free) != "reserved" || n != 2 {
		t.Fatalf("free before the settle: %s, %d reserved", e.status(free), n)
	}
	e.settleAttempt("withdrawal", "w1", mustTxID(t, e, c))
	if n := e.reservedUnder(); e.status(free) != "available" || e.status(a) != "spent" || n != 0 {
		t.Fatalf("after the settle: free %s, anchor %s, %d reserved", e.status(free), e.status(a), n)
	}
}

// VB3-fix5 (a). A replacement the gateway itself refused (it claims nothing then) is dropped with its free output available at once.
func TestDropUnsentReplacementTheGatewayRefusedReleases(t *testing.T) {
	e := anchorEnv(t)
	a, b := e.fund(100_000), e.fund(100_000)
	free := e.fund(100_000)
	e.node.depth[a+":0"] = 30
	u0, err := e.build("w1", 150_000, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.a.pool.Exec(context.Background(), `UPDATE btc_attempts SET broadcast_at=now() WHERE txid=$1`, mustTxID(t, e, u0)); err != nil {
		t.Fatal(err)
	}
	e.node.spent[b+":0"] = true
	if _, _, err := e.replaceGone("withdrawal", "w1"); err != nil {
		t.Fatal(err)
	}
	if !e.drop("w1", true) {
		t.Fatal("nothing dropped")
	}
	if e.status(free) != "available" || e.ownerOf(free) != "" || e.status(a) != "reserved" || e.attemptRows() != 1 {
		t.Fatalf("free %s (%s), anchor %s, %d attempts", e.status(free), e.ownerOf(free), e.status(a), e.attemptRows())
	}
}

// reservedUnder is what the drain planner reads (ReservedUnder, generation 1 of the test partition).
func (e *wEnv) reservedUnder() int {
	e.t.Helper()
	n, err := e.a.ReservedUnder(context.Background(), wPart, 1)
	if err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *wEnv) drop(owner string, release bool) bool {
	e.t.Helper()
	var dropped bool
	if err := e.commit(func(tx pgx.Tx) (err error) {
		dropped, err = e.a.DropUnsentReplacement(context.Background(), tx, "withdrawal", owner, release)
		return
	}); err != nil {
		e.t.Fatal(err)
	}
	return dropped
}

// settleAttempt confirms the owner's attempt txid two blocks deep and settles it.
func (e *wEnv) settleAttempt(kind, owner, txid string) {
	e.t.Helper()
	ctx := context.Background()
	e.atHeight(txid, e.node.height()-2)
	f, err := e.a.PrepareSettle(ctx, kind, owner, txid)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.commit(func(tx pgx.Tx) error { return e.a.Settle(ctx, tx, kind, owner, txid, f) }); err != nil {
		e.t.Fatal(err)
	}
}

func (e *wEnv) ownerOf(txid string) string {
	e.t.Helper()
	var k, id *string
	if err := e.a.pool.QueryRow(context.Background(), `SELECT owner_kind, owner_id FROM btc_utxos WHERE txid=$1`, txid).Scan(&k, &id); err != nil {
		e.t.Fatal(err)
	}
	if k == nil || id == nil {
		return ""
	}
	return *k + " " + *id
}

// VB3b Z2 (the r6 residual). A replacement reuses the spares an earlier dropped version left reserved (the zone may hold them); the gateway refuses
// the new one at its first decision. Drop with release frees only what this build reserved (TestDropUnsentReplacementTheGatewayRefusedReleases),
// never a reused spare.
func TestDropReleaseKeepsAReusedSpare(t *testing.T) {
	e := anchorEnv(t)
	a, b := e.fund(100_000), e.fund(100_000)
	s1, s2 := e.fund(60_000), e.fund(60_000)
	e.node.depth[a+":0"] = 30
	u0, err := e.build("w1", 150_000, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.a.pool.Exec(context.Background(), `UPDATE btc_attempts SET broadcast_at=now() WHERE txid=$1`, mustTxID(t, e, u0)); err != nil {
		t.Fatal(err)
	}
	e.node.spent[b+":0"] = true
	u1, _, err := e.replaceGone("withdrawal", "w1")
	if err != nil {
		t.Fatal(err)
	}
	took := map[string]bool{}
	for _, in := range e.payload(u1).Inputs[1:] {
		took[in.TxID] = true
	}
	if !e.drop("w1", false) { // a cosigner refused: kept
		t.Fatal("nothing dropped")
	}
	u2, _, err := e.replaceGone("withdrawal", "w1") // reuses the spares
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range e.payload(u2).Inputs[1:] {
		if !took[in.TxID] {
			t.Fatalf("the second replacement took %s, not a spare (%v)", in.TxID, took)
		}
	}
	if !e.drop("w1", true) { // the gateway refused it at its first decision
		t.Fatal("second replacement not dropped")
	}
	for _, sp := range []string{s1, s2} {
		if took[sp] && (e.status(sp) != "reserved" || e.ownerOf(sp) != "withdrawal w1") {
			t.Fatalf("spare %s: %s (%s), want kept for w1", sp, e.status(sp), e.ownerOf(sp))
		}
	}
}

// VB3b C1, item 4 and row 10. An anchored withdrawal's first send v0 is broadcast; a replacement v1 (a free output) is broadcast too, signed: the
// zone holds the free output for the intent. v0 confirms and settles: the free output, which v0 did not spend, is held as claimed by the intent, not
// available and not silently reserved. A reorganization rolls v0 back: v0's own inputs go back to the owner, the held output stays held; v0 settles
// again: still held.
func TestSettleOfASendHoldsTheLeftoverAsClaimed(t *testing.T) {
	ctx := context.Background()
	e := anchorEnv(t)
	a, b := e.fund(100_000), e.fund(100_000)
	free := e.fund(100_000)
	e.node.depth[a+":0"] = 30
	u0, err := e.build("w1", 150_000, true)
	if err != nil {
		t.Fatal(err)
	}
	t0 := mustTxID(t, e, u0)
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_attempts SET broadcast_at=now() WHERE txid=$1`, t0); err != nil {
		t.Fatal(err)
	}
	e.node.spent[b+":0"] = true
	u1, _, err := e.replaceGone("withdrawal", "w1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_attempts SET broadcast_at=now() WHERE txid=$1`, mustTxID(t, e, u1)); err != nil {
		t.Fatal(err)
	}
	delete(e.node.spent, b+":0")                                                                             // v0 is the one that confirms after all (b was only in a mempool conflict)
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_utxos SET status='reserved' WHERE txid=$1`, b); err != nil { // the books had quarantined b
		t.Fatal(err)
	}
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	e.settleAttempt("withdrawal", "w1", t0)
	if l := logs.String(); !strings.Contains(l, "ALERT: a settled payment left coins") || !strings.Contains(l, free+":0") || !strings.Contains(l, "POST /v2/btc/claims/w1/release") {
		t.Fatalf("VB3b-fix1 P2-3: no ALERT naming the held output and the route:\n%s", l)
	}
	if e.status(free) != "reserved" || e.ownerOf(free) != OwnerKindClaimed+" w1" || e.status(a) != "spent" || e.reservedUnder() != 1 {
		t.Fatalf("after v0 settled: free %s (%s), anchor %s, %d reserved", e.status(free), e.ownerOf(free), e.status(a), e.reservedUnder())
	}
	// Row 10: v0 is rolled back by a reorganization.
	var h int64
	var hash string
	if err := e.a.pool.QueryRow(ctx, `SELECT settled_height, settled_block_hash FROM btc_attempts WHERE txid=$1`, t0).Scan(&h, &hash); err != nil {
		t.Fatal(err)
	}
	e.forget(t0)
	if err := e.commit(func(tx pgx.Tx) error {
		_, err := e.a.RollbackSettles(ctx, tx, "rb1", []chain.ReorgSettle{{OwnerKind: "withdrawal", OwnerID: "w1", TxID: t0, Height: uint64(h), Hash: hash}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if e.status(a) != "reserved" || e.ownerOf(a) != "withdrawal w1" || e.ownerOf(free) != OwnerKindClaimed+" w1" {
		t.Fatalf("after the rollback: anchor %s (%s), free %s", e.status(a), e.ownerOf(a), e.ownerOf(free))
	}
	e.settleAttempt("withdrawal", "w1", t0)
	if e.status(a) != "spent" || e.status(free) != "reserved" || e.ownerOf(free) != OwnerKindClaimed+" w1" {
		t.Fatalf("after v0 settled again: anchor %s, free %s (%s)", e.status(a), e.status(free), e.ownerOf(free))
	}
	// VB3b C3: the release cancel spends the anchor alone, back to the shard, and is recorded nowhere; the held output is released only by
	// ReleaseClaimed. An intent with no settled anchored send has none.
	var attempts int
	e.a.pool.QueryRow(ctx, `SELECT count(*) FROM btc_attempts`).Scan(&attempts)
	var rel ClaimRelease
	// VB3b-fix0 3: not before the settled send is at the safe depth.
	if err := e.commit(func(tx pgx.Tx) error { _, err := e.a.BuildClaimRelease(ctx, tx, "w1"); return err }); !errors.Is(err, ErrNotDeepEnough) {
		t.Fatalf("a shallow settle: %v", err)
	}
	for i := 0; i < int(e.a.cfg.Confirmations); i++ {
		e.node.mine()
	}
	if err := e.commit(func(tx pgx.Tx) (err error) { rel, err = e.a.BuildClaimRelease(ctx, tx, "w1"); return err }); err != nil {
		t.Fatal(err)
	}
	p0, err := DecodePayload(rel.Unsigned.Payload)
	if err != nil || len(p0.Inputs) != 1 || p0.Inputs[0].TxID != a || len(p0.Outputs) != 1 || p0.Outputs[0].Address != rel.To || len(rel.Held) != 1 || rel.Held[0] != free+":0" || rel.Unsigned.More != nil {
		t.Fatalf("release cancel %+v %+v %v", p0, rel, err)
	}
	var after int
	e.a.pool.QueryRow(ctx, `SELECT count(*) FROM btc_attempts`).Scan(&after)
	if after != attempts || e.ownerOf(free) != OwnerKindClaimed+" w1" {
		t.Fatalf("building it recorded %d attempts, free %s", after-attempts, e.ownerOf(free))
	}
	if err := e.commit(func(tx pgx.Tx) error { _, err := e.a.BuildClaimRelease(ctx, tx, "w9"); return err }); !errors.Is(err, ErrNoSettledVersion) {
		t.Fatalf("no settled send: %v", err)
	}
	var got []string
	if err := e.commit(func(tx pgx.Tx) (err error) { got, err = e.a.ReleaseClaimed(ctx, tx, "w1"); return err }); err != nil || len(got) != 1 || e.status(free) != "available" {
		t.Fatalf("released %v %v, free %s", got, err, e.status(free))
	}
	if err := e.commit(func(tx pgx.Tx) error { _, err := e.a.BuildClaimRelease(ctx, tx, "w1"); return err }); !errors.Is(err, ErrNothingHeld) {
		t.Fatalf("nothing held: %v", err)
	}
	// VB3b-fix0 2 and 5: another payment w2 takes the released output; then v0's block is reorganized out. The rollback reopens w1 on its paid
	// version (its inputs reserved for it again, v0 to confirm again): the release cancel is no attempt of w1, so nothing resends or settles it.
	// The released output stays w2's: it is no input of v0. w1 still holds its anchor, which v0 spends.
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_utxos SET status='reserved', owner_kind='withdrawal', owner_id='w2' WHERE txid=$1`, free); err != nil {
		t.Fatal(err)
	}
	if err := e.a.pool.QueryRow(ctx, `SELECT settled_height, settled_block_hash FROM btc_attempts WHERE txid=$1`, t0).Scan(&h, &hash); err != nil {
		t.Fatal(err)
	}
	e.forget(t0)
	var res []chain.SettleRollback
	if err := e.commit(func(tx pgx.Tx) (err error) {
		res, err = e.a.RollbackSettles(ctx, tx, "rb2", []chain.ReorgSettle{{OwnerKind: "withdrawal", OwnerID: "w1", TxID: t0, Height: uint64(h), Hash: hash}})
		return err
	}); err != nil || len(res) != 1 || res[0].Action != "rolled_back" || slices.ContainsFunc(append(res[0].InputsFlagged, res[0].InputsReserved...), func(x string) bool { return strings.HasPrefix(x, free) }) {
		t.Fatalf("rollback: %+v %v", res, err)
	}
	var cancels int
	var state string
	e.a.pool.QueryRow(ctx, `SELECT count(*) FROM btc_attempts WHERE kind='cancel'`).Scan(&cancels)
	e.a.pool.QueryRow(ctx, `SELECT COALESCE(reorg_state,'') FROM btc_attempts WHERE txid=$1`, t0).Scan(&state)
	if cancels != 0 || state != "reconfirming" || e.status(a) != "reserved" || e.ownerOf(a) != "withdrawal w1" || e.ownerOf(free) != "withdrawal w2" {
		t.Fatalf("after the rollback: %d cancels, v0 %q, anchor %s (%s), released output %s", cancels, state, e.status(a), e.ownerOf(a), e.ownerOf(free))
	}
	var reopened []string
	rows, _ := e.a.pool.Query(ctx, `SELECT txid FROM btc_attempts WHERE reorg_state='reconfirming'`)
	reopened, _ = pgx.CollectRows(rows, pgx.RowTo[string])
	if len(reopened) != 1 || reopened[0] != t0 {
		t.Fatalf("reopened %v, want the paid version %s alone", reopened, t0)
	}
}

// markSigned records the cancel's every digest as a done sign job (the gateway stored every signature, so the zone ran Z1 for it).
func (e *wEnv) markSigned(u chain.UnsignedTx) {
	e.t.Helper()
	ctx := context.Background()
	for _, q := range []string{
		`INSERT INTO assets (chain, symbol, decimals) VALUES ('btc-t','BTC',8) ON CONFLICT DO NOTHING`,
		`INSERT INTO partitions (id, entity, chain, asset, tier, pool, shard) VALUES ('` + wPart + `','qv-us','btc-t','BTC','hot','omnibus',0) ON CONFLICT DO NOTHING`,
	} {
		if _, err := e.a.pool.Exec(ctx, q); err != nil {
			e.t.Fatal(err)
		}
	}
	digests := [][]byte{u.Digest}
	for _, m := range u.More {
		digests = append(digests, m.Digest)
	}
	for i, d := range digests {
		if _, err := e.a.pool.Exec(ctx, `INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status, signature)
			VALUES ($1,$2,'k','btc-t','{"Kind":"cancel"}',$3,$4::jsonb,'done','\x01')`, fmt.Sprintf("cancel-%x-%d", u.Digest[:4], i), wPart, d, string(u.Payload)); err != nil {
			e.t.Fatal(err)
		}
	}
}

// VB3b-fix1 P2-2. The cosigner refused a replacement (dropped, its free output kept for the owner); the operator's cancel K is fully signed, so the
// zone released the intent's other claims (Z1); then the first version, already broadcast, confirms before K. Its Settle frees the free output
// (available), since K does not spend it. When K spends an output (built from a signed version that held it), K holds it in the zone for good:
// it stays held as claimed, and the release cancel is refused with ErrHeldByCancel instead of looping.
func TestSettleAfterASignedCancelFreesWhatTheCancelReleased(t *testing.T) {
	for _, dropFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("replacement dropped %v", dropFirst), func(t *testing.T) {
			ctx := context.Background()
			e := anchorEnv(t)
			a, b := e.fund(100_000), e.fund(100_000)
			free := e.fund(100_000)
			e.node.depth[a+":0"] = 30
			u0, err := e.build("w1", 150_000, true)
			if err != nil {
				t.Fatal(err)
			}
			t0 := mustTxID(t, e, u0)
			if _, err := e.a.pool.Exec(ctx, `UPDATE btc_attempts SET broadcast_at=now() WHERE txid=$1`, t0); err != nil {
				t.Fatal(err)
			}
			e.node.spent[b+":0"] = true
			if _, _, err := e.replaceGone("withdrawal", "w1"); err != nil {
				t.Fatal(err)
			}
			if dropFirst && !e.drop("w1", false) {
				t.Fatal("nothing dropped")
			}
			var k chain.UnsignedTx
			if err := e.commit(func(tx pgx.Tx) (err error) { k, err = e.a.buildCancel(ctx, tx, "withdrawal", "w1"); return }); err != nil {
				t.Fatal(err)
			}
			spendsFree := false
			for _, in := range e.payload(k).Inputs {
				spendsFree = spendsFree || in.TxID == free
			}
			if spendsFree == dropFirst {
				t.Fatalf("cancel inputs %+v", e.payload(k).Inputs)
			}
			e.markSigned(k)
			var logs bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })
			// v0 confirms first (b was only in a mempool conflict).
			delete(e.node.spent, b+":0")
			if _, err := e.a.pool.Exec(ctx, `UPDATE btc_utxos SET status='reserved' WHERE txid=$1`, b); err != nil {
				t.Fatal(err)
			}
			e.settleAttempt("withdrawal", "w1", t0)
			if e.status(a) != "spent" {
				t.Fatalf("anchor %s", e.status(a))
			}
			for i := 0; i < int(e.a.cfg.Confirmations); i++ {
				e.node.mine()
			}
			release := func() error {
				return e.commit(func(tx pgx.Tx) error { _, err := e.a.BuildClaimRelease(ctx, tx, "w1"); return err })
			}
			if dropFirst {
				if e.status(free) != "available" || e.ownerOf(free) != "" {
					t.Fatalf("free %s (%s), want available: K released it in the zone", e.status(free), e.ownerOf(free))
				}
				if err := release(); !errors.Is(err, ErrNothingHeld) {
					t.Fatalf("release: %v", err)
				}
				if strings.Contains(logs.String(), "ALERT") {
					t.Fatalf("an ALERT with nothing held:\n%s", logs.String())
				}
				return
			}
			// VB3b-fix1 P2-3: the held output is named in an ALERT, with what the operator does.
			if l := logs.String(); !strings.Contains(l, "ALERT: a settled payment left coins") || !strings.Contains(l, free+":0") || !strings.Contains(l, "a cancel version of the intent spends them") {
				t.Fatalf("no ALERT naming the held output:\n%s", l)
			}
			if e.status(free) != "reserved" || e.ownerOf(free) != OwnerKindClaimed+" w1" {
				t.Fatalf("free %s (%s), want held: K holds it in the zone", e.status(free), e.ownerOf(free))
			}
			// VB3b-fix1b: the release is a further version of K's own intent (Z3): built as the anchor alone, flagged as a cancel version.
			var rel ClaimRelease
			if err := e.commit(func(tx pgx.Tx) (err error) { rel, err = e.a.BuildClaimRelease(ctx, tx, "w1"); return err }); err != nil ||
				!rel.CancelVersion || rel.OwnerKind != "withdrawal" || len(rel.Held) != 1 || rel.Held[0] != free+":0" || rel.TxID == "" {
				t.Fatalf("release %+v %v", rel, err)
			}
			if p := e.payload(rel.Unsigned); len(p.Inputs) != 1 || p.Inputs[0].TxID != a {
				t.Fatalf("release inputs %+v", p.Inputs)
			}
		})
	}
}

// VB3b-fix1 P3-5. releaseUnspentSince tells a spare (left reserved by an earlier dropped version, possibly claimed in the zone) from what the refused
// build reserved by updated_at. That holds only while no write refreshes updated_at of a reserved row and keeps its owner (see releaseUnspentSince).
// Every write of btc_utxos was reviewed for that; a new one changes a count here and must be reviewed, then counted. abandon.go (PC2): "spent" changes the
// status; the hold under the intent changes the owner, and skips a row already held under it.
func TestBTCUTXOWritesReviewedForTheSpareInvariant(t *testing.T) {
	want := map[string]int{
		"abandon.go": 2, "anchor.go": 2, "batch.go": 3, "booksdiff.go": 7, "claim_release.go": 1, "claimed.go": 1, "cold.go": 1, "consolidate.go": 1,
		"drain.go": 1, "reorg.go": 2, "sweep.go": 1, "tx.go": 5, "undo.go": 1, "withdraw.go": 1,
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(b), "UPDATE btc_utxos"); n > 0 {
			got[f] = n
		}
	}
	if !maps.Equal(got, want) {
		t.Fatalf("writes of btc_utxos per file %v, reviewed %v: review the changed file's new write against the invariant of releaseUnspentSince (anchor.go), then update this count", got, want)
	}
}

// VB3b-fix1a, core side of rows 3 and 4.
//   - Row 3: a cancel K of the owner was built (submitted) and is not known to be signed when v0 settles: the free output K spends stays held as
//     claimed (rule b: in doubt, keep).
//   - Row 4: K1 spends the anchor and the free output; the free output then goes (quarantined) and K2 leaves it out; K2 settles (C2). The free output
//     is not offered: it stays quarantined, and restored it is held as claimed by the intent (K1 may hold it in the zone), never available.
func TestCancelVersionsKeepWhatTheyMayHold(t *testing.T) {
	setup := func(t *testing.T) (*wEnv, string, string, string) {
		ctx := context.Background()
		e := anchorEnv(t)
		a, b := e.fund(100_000), e.fund(100_000)
		free := e.fund(100_000)
		e.node.depth[a+":0"] = 30
		u0, err := e.build("w1", 150_000, true)
		if err != nil {
			t.Fatal(err)
		}
		t0 := mustTxID(t, e, u0)
		if _, err := e.a.pool.Exec(ctx, `UPDATE btc_attempts SET broadcast_at=now() WHERE txid=$1`, t0); err != nil {
			t.Fatal(err)
		}
		e.node.spent[b+":0"] = true
		u1, _, err := e.replaceGone("withdrawal", "w1")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.a.pool.Exec(ctx, `UPDATE btc_attempts SET broadcast_at=now() WHERE txid=$1`, mustTxID(t, e, u1)); err != nil {
			t.Fatal(err)
		}
		return e, a, b, free
	}
	t.Run("row 3: cancel not known signed", func(t *testing.T) {
		ctx := context.Background()
		e, a, b, free := setup(t)
		var k chain.UnsignedTx
		if err := e.commit(func(tx pgx.Tx) (err error) { k, err = e.a.buildCancel(ctx, tx, "withdrawal", "w1"); return }); err != nil {
			t.Fatal(err)
		}
		if ins := e.payload(k).Inputs; len(ins) != 2 || ins[1].TxID != free {
			t.Fatalf("K inputs %+v", ins)
		}
		delete(e.node.spent, b+":0")
		if _, err := e.a.pool.Exec(ctx, `UPDATE btc_utxos SET status='reserved' WHERE txid=$1`, b); err != nil {
			t.Fatal(err)
		}
		var t0 string
		e.a.pool.QueryRow(ctx, `SELECT txid FROM btc_attempts WHERE owner_id='w1' AND kind='send' ORDER BY created_at LIMIT 1`).Scan(&t0)
		e.settleAttempt("withdrawal", "w1", t0)
		if e.status(a) != "spent" || e.status(free) != "reserved" || e.ownerOf(free) != OwnerKindClaimed+" w1" {
			t.Fatalf("free %s (%s), want held: K may hold it", e.status(free), e.ownerOf(free))
		}
	})
	t.Run("row 4: an earlier cancel version spends it", func(t *testing.T) {
		ctx := context.Background()
		e, a, _, free := setup(t)
		var k1, k2 chain.UnsignedTx
		if err := e.commit(func(tx pgx.Tx) (err error) { k1, err = e.a.buildCancel(ctx, tx, "withdrawal", "w1"); return }); err != nil {
			t.Fatal(err)
		}
		e.markSigned(k1)
		if err := e.commit(func(tx pgx.Tx) error {
			_, _, err := e.a.QuarantineInput(ctx, tx, chain.MissingInput{Outpoint: free + ":0", Why: "spent"}, "withdrawal", "w1")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := e.commit(func(tx pgx.Tx) (err error) { k2, err = e.a.buildCancel(ctx, tx, "withdrawal", "w1"); return }); err != nil {
			t.Fatal(err)
		}
		if ins := e.payload(k2).Inputs; slices.ContainsFunc(ins, func(in PayloadInput) bool { return in.TxID == free }) || ins[0].TxID != a {
			t.Fatalf("K2 inputs %+v", ins)
		}
		_ = k1
		e.settleAttempt("withdrawal", "w1", mustTxID(t, e, k2))
		if e.status(a) != "spent" || e.status(free) != StatusQuarantined {
			t.Fatalf("after K2 settled: anchor %s, free %s", e.status(a), e.status(free))
		}
		var r chain.Resolution
		if err := e.commit(func(tx pgx.Tx) (err error) {
			r, err = e.a.ResolveQuarantined(ctx, tx, free+":0", chain.ResolveRestore, "alice", "on chain after all", true)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if e.status(free) != "reserved" || e.ownerOf(free) != OwnerKindClaimed+" w1" || r.After != "reserved "+OwnerKindClaimed+"/w1" {
			t.Fatalf("restored: %s (%s) %+v, want held as claimed by w1", e.status(free), e.ownerOf(free), r)
		}
	})
}

// VB3b-fix1b limit 5. The anchor of an open anchored payment is gone from the chain. With no cancel of ours spending it, that is a foreign spend
// (AnchorSpentError: "possible key compromise"). When a signed cancel of ours spends the anchor alone (the release cancel, or a cancel's subset
// version: never an attempt, never broadcast by the core) and the node has its output, it is our own release: drift, named, no compromise.
func TestAnchorSpentByOurOwnReleaseCancelIsNoForeignSpend(t *testing.T) {
	ctx := context.Background()
	e := anchorEnv(t)
	a := e.fund(100_000)
	e.fund(100_000)
	e.node.depth[a+":0"] = 30
	u0, err := e.build("w1", 150_000, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_attempts SET broadcast_at=now() WHERE txid=$1`, mustTxID(t, e, u0)); err != nil {
		t.Fatal(err)
	}
	e.node.spent[a+":0"] = true
	var spent *chain.AnchorSpentError
	if _, _, err := e.replaceGone("withdrawal", "w1"); !errors.As(err, &spent) {
		t.Fatalf("no cancel of ours: %v, want AnchorSpentError", err)
	}
	anchor := e.payload(u0).Inputs[0]
	rel := Payload{Version: PayloadVersion, Inputs: []PayloadInput{anchor}, Outputs: []PayloadOutput{{Address: e.hot, Value: anchor.Value - 1_000}}}
	built, err := BuildUnsigned(rel, e.a.acct)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rel)
	e.markSigned(chain.UnsignedTx{Digest: built.Digests[0], Payload: raw})
	if _, _, err := e.replaceGone("withdrawal", "w1"); !errors.As(err, &spent) {
		t.Fatalf("our release signed, not mined: %v, want AnchorSpentError", err)
	}
	e.node.txs[built.TxID] = 2
	var drift *chain.GoneNotReplacedError
	if _, _, err := e.replaceGone("withdrawal", "w1"); !errors.As(err, &drift) || !drift.Anchor || !strings.Contains(drift.Why, "our own release cancel "+built.TxID) {
		t.Fatalf("our own release on chain: %v, want drift naming it", err)
	}
	// Its output spent since (someone booked or moved K':0): still ours, by the release's own confirmations.
	e.node.spent[built.TxID+":0"] = true
	if _, _, err := e.replaceGone("withdrawal", "w1"); !errors.As(err, &drift) {
		t.Fatalf("release mined, its output spent: %v, want drift", err)
	}
}

// VB3b-fix2: the chain package reads the core's cancel and release tracks by prefix; custody's TestTrackPrefixesMatchTheChain pins the same strings.
func TestTrackPrefixes(t *testing.T) {
	if cancelJobPrefix("withdrawal", "w1") != "cancel:withdrawal:w1:" || releaseJobPrefix("w1") != "claim-release:w1:" {
		t.Fatal(cancelJobPrefix("withdrawal", "w1"), releaseJobPrefix("w1"))
	}
}

// VB3b-fix2 P3: the restore of a quarantined output asks the newest attempt that spends it. An older anchored payment w1 (settled, with a cancel
// version that spends the output: by the rule it would be held as claimed) does not decide when a newer payment y1 without the anchor rule spent it
// later: the output comes back available, as for any owner without the anchor rule. With y1 gone, w1 decides: held as claimed by w1.
func TestRestoreAsksTheNewestSpender(t *testing.T) {
	ctx := context.Background()
	for _, newer := range []bool{true, false} {
		e := anchorEnv(t)
		q := e.fund(100_000)
		in := PayloadInput{TxID: q, Vout: 0, Value: 100_000, Path: []uint32{1, 0}, Sequence: SequenceRBF}
		anc := PayloadInput{TxID: e.fund(100_000), Vout: 0, Value: 100_000, Path: []uint32{1, 0}, Sequence: SequenceRBF}
		ins := func(owner, kind, txid string, rule bool, created string, inputs ...PayloadInput) {
			raw, _ := json.Marshal(Payload{Version: PayloadVersion, AnchorRule: rule, Inputs: inputs, Outputs: []PayloadOutput{{Address: e.hot, Value: 1_000}}})
			if _, err := e.a.pool.Exec(ctx, `INSERT INTO btc_attempts (chain, txid, owner_kind, owner_id, kind, payload, fee, created_at, settled_at, settled_height) VALUES ($1,$2,'withdrawal',$3,$4,$5::jsonb,1000,$6::timestamptz,
				CASE WHEN $4='send' AND $3='w1' THEN now() END, CASE WHEN $4='send' AND $3='w1' THEN 1 END)`, e.a.cfg.Chain, txid, owner, kind, raw, created); err != nil {
				t.Fatal(err)
			}
		}
		ins("w1", "send", "aa01", true, "2026-01-01", anc)
		ins("w1", "cancel", "aa02", false, "2026-01-02", anc, in)
		if newer {
			ins("y1", "send", "aa03", false, "2026-01-03", in)
		}
		if err := e.commit(func(tx pgx.Tx) error {
			if ok, why, err := e.a.QuarantineInput(ctx, tx, chain.MissingInput{Outpoint: q + ":0", Why: "missing"}, "withdrawal", "x"); err != nil || !ok {
				return fmt.Errorf("quarantine %v %s", err, why)
			}
			_, err := e.a.ResolveQuarantined(ctx, tx, q+":0", chain.ResolveRestore, "op", "back", true)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		want := OwnerKindClaimed + " w1"
		if newer {
			want = ""
		}
		if e.ownerOf(q) != want {
			t.Fatalf("newer %v: restored to %q, want %q", newer, e.ownerOf(q), want)
		}
	}
}
