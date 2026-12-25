package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/gateway/chaincheck"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// fakeChain is a party's node for the hook tests: outputs by outpoint, a down switch, and the gettxout calls it was asked.
type fakeChain struct {
	mu     sync.Mutex
	outs   map[string]*chaincheck.TxOut
	down   bool
	asked  []string
	infos  int
	inside func() // set by a test: whether a call to the node runs under the guard's lock (must never)
}

func (f *fakeChain) TxOut(_ context.Context, txid string, vout uint32) (*chaincheck.TxOut, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.inside != nil {
		f.inside()
	}
	op := fmt.Sprintf("%s:%d", txid, vout)
	f.asked = append(f.asked, op)
	if f.down {
		return nil, errors.New("connection refused")
	}
	if o := f.outs[op]; o != nil {
		c := *o
		return &c, nil
	}
	return nil, nil
}

func (f *fakeChain) ChainInfo(context.Context) (chaincheck.ChainInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.infos++
	if f.down {
		return chaincheck.ChainInfo{}, errors.New("connection refused")
	}
	return chaincheck.ChainInfo{Chain: "regtest", Blocks: 200, Headers: 200}, nil
}

func (f *fakeChain) askedN() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.asked)
}

func (f *fakeChain) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

// hookSide is one zone party with the real decider and its own zone chain check: the gateway (Gateway.RunOnce) or a cosigner (its own guard).
type hookSide struct {
	t      *testing.T
	b      *btcH
	name   string
	node   *fakeChain
	obs    *chaincheck.Observer
	guard  *Guard
	decide func(j signjob.Job) (outcome, reason string) // signed, refused or retry
	runs   int
}

func newHookSide(t *testing.T, name string, mode chaincheck.Mode, opts ...func(*chaincheck.Config)) *hookSide {
	t.Helper()
	b := newBTCHarnessSoft(t)
	node := &fakeChain{outs: map[string]*chaincheck.TxOut{}}
	cfg := chaincheck.Config{Mode: mode, AnchorMinConf: 2, InputMinConf: 1, Timeout: time.Second, Budget: 2 * time.Second, Network: "regtest"}
	for _, o := range opts {
		o(&cfg)
	}
	obs := chaincheck.NewObserver(name, cfg, node, nil)
	s := &hookSide{t: t, b: b, name: name, node: node, obs: obs, guard: b.guard}
	if name == "gateway" {
		b.gw.dec.SetChainCheck(obs)
		s.decide = func(j signjob.Job) (string, string) {
			s.runs++
			j.ID = fmt.Sprintf("%s-%d", j.ID, s.runs) // a retried job comes back as a new row here; the decision does not read the job's id
			d := b.run(j)
			switch d.Outcome {
			case OutcomeSigned, OutcomeReplayed:
				return "signed", ""
			case OutcomeRejected:
				return "refused", d.Reason
			case OutcomeRetry:
				return "retry", d.Reason
			}
			return string(d.Outcome), d.Reason
		}
		return s
	}
	g := mustGuard(t, b.harness)
	s.guard = g
	cos := NewDecider(b.cfg, b.gw.codecs, g, ModeCosigner, b.clock)
	cos.SetChainCheck(obs)
	s.decide = func(j signjob.Job) (string, string) {
		path, err := btc.ParsePath(j.KeyRef)
		if err != nil {
			t.Fatal(err)
		}
		key, err := b.tree.At(context.Background(), path)
		if err != nil {
			t.Fatal(err)
		}
		_, err = cos.Decide(context.Background(), j, key.PublicKey())
		if err == nil {
			return "signed", ""
		}
		if why, ok := IsRejection(err); ok {
			return "refused", why
		}
		return "retry", err.Error()
	}
	return s
}

// fund puts in on the node: its value, the script of its key path, conf confirmations.
func (s *hookSide) fund(conf int64, ins ...btc.PayloadInput) {
	s.t.Helper()
	for _, in := range ins {
		script, err := chaincheck.KeyPathScript(s.b.acct, 1, in.Path)
		if err != nil {
			s.t.Fatal(err)
		}
		s.node.set(func() {
			s.node.outs[op(in)] = &chaincheck.TxOut{Confirmations: conf, ValueSats: in.Value, Script: script}
		})
	}
}

func (s *hookSide) want(js []signjob.Job, outcome, prefix string) {
	s.t.Helper()
	for _, j := range js {
		o, r := s.decide(j)
		if o != outcome || !strings.HasPrefix(r, prefix) && !strings.Contains(r, prefix) {
			s.t.Fatalf("%s, job %s: %s %q, want %s %q", s.name, j.ID, o, r, outcome, prefix)
		}
	}
}

func (s *hookSide) sign(js []signjob.Job) { s.t.Helper(); s.want(js, "signed", "") }

func (s *hookSide) owner(claim string) (string, string) {
	var id, kind string
	s.guard.pool.QueryRow(context.Background(), `SELECT intent_id, kind FROM exclusive_claims WHERE chain=$1 AND claim=$2`, btcChain, claim).Scan(&id, &kind)
	return id, kind
}

func (s *hookSide) metric(name, label, value string) string {
	var m bytes.Buffer
	s.obs.WriteMetrics(&m)
	key := fmt.Sprintf(`%s{party=%q,%s=%q} `, name, s.name, label, value)
	if label == "" {
		key = fmt.Sprintf(`%s{party=%q} `, name, s.name)
	}
	for _, line := range strings.Split(m.String(), "\n") {
		if strings.HasPrefix(line, key) {
			return strings.TrimPrefix(line, key)
		}
	}
	s.t.Fatalf("no series %s in\n%s", key, m.String())
	return ""
}

func (s *hookSide) total(result chaincheck.Reason) string {
	return s.metric("qv_zone_chain_check_total", "result", string(result))
}

var hookSides = []string{"gateway", "cosigner"}

// Only a first claim is asked of the node: a new intent's inputs (at its first job; its other jobs find them held), an input that newly joins an
// anchored intent. A retry, another signature of the same transaction and a replacement spending inputs the intent holds are not.
func TestChainCheckHookFirstClaimOnly(t *testing.T) {
	for _, side := range hookSides {
		t.Run(side, func(t *testing.T) {
			s := newHookSide(t, side, chaincheck.ModeEnforce)
			b := s.b
			in := wdIntent("w1", b.other, 100_000)
			a, x := btcIn(1, 0, 150_000, 1, 0), btcIn(2, 0, 150_000, 1, 0)
			s.fund(3, a, x)
			p := anchored(b.withInputs(b.twoInputs(150_000, 150_000, b.other, 0), 20_000, a, x))
			js := b.jobs("w1", in, p, "auto")
			s.sign(js)
			if n := s.node.askedN(); n != 2 {
				t.Fatalf("a new intent's two inputs: %d gettxout, want 2 (once, at its first job)", n)
			}
			// a retry of the same digest (a stored signature on the gateway, a repeat on a cosigner): nothing asked
			s.sign(js[:1])
			// a replacement spending the inputs the intent holds, for a higher fee: nothing asked (an earlier version may have spent them)
			s.node.set(func() { s.node.down = true }) // and the node being down does not matter for it
			s.sign(b.jobs("r1", in, anchored(b.withInputs(p, 25_000, a, x)), "auto"))
			if n := s.node.askedN(); n != 2 {
				t.Fatalf("retry and replacement asked the node: %d gettxout", n)
			}
			s.node.set(func() { s.node.down = false })
			// a free input joins the anchored intent: a first claim, asked once
			free := btcIn(9, 0, 160_000, 1, 0)
			s.fund(1, free)
			s.sign(b.jobs("r2", in, anchored(b.withInputs(p, 26_000, a, free)), "auto"))
			if n := s.node.askedN(); n != 3 || s.node.asked[2] != op(free) {
				t.Fatalf("the joining input: asked %v", s.node.asked)
			}
			if got := s.total(chaincheck.ResultOK); got != "3" {
				t.Fatalf("ok %s, want 3", got)
			}
		})
	}
}

// A released claim (VB3b Z1) taken over by another intent is a first claim of that intent: asked of the node and judged.
func TestChainCheckHookReleasedClaimTakenOver(t *testing.T) {
	for _, side := range hookSides {
		t.Run(side, func(t *testing.T) {
			s := newHookSide(t, side, chaincheck.ModeEnforce)
			b := s.b
			in := wdIntent("w1", b.other, 100_000)
			a, x, free, other := btcIn(1, 0, 150_000, 1, 0), btcIn(2, 0, 150_000, 1, 0), btcIn(9, 0, 160_000, 1, 0), btcIn(8, 0, 150_000, 1, 0)
			s.fund(3, a, x, free, other)
			p := anchored(b.withInputs(b.twoInputs(150_000, 150_000, b.other, 0), 20_000, a, x))
			s.sign(b.jobs("w1", in, p, "auto"))
			r1 := b.jobs("r1", in, anchored(b.withInputs(p, 25_000, a, free)), "auto")
			if side == "gateway" {
				b.tree.fail.Store(true) // r1 reserved, never signed: free stays w1's until the cancel
				if o, _ := s.decide(r1[0]); o == "signed" {
					t.Fatal("the failing signer signed")
				}
				b.tree.fail.Store(false)
			} else {
				s.sign(r1[:1])
			}
			cp := btc.Payload{Version: 2, Inputs: []btc.PayloadInput{a, x}, Outputs: []btc.PayloadOutput{{Address: b.hot0, Value: 290_000}}}
			s.sign(b.jobs("k1", signjob.Intent{Kind: "cancel", ID: "cancel-w1", PartitionID: btcPartition, To: b.hot0, Amount: "0"}, cp))
			if id, kind := s.owner(op(free)); id != "w1" || kind != ClaimReleased {
				t.Fatalf("free is %s/%s, want released by w1", id, kind)
			}
			// w2 takes the released input: a first claim, so its value is judged against the node; one sat off is refused
			s.fund(3, btc.PayloadInput{TxID: free.TxID, Vout: free.Vout, Value: free.Value + 1, Path: free.Path})
			before := s.node.askedN()
			w2 := b.jobs("w2", wdIntent("w2", b.other, 100_000), anchored(b.withInputs(p, 20_000, free, other)), "auto")
			s.want(w2[:1], "refused", ReasonChainCheck+": value_mismatch")
			if s.node.askedN()-before != 2 {
				t.Fatalf("w2's inputs (the released one and a free one): %v", s.node.asked[before:])
			}
			if id, kind := s.owner(op(free)); id != "w1" || kind != ClaimReleased {
				t.Fatalf("the refusal took the claim: %s/%s", id, kind)
			}
			s.fund(3, free)
			s.sign(w2)
			if id, _ := s.owner(op(free)); id != "w2" {
				t.Fatalf("free is %s's, want w2's", id)
			}
		})
	}
}

// Each reason: observe signs and counts it, enforce refuses with it (a mismatch, not retryable; here lag_grace is 0, so missing and
// too_few_confirmations are final at once: TestChainCheckHookLagGrace has the grace) or as a retry (chain_unavailable), and nothing is signed or
// claimed by a refusal. A node that comes back lets the same job sign.
func TestChainCheckHookReasons(t *testing.T) {
	type tc struct {
		reason chaincheck.Reason
		prep   func(s *hookSide, a, x btc.PayloadInput)
	}
	cases := []tc{
		{chaincheck.Missing, func(s *hookSide, a, x btc.PayloadInput) { s.fund(3, a) }},
		{chaincheck.ValueMismatch, func(s *hookSide, a, x btc.PayloadInput) {
			s.fund(3, a)
			s.fund(3, btc.PayloadInput{TxID: x.TxID, Vout: x.Vout, Value: x.Value + 1, Path: x.Path})
		}},
		{chaincheck.ScriptMismatch, func(s *hookSide, a, x btc.PayloadInput) {
			s.fund(3, a)
			s.fund(3, btc.PayloadInput{TxID: x.TxID, Vout: x.Vout, Value: x.Value, Path: []uint32{1, 7}}) // another key's script
		}},
		{chaincheck.TooFewConfirmations, func(s *hookSide, a, x btc.PayloadInput) { s.fund(1, a, x) }}, // the anchor needs 2
		{chaincheck.ChainUnavailable, func(s *hookSide, a, x btc.PayloadInput) { s.fund(3, a, x); s.node.set(func() { s.node.down = true }) }},
	}
	for _, side := range hookSides {
		for _, mode := range []chaincheck.Mode{chaincheck.ModeObserve, chaincheck.ModeEnforce} {
			for _, c := range cases {
				t.Run(fmt.Sprintf("%s/%s/%s", side, mode, c.reason), func(t *testing.T) {
					s := newHookSide(t, side, mode)
					b := s.b
					a, x := btcIn(1, 0, 150_000, 1, 0), btcIn(2, 0, 150_000, 1, 0)
					c.prep(s, a, x)
					js := b.jobs("w1", wdIntent("w1", b.other, 100_000), anchored(b.withInputs(b.twoInputs(150_000, 150_000, b.other, 0), 20_000, a, x)), "auto")
					calls := b.tree.calls.Load()
					if mode == chaincheck.ModeObserve {
						s.sign(js)
						if got := s.total(c.reason); got == "0" {
							t.Fatalf("%s not counted", c.reason)
						}
						if c.reason != chaincheck.ChainUnavailable {
							if got := s.metric("qv_zone_chain_check_mismatch_total", "reason", string(c.reason)); got != "1" {
								t.Fatalf("mismatch_total %s", got)
							}
						}
						return
					}
					if c.reason == chaincheck.ChainUnavailable {
						s.want(js[:1], "retry", string(chaincheck.ChainUnavailable))
						if got := s.metric("qv_zone_chain_check_unavailable", "", ""); got != "1" {
							t.Fatalf("unavailable %s, want 1", got)
						}
					} else {
						s.want(js[:1], "refused", ReasonChainCheck+": "+string(c.reason))
					}
					if got := s.total(c.reason); got == "0" {
						t.Fatalf("%s not counted", c.reason)
					}
					if side == "gateway" && b.tree.calls.Load() != calls {
						t.Fatal("a refused job was signed")
					}
					if id, _ := s.owner(op(a)); id != "" {
						t.Fatalf("a refusal claimed the anchor for %s", id)
					}
					if c.reason == chaincheck.ChainUnavailable {
						s.node.set(func() { s.node.down = false }) // the node is back: the same job signs
						s.sign(js)
					}
				})
			}
		}
	}
}

// The change of the zone's own signed CPFP parent is exempt: not asked of the node (it is not in a block yet), counted as exempt, signed in enforce.
func TestChainCheckHookExemptParent(t *testing.T) {
	for _, side := range hookSides {
		t.Run(side, func(t *testing.T) {
			s := newHookSide(t, side, chaincheck.ModeEnforce)
			b := s.b
			s.fund(3, btcIn(1, 0, 150_000, 1, 0), btcIn(2, 0, 150_000, 1, 0))
			pp := btc.Payload{Version: 2, Inputs: []btc.PayloadInput{btcIn(1, 0, 150_000, 1, 0), btcIn(2, 0, 150_000, 1, 0)},
				Outputs: []btc.PayloadOutput{{Address: b.other, Value: 100_000}, {Address: b.hot0, Value: 198_000}}}
			s.sign(b.jobs("w1", wdIntent("w1", b.other, 100_000), pp, "auto"))
			u, _ := btc.BuildUnsigned(pp, b.acct)
			before := s.node.askedN()
			p, in := b.child("cpfp-w1", u.TxID, 198_000, 3_000)
			extra := btcIn(90, 0, 40_000, 1, 0) // a coin of the same shard beside it: asked
			s.fund(1, extra)
			p.Inputs = append(p.Inputs, extra)
			p.Outputs[0].Value += 40_000
			s.sign(b.jobs("c1", in, p))
			if asked := s.node.asked[before:]; len(asked) != 1 || asked[0] != op(extra) {
				t.Fatalf("asked %v, want only the extra coin (the parent's change is exempt)", asked)
			}
			if got := s.total(chaincheck.ResultExempt); got != "1" {
				t.Fatalf("exempt %s", got)
			}
		})
	}
}

// The check runs before the guard transaction; an input that became a first claim after it (held at the snapshot, released before the lock by the
// cancel of its anchored intent, VB3b Z1) has no result and is never signed unchecked: enforce retries (chain_recheck), and the next decision
// checks it.
func TestChainCheckHookChangeBeforeGuard(t *testing.T) {
	for _, side := range hookSides {
		for _, mode := range []chaincheck.Mode{chaincheck.ModeEnforce, chaincheck.ModeObserve} {
			t.Run(side+"/"+string(mode), func(t *testing.T) {
				s := newHookSide(t, side, mode)
				b := s.b
				in := wdIntent("w1", b.other, 100_000)
				a, x, free, y := btcIn(1, 0, 150_000, 1, 0), btcIn(2, 0, 150_000, 1, 0), btcIn(9, 0, 160_000, 1, 0), btcIn(3, 0, 150_000, 1, 0)
				s.fund(3, a, x, free, y)
				p := anchored(b.withInputs(b.twoInputs(150_000, 150_000, b.other, 0), 20_000, a, x))
				s.sign(b.jobs("w1", in, p, "auto"))
				r1 := b.jobs("r1", in, anchored(b.withInputs(p, 25_000, a, free)), "auto")
				if side == "gateway" {
					b.tree.fail.Store(true) // r1 reserved, never signed: free is w1's
					if o, _ := s.decide(r1[0]); o == "signed" {
						t.Fatal("the failing signer signed")
					}
					b.tree.fail.Store(false)
				} else {
					s.sign(r1[:1])
				}
				// w2 spends y (free) and free (w1's at the snapshot). Between the check and the lock, w1's cancel is signed: free is released.
				cp := btc.Payload{Version: 2, Inputs: []btc.PayloadInput{a, x}, Outputs: []btc.PayloadOutput{{Address: b.hot0, Value: 290_000}}}
				k1 := b.jobs("k1", signjob.Intent{Kind: "cancel", ID: "cancel-w1", PartitionID: btcPartition, To: b.hot0, Amount: "0"}, cp)
				chainCheckAfterPrecheck = func() {
					chainCheckAfterPrecheck = nil
					s.sign(k1)
				}
				defer func() { chainCheckAfterPrecheck = nil }()
				w2 := b.jobs("w2", wdIntent("w2", b.other, 100_000), anchored(b.withInputs(p, 20_000, y, free)), "auto")
				before := s.node.askedN()
				if mode == chaincheck.ModeObserve {
					// observe never refuses: signed, counted under its own result
					s.sign(w2)
					if got := s.total(chaincheck.ChainRecheck); got != "1" {
						t.Fatalf("chain_recheck %s, want 1", got)
					}
					if id, _ := s.owner(op(free)); id != "w2" {
						t.Fatalf("free is %s's, want w2's", id)
					}
					return
				}
				s.want(w2[:1], "retry", ChainRecheck)
				if asked := s.node.asked[before:]; len(asked) != 1 || asked[0] != op(y) {
					t.Fatalf("asked %v, want only y (free was held at the snapshot)", asked)
				}
				if id, kind := s.owner(op(free)); id != "w1" || kind != ClaimReleased {
					t.Fatalf("free is %s/%s after the retry, want released by w1 (not taken unchecked)", id, kind)
				}
				if id, _ := s.owner(op(y)); id != "" {
					t.Fatalf("the retry claimed y for %s", id)
				}
				before = s.node.askedN()
				s.sign(w2)
				if asked := s.node.asked[before:]; len(asked) != 2 {
					t.Fatalf("the next decision asked %v, want y and free", asked)
				}
				if id, _ := s.owner(op(free)); id != "w2" {
					t.Fatalf("free is %s's, want w2's", id)
				}
			})
		}
	}
}

// No call to the node runs under the guard's lock: while the node answers, another decision of the same chain takes the lock at once.
func TestChainCheckHookNoRPCUnderTheLock(t *testing.T) {
	s := newHookSide(t, "gateway", chaincheck.ModeEnforce)
	b := s.b
	a := btcIn(1, 0, 150_000, 1, 0)
	s.fund(3, a, btcIn(2, 0, 150_000, 1, 0))
	locked := 0
	s.node.inside = func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := s.guard.Do(ctx, btcChain, func(*GuardTx) error { return nil }); err != nil {
			locked++
		}
	}
	s.sign(b.jobs("w1", wdIntent("w1", b.other, 100_000), b.twoInputs(150_000, 150_000, b.other, 180_000), "auto"))
	if locked != 0 || s.node.askedN() == 0 {
		t.Fatalf("the chain's lock was held during %d of %d calls to the node", locked, s.node.askedN())
	}
}

// Mode off (no check installed, or an observer in mode off): the node is never asked.
func TestChainCheckHookOff(t *testing.T) {
	s := newHookSide(t, "gateway", chaincheck.ModeOff)
	b := s.b
	s.sign(b.jobs("w1", wdIntent("w1", b.other, 100_000), b.twoInputs(150_000, 150_000, b.other, 180_000), "auto"))
	if s.node.askedN() != 0 || s.node.infos != 0 {
		t.Fatal("mode off asked the node")
	}
}

// ChainInputs gives each input's script as the chain shows an output of its key path (the check's KeyPathScript of the account).
func TestBTCCodecChainInputs(t *testing.T) {
	b := newBTCHarnessSoft(t)
	p := anchored(b.twoInputs(150_000, 150_000, b.other, 180_000))
	p.Inputs[1].Path = []uint32{0, 5}
	js := b.jobs("w1", wdIntent("w1", b.other, 100_000), p, "auto")
	ins, err := b.gw.codecs[btcChain].(*BTCCodec).ChainInputs(chainUnsigned(js[0]))
	if err != nil {
		t.Fatal(err)
	}
	for i, in := range ins {
		want, _ := chaincheck.KeyPathScript(b.acct, 1, p.Inputs[i].Path)
		if !bytes.Equal(in.Script, want) || in.ValueSats != p.Inputs[i].Value || in.Anchor != (i == 0) {
			t.Fatalf("input %d: %+v, want script %x", i, in, want)
		}
	}
}

// A party's node one block behind (VB4b-fix0): the anchor is not in its chain yet (missing), then has one confirmation of the two it needs
// (too_few_confirmations). Within lag_grace both are a retry in enforce, not a refusal: nothing is claimed, nothing dropped, no coin held; once the
// block arrives the same job signs. After lag_grace they are final. value_mismatch is final at once.
func TestChainCheckHookLagGrace(t *testing.T) {
	for _, side := range hookSides {
		t.Run(side, func(t *testing.T) {
			s := newHookSide(t, side, chaincheck.ModeEnforce, func(c *chaincheck.Config) { c.LagGrace = 20 * time.Minute })
			now := time.Unix(1_800_000_000, 0)
			s.obs.SetClock(func() time.Time { return now })
			b := s.b
			a, x := btcIn(1, 0, 150_000, 1, 0), btcIn(2, 0, 150_000, 1, 0)
			s.fund(3, x) // the anchor's block has not reached this node
			js := b.jobs("w1", wdIntent("w1", b.other, 100_000), anchored(b.withInputs(b.twoInputs(150_000, 150_000, b.other, 0), 20_000, a, x)), "auto")
			calls := b.tree.calls.Load()
			s.want(js[:1], "retry", string(chaincheck.Missing))
			now = now.Add(10 * time.Minute)
			s.fund(1, a) // one block: the anchor needs two
			s.want(js[:1], "retry", string(chaincheck.TooFewConfirmations))
			for _, in := range []btc.PayloadInput{a, x} {
				if id, _ := s.owner(op(in)); id != "" {
					t.Fatalf("a retry claimed %s for %s", op(in), id)
				}
			}
			if side == "gateway" && b.tree.calls.Load() != calls {
				t.Fatal("a retried job was signed")
			}
			if got := s.metric("qv_zone_chain_check_mismatch_total", "reason", string(chaincheck.Missing)); got != "0" {
				t.Fatalf("a pending missing counted as a mismatch: %s", got)
			}
			now = now.Add(5 * time.Minute)
			s.fund(2, a) // the next block: the same job signs
			s.sign(js)
			if id, _ := s.owner(op(a)); id != "w1" {
				t.Fatalf("the anchor is %q's after signing, want w1's", id)
			}
			// after lag_grace the lag answers are final
			c, y := btcIn(5, 0, 150_000, 1, 0), btcIn(6, 0, 150_000, 1, 0)
			s.fund(3, y)
			j2 := b.jobs("w2", wdIntent("w2", b.other, 100_000), anchored(b.withInputs(b.twoInputs(150_000, 150_000, b.other, 0), 20_000, c, y)), "auto")
			s.want(j2[:1], "retry", string(chaincheck.Missing))
			now = now.Add(20 * time.Minute)
			s.want(j2[:1], "refused", ReasonChainCheck+": "+string(chaincheck.Missing))
			// value_mismatch: final at once, whatever the grace
			d, z := btcIn(7, 0, 150_000, 1, 0), btcIn(8, 0, 150_000, 1, 0)
			s.fund(3, d)
			s.fund(3, btc.PayloadInput{TxID: z.TxID, Vout: z.Vout, Value: z.Value + 1, Path: z.Path})
			j3 := b.jobs("w3", wdIntent("w3", b.other, 100_000), anchored(b.withInputs(b.twoInputs(150_000, 150_000, b.other, 0), 20_000, d, z)), "auto")
			s.want(j3[:1], "refused", ReasonChainCheck+": "+string(chaincheck.ValueMismatch))
		})
	}
}

// Cancels are exempt (VB4b-fix0): with the party's node down in enforce, a cancel of an anchored intent (K) and the release cancel R (the anchor
// alone, already spent on chain) are signed, never asked of the node, and counted exempt.
func TestChainCheckHookCancelsExempt(t *testing.T) {
	for _, side := range hookSides {
		for _, shape := range []string{"K", "R"} {
			t.Run(side+"/"+shape, func(t *testing.T) {
				s := newHookSide(t, side, chaincheck.ModeEnforce)
				b := s.b
				in := wdIntent("w1", b.other, 100_000)
				a, x := btcIn(1, 0, 150_000, 1, 0), btcIn(2, 0, 150_000, 1, 0)
				s.fund(3, a, x)
				p := anchored(b.withInputs(b.twoInputs(150_000, 150_000, b.other, 0), 20_000, a, x))
				s.sign(b.jobs("w1", in, p, "auto"))
				s.node.set(func() { s.node.down = true; s.node.outs = map[string]*chaincheck.TxOut{} }) // down; and the anchor is spent anyway
				before := s.node.askedN()
				cp := btc.Payload{Version: 2, Inputs: []btc.PayloadInput{a, x}, Outputs: []btc.PayloadOutput{{Address: b.hot0, Value: 290_000}}}
				if shape == "R" {
					cp = btc.Payload{Version: 2, Inputs: []btc.PayloadInput{a}, Outputs: []btc.PayloadOutput{{Address: b.hot0, Value: 149_000}}}
				}
				s.sign(b.jobs("k1", signjob.Intent{Kind: "cancel", ID: "cancel-w1", PartitionID: btcPartition, To: b.hot0, Amount: "0"}, cp))
				if s.node.askedN() != before {
					t.Fatalf("a cancel asked the node: %v", s.node.asked[before:])
				}
				if id, kind := s.owner(op(a)); id != "cancel-w1" || kind != "cancel" {
					t.Fatalf("the anchor is %s/%s", id, kind)
				}
			})
		}
	}
}

// The cosigner-free cancel of a compromised generation (the cosigner never recorded the claim, so its inputs are new claims there) is signed by a
// cosigner in enforce whose node is down; the gateway, in enforce with its node down too, signs it.
func TestChainCheckHookCosignerFreeCancelExempt(t *testing.T) {
	r := newBTCGenRig(t)
	ins := coins100(1, 2)
	r.signs(r.wd1("w0", ins), 1) // the gateway claimed them before the check was on; the cosigner never saw w0
	down := func(party string) *chaincheck.Observer {
		return chaincheck.NewObserver(party, chaincheck.Config{Mode: chaincheck.ModeEnforce, AnchorMinConf: 1, InputMinConf: 1, Timeout: time.Second,
			Budget: time.Second, LagGrace: time.Hour, Network: "regtest"}, &fakeChain{down: true}, nil)
	}
	gobs, cobs := down("gateway"), down("cosigner-b")
	r.gw.dec.SetChainCheck(gobs)
	cosGuard := mustGuard(t, r.harness)
	cos := NewDecider(r.cfg, r.gw.codecs, cosGuard, ModeCosigner, r.clock)
	cos.SetChainCheck(cobs)
	pub := mustParseCompressed(t, func() []byte { p, _ := r.acct.PubAt(1, []uint32{1, 0}); return p }())
	r.compromisedActive(r.guard, cosGuard)
	cj := r.cancelOf("n0", ins, r.hot0)
	v, err := cos.Decide(context.Background(), cj[0], pub)
	if err != nil || !v.NeedSign {
		t.Fatalf("cosigner, node down, cosigner-free cancel: %v", err)
	}
	r.signs(cj, 1)
	// the cosigner's two inputs were new claims there: exempt; the gateway took claims w0 held: not first claims, nothing judged
	for o, exempt := range map[*chaincheck.Observer]string{gobs: "0", cobs: "2"} {
		var m bytes.Buffer
		o.WriteMetrics(&m)
		if !strings.Contains(m.String(), `result="exempt"} `+exempt) || !strings.Contains(m.String(), `result="chain_unavailable"} 0`) {
			t.Fatalf("%s:\n%s", o.Party(), m.String())
		}
	}
	// a drain is not exempt: with the node down it is a retry, not a signature
	if _, err := cos.Decide(context.Background(), r.drainOf("d0", coins100(5))[0], pub); err == nil || !errors.Is(err, ErrChainCheckRetry) {
		t.Fatalf("a drain with the cosigner's node down: %v", err)
	}
}

// noInputsCodec is a Bitcoin chain's codec that gives the check no inputs.
type noInputsCodec struct{ ChainCodec }

// A Bitcoin codec that gives no inputs (VB4b-fix1 P3): observe logs and skips (no check, no error); enforce is a retry, never a signature unchecked.
func TestChainCheckHookCodecWithoutInputs(t *testing.T) {
	for _, mode := range []chaincheck.Mode{chaincheck.ModeObserve, chaincheck.ModeEnforce} {
		t.Run(string(mode), func(t *testing.T) {
			s := newHookSide(t, "gateway", mode)
			pre, err := s.b.gw.dec.chainPrecheck(context.Background(), s.b.cfg.Chains[btcChain], noInputsCodec{}, chain.UnsignedTx{}, "withdrawal")
			if mode == chaincheck.ModeObserve {
				if err != nil || pre != nil {
					t.Fatalf("observe: %v %v", pre, err)
				}
				return
			}
			if _, refused := IsRejection(err); err == nil || refused || !errors.Is(err, ErrChainCheckRetry) {
				t.Fatalf("enforce: %v", err)
			}
		})
	}
}

// The gateway has reserved and claimed; the cosigner, in enforce, has a node one block behind (VB4b-fix1 P3): within lag_grace it retries (unavailable,
// never a refusal that would drop the gateway's version), holds no claim meanwhile, and signs once the block reaches its node. The gateway's claims
// stay its intent's throughout.
func TestChainCheckHookCosignerBehindAfterGatewayReserved(t *testing.T) {
	s := newHookSide(t, "cosigner", chaincheck.ModeEnforce, func(c *chaincheck.Config) { c.LagGrace = 20 * time.Minute })
	b := s.b
	a, x := btcIn(1, 0, 150_000, 1, 0), btcIn(2, 0, 150_000, 1, 0)
	js := b.jobs("w1", wdIntent("w1", b.other, 100_000), anchored(b.withInputs(b.twoInputs(150_000, 150_000, b.other, 0), 20_000, a, x)), "auto")
	if d := b.run(js[0]); d.Outcome != OutcomeSigned { // the gateway (no check of its own here) reserves, claims and signs
		t.Fatalf("gateway: %s %q", d.Outcome, d.Reason)
	}
	gwOwner := func(in btc.PayloadInput) string {
		var id string
		b.guard.pool.QueryRow(context.Background(), `SELECT intent_id FROM exclusive_claims WHERE chain=$1 AND claim=$2`, btcChain, op(in)).Scan(&id)
		return id
	}
	s.fund(3, x) // the anchor's block has not reached the cosigner's node
	s.want(js[:1], "retry", string(chaincheck.Missing))
	s.fund(1, a)
	s.want(js[:1], "retry", string(chaincheck.TooFewConfirmations))
	for _, in := range []btc.PayloadInput{a, x} {
		if id, _ := s.owner(op(in)); id != "" {
			t.Fatalf("the cosigner's retry left a claim on %s for %s", op(in), id)
		}
		if id := gwOwner(in); id != "w1" {
			t.Fatalf("the gateway's claim on %s is %q's", op(in), id)
		}
	}
	s.fund(2, a)
	s.sign(js)
	if id, _ := s.owner(op(a)); id != "w1" {
		t.Fatalf("the cosigner's anchor is %q's after signing", id)
	}
}
