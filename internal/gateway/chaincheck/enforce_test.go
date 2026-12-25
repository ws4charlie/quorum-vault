package chaincheck

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// bitcoind writes a new .cookie at every start: the client reads the auth file again on a 401 and repeats that call once with the new credentials.
func TestClientRereadsCookieOn401(t *testing.T) {
	var pass atomic.Value
	pass.Store("first")
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if u, p, ok := r.BasicAuth(); !ok || u != "__cookie__" || p != pass.Load().(string) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"chain": "regtest", "blocks": 1, "headers": 1}, "error": nil, "id": 1})
	}))
	defer srv.Close()
	auth := authFile(t, "__cookie__:first\n", 0o600)
	c, err := NewClient(Config{RPCURL: srv.URL, RPCAuthFile: auth, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.ChainInfo(ctx); err != nil {
		t.Fatal(err)
	}
	// the node restarts: a new cookie on disk, the old one refused
	pass.Store("second")
	if err := os.WriteFile(auth, []byte("__cookie__:second\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	calls.Store(0)
	if _, err := c.ChainInfo(ctx); err != nil {
		t.Fatalf("after the restart: %v", err)
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("%d calls, want 2 (the refused one and its repeat)", n)
	}
	// the file did not change: one call, no repeat, and the refusal is the error (chain_unavailable for the check)
	pass.Store("third")
	calls.Store(0)
	if _, err := c.ChainInfo(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("stale credentials: %v", err)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d calls with an unchanged file, want 1", n)
	}
	in := Input{Txid: txidA, ValueSats: 1, Script: scriptA}
	if r := ReasonOf(Check(ctx, c, Params{AnchorMinConf: 1, InputMinConf: 1}, in)); r != ChainUnavailable {
		t.Fatalf("refused credentials: %s", r)
	}
	// a file made unsafe in between is refused on the re-read, not used
	if err := os.Chmod(auth, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ChainInfo(ctx); err == nil || !strings.Contains(err.Error(), "mode") {
		t.Fatalf("unsafe file on re-read: %v", err)
	}
}

// A null or empty getblockchaininfo answer is an error, never a healthy node (VB4a review P3).
func TestClientChainInfoEmpty(t *testing.T) {
	for name, res := range map[string]any{"null": nil, "empty object": map[string]any{}, "no chain": map[string]any{"blocks": 5, "headers": 5}} {
		t.Run(name, func(t *testing.T) {
			srv := rpcServer(t, "u", "p", func(string, []json.RawMessage) (any, *rpcError) { return res, nil })
			c, err := NewClient(Config{RPCURL: srv.URL, RPCAuthFile: authFile(t, "u:p", 0o600), Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.ChainInfo(context.Background()); err == nil {
				t.Fatal("an empty answer read as healthy")
			}
			if r := ReasonOf(Check(context.Background(), c, Params{AnchorMinConf: 1, InputMinConf: 1}, Input{Txid: txidA, ValueSats: 1, Script: scriptA})); r != ChainUnavailable {
				t.Fatalf("check: %s", r)
			}
		})
	}
}

// Evaluate asks getblockchaininfo once per job and gettxout once per input that is not exempt, and logs and counts nothing.
func TestEvaluateCallsAndNoRecord(t *testing.T) {
	node := &fakeNode{outs: map[string]*TxOut{txidA + ":0": {Confirmations: 3, ValueSats: 10, Script: scriptA}, txidA + ":1": {Confirmations: 3, ValueSats: 10, Script: scriptA}}}
	o := NewObserver("gateway", Config{Mode: ModeEnforce, AnchorMinConf: 2, InputMinConf: 1, Timeout: time.Second, Budget: 2 * time.Second, Network: "regtest"}, node, nil)
	ins := []Input{{Txid: txidA, Vout: 0, ValueSats: 10, Script: scriptA, Anchor: true}, {Txid: txidA, Vout: 1, ValueSats: 10, Script: scriptA},
		{Txid: txidA, Vout: 2, ValueSats: 10, Script: scriptA, OwnSignedParent: true}}
	rs := o.Evaluate(context.Background(), ins)
	if len(rs) != 3 || rs[0].Reason != ResultOK || rs[1].Reason != ResultOK || rs[2].Reason != ResultExempt || rs[2].Err != Exempt {
		t.Fatalf("results %+v", rs)
	}
	if node.infos != 1 || node.txouts != 2 {
		t.Fatalf("getblockchaininfo %d, gettxout %d: want 1 and 2", node.infos, node.txouts)
	}
	var m bytes.Buffer
	o.WriteMetrics(&m)
	if !strings.Contains(m.String(), `qv_zone_chain_check_total{party="gateway",result="ok"} 0`) || !strings.Contains(m.String(), `mode="enforce"} 1`) {
		t.Fatalf("Evaluate counted, or the mode is wrong:\n%s", m.String())
	}
	o.Record("j1", rs[:1])
	m.Reset()
	o.WriteMetrics(&m)
	if !strings.Contains(m.String(), `qv_zone_chain_check_total{party="gateway",result="ok"} 1`) {
		t.Fatalf("Record did not count:\n%s", m.String())
	}
}

// The budget bounds the whole check of a job: a node that hangs gives chain_unavailable for every input within about the budget, not inputs x timeout.
func TestEvaluateBudget(t *testing.T) {
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(readBody(r), "getblockchaininfo") {
			json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"chain": "regtest", "blocks": 1, "headers": 1}, "error": nil, "id": 1})
			return
		}
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer hang.Close()
	cfg := Config{Mode: ModeEnforce, RPCURL: hang.URL, RPCAuthFile: authFile(t, "u:p", 0o600), AnchorMinConf: 1, InputMinConf: 1,
		Timeout: 300 * time.Millisecond, Budget: 500 * time.Millisecond, Network: "regtest"}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	o := NewObserver("cosigner-b", cfg, c, nil)
	ins := make([]Input, 6)
	for i := range ins {
		ins[i] = Input{Txid: txidA, Vout: uint32(i), ValueSats: 1, Script: scriptA}
	}
	start := time.Now()
	rs := o.Evaluate(context.Background(), ins)
	took := time.Since(start)
	for _, r := range rs {
		if r.Reason != ChainUnavailable {
			t.Fatalf("%s: %s", r.Input.Outpoint(), r.Reason)
		}
	}
	if took > 1500*time.Millisecond {
		t.Fatalf("6 inputs took %s: the budget of 500ms did not bound the job (6 x 300ms timeout = 1.8s)", took)
	}
}

func readBody(r *http.Request) string {
	var b bytes.Buffer
	b.ReadFrom(r.Body)
	return b.String()
}

// A node on another network: at start an ALERT, and in enforce the process refuses to start; on every probe an ALERT and unavailable 1.
func TestOpenWrongNetwork(t *testing.T) {
	srv := rpcServer(t, "u", "p", func(string, []json.RawMessage) (any, *rpcError) {
		return map[string]any{"chain": "main", "blocks": 900000, "headers": 900000}, nil
	})
	auth := authFile(t, "u:p", 0o600)
	cfg := Config{Mode: ModeEnforce, RPCURL: srv.URL, RPCAuthFile: auth, AnchorMinConf: 1, InputMinConf: 1, Timeout: time.Second, Budget: time.Second, Network: "regtest"}
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	if _, err := Open(context.Background(), "gateway", cfg, log); err == nil || !strings.Contains(err.Error(), "node on network main, zone on regtest") {
		t.Fatalf("enforce started against a node of another network: %v", err)
	}
	cfg.Mode = ModeObserve
	logs.Reset()
	o, err := Open(context.Background(), "gateway", cfg, log)
	if err != nil {
		t.Fatalf("observe: %v", err)
	}
	if !strings.Contains(logs.String(), "ALERT zone chain check: the party's node is on another network") {
		t.Fatalf("no ALERT at start:\n%s", logs.String())
	}
	logs.Reset()
	if err := o.Probe(context.Background()); !IsWrongNetwork(err) {
		t.Fatalf("probe: %v", err)
	}
	if !strings.Contains(logs.String(), "node on network main, zone on regtest") {
		t.Fatalf("the probe did not say it again:\n%s", logs.String())
	}
	var m bytes.Buffer
	o.WriteMetrics(&m)
	if !strings.Contains(m.String(), `qv_zone_chain_check_unavailable{party="gateway"} 1`) {
		t.Fatalf("unavailable not set:\n%s", m.String())
	}
	// a node that is only down does not stop an enforce start (its signings are retryable refusals until it answers)
	cfg.Mode, cfg.RPCURL = ModeEnforce, "http://127.0.0.1:1"
	logs.Reset()
	if _, err := Open(context.Background(), "gateway", cfg, log); err != nil {
		t.Fatalf("enforce with the node down: %v", err)
	}
	if !strings.Contains(logs.String(), "ALERT zone chain check: the party's node cannot answer") {
		t.Fatalf("no ALERT for a node down at start:\n%s", logs.String())
	}
}

// Record in enforce says the refusal, and a node that cannot answer is an ALERT (it pauses that party's signing).
func TestRecordEnforceLog(t *testing.T) {
	var logs bytes.Buffer
	o := NewObserver("cosigner-c", Config{Mode: ModeEnforce, AnchorMinConf: 1, InputMinConf: 1, Timeout: time.Second, Budget: time.Second}, &fakeNode{}, slog.New(slog.NewTextHandler(&logs, nil)))
	in := Input{Txid: txidA, ValueSats: 1, Script: scriptA}
	o.Record("j", []Result{{Input: in, Reason: ValueMismatch, Err: &Error{Reason: ValueMismatch, Outpoint: in.Outpoint(), Detail: "x"}},
		{Input: in, Reason: ChainUnavailable, Err: &Error{Reason: ChainUnavailable, Outpoint: in.Outpoint(), Detail: "down"}}})
	for _, want := range []string{"ALERT zone chain check mismatch (enforce: refused)", "ALERT zone chain check: the party's node cannot answer (enforce: retried)"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("missing %q:\n%s", want, logs.String())
		}
	}
}

// missing and too_few_confirmations are Pending (a retry) for one outpoint while its lag_grace runs from this node's first such answer, and final after
// it; value and script mismatches are final at once. Only a final mismatch counts in the mismatch series. Another answer resets the outpoint's clock.
func TestRecordLagGrace(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	o := NewObserver("gateway", Config{Mode: ModeEnforce, AnchorMinConf: 1, InputMinConf: 1, Timeout: time.Second, Budget: time.Second, LagGrace: 20 * time.Minute},
		&fakeNode{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	o.SetClock(func() time.Time { return now })
	a := Input{Txid: txidA, ValueSats: 1, Script: scriptA}
	b := Input{Txid: txidA, Vout: 1, ValueSats: 1, Script: scriptA}
	res := func(in Input, r Reason) Result {
		return Result{Input: in, Reason: r, Err: &Error{Reason: r, Outpoint: in.Outpoint()}}
	}
	mism := func() string {
		var m bytes.Buffer
		o.WriteMetrics(&m)
		var out []string
		for _, l := range strings.Split(m.String(), "\n") {
			if strings.HasPrefix(l, "qv_zone_chain_check_mismatch_total") && !strings.HasSuffix(l, " 0") {
				out = append(out, l)
			}
		}
		return strings.Join(out, ";")
	}
	got := o.Record("j", []Result{res(a, Missing), res(b, ValueMismatch)})
	if !got[0].Pending || !got[0].FinalAt.Equal(now.Add(20*time.Minute)) || got[1].Pending {
		t.Fatalf("first answer: %+v", got)
	}
	if m := mism(); !strings.Contains(m, `reason="value_mismatch"} 1`) || strings.Contains(m, "missing") {
		t.Fatalf("mismatch series: %s", m)
	}
	now = now.Add(19 * time.Minute)
	if got = o.Record("j", []Result{res(a, TooFewConfirmations)}); !got[0].Pending { // the clock is the outpoint's, not the reason's
		t.Fatalf("within grace: %+v", got)
	}
	now = now.Add(time.Minute)
	if got = o.Record("j", []Result{res(a, Missing)}); got[0].Pending {
		t.Fatalf("after grace still pending: %+v", got)
	}
	if m := mism(); !strings.Contains(m, `reason="missing"} 1`) {
		t.Fatalf("final missing not counted: %s", m)
	}
	// ok resets: a later lag on the same outpoint gets a fresh grace
	o.Record("j", []Result{{Input: a, Reason: ResultOK}})
	if got = o.Record("j", []Result{res(a, Missing)}); !got[0].Pending {
		t.Fatalf("after ok, a new lag: %+v", got)
	}
	// chain_unavailable does not reset the clock nor start one
	now = now.Add(21 * time.Minute)
	o.Record("j", []Result{res(a, ChainUnavailable)})
	if got = o.Record("j", []Result{res(a, Missing)}); got[0].Pending {
		t.Fatalf("chain_unavailable reset the clock: %+v", got)
	}
	// lag_grace 0: final at once
	o0 := NewObserver("gateway", Config{Mode: ModeEnforce, AnchorMinConf: 1, InputMinConf: 1, Timeout: time.Second, Budget: time.Second},
		&fakeNode{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if got = o0.Record("j", []Result{res(a, Missing)}); got[0].Pending {
		t.Fatalf("lag_grace 0: %+v", got)
	}
}

// Two calls meet the same 401 at once (VB4b-fix1 P3): the first to read the file again gets the new cookie; the second finds the file unchanged
// since that read, but its own request used the old one, so it repeats too. Both succeed.
func TestClientConcurrent401(t *testing.T) {
	var arrived sync.WaitGroup
	arrived.Add(2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, _ := r.BasicAuth()
		if u == "__cookie__" && p == "first" {
			arrived.Done()
			arrived.Wait() // both calls in flight with the old cookie
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if p != "second" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"chain": "regtest", "blocks": 1, "headers": 1}, "error": nil, "id": 1})
	}))
	defer srv.Close()
	auth := authFile(t, "__cookie__:first\n", 0o600)
	c, err := NewClient(Config{RPCURL: srv.URL, RPCAuthFile: auth, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(auth, []byte("__cookie__:second\n"), 0o600); err != nil { // the node restarted
		t.Fatal(err)
	}
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { _, err := c.ChainInfo(context.Background()); errs <- err }()
	}
	for i := 0; i < 2; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
}

// In observe a lag answer (missing, too_few_confirmations) is a mismatch at once: counted, an ALERT line that says the node may be behind, never
// Pending (the job signs and never comes back, so a grace would hide it). The same outpoint in enforce: 0 while pending, 1 when final (fix1a A2).
func TestRecordLagBothModes(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	in := Input{Txid: txidA, ValueSats: 1, Script: scriptA}
	res := []Result{{Input: in, Reason: Missing, Err: &Error{Reason: Missing, Outpoint: in.Outpoint()}}}
	missing := func(o *Observer) string {
		var m bytes.Buffer
		o.WriteMetrics(&m)
		for _, l := range strings.Split(m.String(), "\n") {
			if strings.HasPrefix(l, `qv_zone_chain_check_mismatch_total{party="gateway",reason="missing"} `) {
				return strings.TrimPrefix(l, `qv_zone_chain_check_mismatch_total{party="gateway",reason="missing"} `)
			}
		}
		return "?"
	}
	for _, mode := range []Mode{ModeObserve, ModeEnforce} {
		var logs bytes.Buffer
		o := NewObserver("gateway", Config{Mode: mode, AnchorMinConf: 1, InputMinConf: 1, Timeout: time.Second, Budget: time.Second, LagGrace: 20 * time.Minute},
			&fakeNode{}, slog.New(slog.NewTextHandler(&logs, nil)))
		o.SetClock(func() time.Time { return now })
		got := o.Record("j", res)
		if mode == ModeObserve {
			if got[0].Pending || missing(o) != "1" || !strings.Contains(logs.String(), "ALERT zone chain check mismatch (observe: not refused; the node may be behind)") {
				t.Fatalf("observe: pending=%v missing=%s\n%s", got[0].Pending, missing(o), logs.String())
			}
			continue
		}
		if !got[0].Pending || missing(o) != "0" || strings.Contains(logs.String(), "ALERT") {
			t.Fatalf("enforce, first answer: pending=%v missing=%s\n%s", got[0].Pending, missing(o), logs.String())
		}
		now = now.Add(20 * time.Minute)
		if got = o.Record("j", res); got[0].Pending || missing(o) != "1" || !strings.Contains(logs.String(), "ALERT zone chain check mismatch (enforce: refused)") {
			t.Fatalf("enforce, after the grace: pending=%v missing=%s\n%s", got[0].Pending, missing(o), logs.String())
		}
	}
}

// The lag clock does not hold another intent past its grace (VB4b-fix1 P3): another intent that asks after the grace of one that never came back gets a
// fresh grace; the same intent's attempts (one intent id) stay final. Lag, recover, lag again: Pending again.
func TestRecordLagClockFresh(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	o := NewObserver("gateway", Config{Mode: ModeEnforce, AnchorMinConf: 1, InputMinConf: 1, Timeout: time.Second, Budget: time.Second, LagGrace: 20 * time.Minute},
		&fakeNode{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	o.SetClock(func() time.Time { return now })
	in := Input{Txid: txidA, ValueSats: 1, Script: scriptA}
	lag := []Result{{Input: in, Reason: Missing, Err: &Error{Reason: Missing, Outpoint: in.Outpoint()}}}
	pending := func(job, owner string) bool { return o.RecordFor(job, owner, lag)[0].Pending }
	// intent A lags and never comes back; B asks after A's grace: a fresh grace, not a refusal
	if !pending("ja", "A") {
		t.Fatal("A's first lag not pending")
	}
	now = now.Add(25 * time.Minute)
	if !pending("jb", "B") {
		t.Fatal("B, after A's grace ended: refused at once with no grace")
	}
	// final for B once its grace ends; B's other attempts (same intent id, another job) stay final; another intent C gets a fresh grace
	now = now.Add(20 * time.Minute)
	if pending("jb", "B") {
		t.Fatal("B after its own grace still pending")
	}
	if pending("jb.1", "B") {
		t.Fatal("another job of B (the same transaction's next input) got a fresh grace after B's final verdict")
	}
	if !pending("jc", "C") {
		t.Fatal("another intent after B's grace: refused at once")
	}
	// lag, recover, lag again: Pending again
	o.RecordFor("jc", "C", []Result{{Input: in, Reason: ResultOK}})
	now = now.Add(time.Hour)
	if !pending("jd", "D") {
		t.Fatal("lag after recovery not pending")
	}
	// another intent within the first one's grace shares the outpoint's clock
	now = now.Add(15 * time.Minute)
	if r := o.RecordFor("je", "E", lag)[0]; !r.Pending || !r.FinalAt.Equal(now.Add(5*time.Minute)) {
		t.Fatalf("E within D's grace: %+v", r)
	}
}
