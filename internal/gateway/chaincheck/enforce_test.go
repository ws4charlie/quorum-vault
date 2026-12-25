package chaincheck

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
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
	for _, want := range []string{"ALERT zone chain check mismatch (enforce: refused)", "ALERT zone chain check: the party's node cannot answer (enforce: refused), retryable"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("missing %q:\n%s", want, logs.String())
		}
	}
}
