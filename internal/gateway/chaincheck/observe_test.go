package chaincheck

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func metrics(o *Observer) string {
	var b bytes.Buffer
	o.WriteMetrics(&b)
	return b.String()
}

func has(t *testing.T, m, line string) {
	t.Helper()
	if !strings.Contains(m, line+"\n") {
		t.Fatalf("no %q in\n%s", line, m)
	}
}

// Observe mode checks, logs and counts every outcome and never refuses; the counters exist at 0 from the start.
func TestObserveNeverRefuses(t *testing.T) {
	node := &fakeNode{outs: map[string]*TxOut{
		txidA + ":0": {Confirmations: 6, ValueSats: 50_000, Script: scriptA},
		txidA + ":1": {Confirmations: 1, ValueSats: 20_000, Script: scriptA},
	}}
	var logs bytes.Buffer
	o := NewObserver("gateway", Config{Mode: ModeObserve, AnchorMinConf: 6, InputMinConf: 1}, node, slog.New(slog.NewTextHandler(&logs, nil)))
	m := metrics(o)
	for _, r := range Results {
		has(t, m, `qv_zone_chain_check_total{party="gateway",result="`+string(r)+`"} 0`)
	}
	for _, r := range Mismatches {
		has(t, m, `qv_zone_chain_check_mismatch_total{party="gateway",reason="`+string(r)+`"} 0`)
	}
	has(t, m, `qv_zone_chain_check_unavailable{party="gateway"} 0`)
	has(t, m, `qv_zone_chain_check_mode{party="gateway",mode="observe"} 1`)

	res := o.Observe(context.Background(), "job-1", []Input{
		{Txid: txidA, Vout: 0, ValueSats: 50_000, Script: scriptA, Anchor: true}, // ok
		{Txid: txidA, Vout: 1, ValueSats: 20_001, Script: scriptA},               // one sat off
		{Txid: txidA, Vout: 2, ValueSats: 1, Script: scriptA},                    // missing
		{Txid: txidA, Vout: 1, ValueSats: 20_000, Script: scriptA, Anchor: true}, // anchor with 1 of 6
		{Txid: txidA, Vout: 9, OwnSignedParent: true},                            // exempt
	})
	want := []Reason{ResultOK, ValueMismatch, Missing, TooFewConfirmations, ResultExempt}
	if len(res) != len(want) {
		t.Fatalf("results %+v", res)
	}
	for i, r := range res {
		if r.Reason != want[i] {
			t.Fatalf("input %d: %s, want %s", i, r.Reason, want[i])
		}
	}
	m = metrics(o)
	has(t, m, `qv_zone_chain_check_total{party="gateway",result="ok"} 1`)
	has(t, m, `qv_zone_chain_check_total{party="gateway",result="exempt"} 1`)
	has(t, m, `qv_zone_chain_check_mismatch_total{party="gateway",reason="value_mismatch"} 1`)
	has(t, m, `qv_zone_chain_check_mismatch_total{party="gateway",reason="missing"} 1`)
	has(t, m, `qv_zone_chain_check_mismatch_total{party="gateway",reason="too_few_confirmations"} 1`)
	has(t, m, `qv_zone_chain_check_mismatch_total{party="gateway",reason="script_mismatch"} 0`)
	has(t, m, `qv_zone_chain_check_unavailable{party="gateway"} 0`)
	if l := logs.String(); !strings.Contains(l, "ALERT zone chain check mismatch (observe: not refused)") || !strings.Contains(l, txidA+":1") {
		t.Fatalf("the mismatch is not logged with its outpoint:\n%s", l)
	}
}

// A node that goes down shows in the unavailable gauge (from a check and from the probe) and comes back to 0 when it answers again; still no refusal.
func TestObserveUnavailableNode(t *testing.T) {
	node := &fakeNode{err: errors.New("dial tcp: connection refused"), outs: map[string]*TxOut{txidA + ":0": {Confirmations: 6, ValueSats: 1, Script: scriptA}}}
	o := NewObserver("cosigner-b", Config{Mode: ModeObserve, AnchorMinConf: 6, InputMinConf: 1}, node, nil)
	res := o.Observe(context.Background(), "j", []Input{{Txid: txidA, ValueSats: 1, Script: scriptA}})
	if len(res) != 1 || res[0].Reason != ChainUnavailable {
		t.Fatalf("%+v", res)
	}
	m := metrics(o)
	has(t, m, `qv_zone_chain_check_unavailable{party="cosigner-b"} 1`)
	has(t, m, `qv_zone_chain_check_total{party="cosigner-b",result="chain_unavailable"} 1`)
	node.err = nil
	if err := o.Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	has(t, metrics(o), `qv_zone_chain_check_unavailable{party="cosigner-b"} 0`)
	node.ibd = true
	if err := o.Probe(context.Background()); err == nil {
		t.Fatal("initial block download probed as available")
	}
	has(t, metrics(o), `qv_zone_chain_check_unavailable{party="cosigner-b"} 1`)
	node.ibd = false
	if r := o.Observe(context.Background(), "j", []Input{{Txid: txidA, ValueSats: 1, Script: scriptA, Anchor: true}}); r[0].Reason != ResultOK {
		t.Fatalf("%+v", r)
	}
	has(t, metrics(o), `qv_zone_chain_check_unavailable{party="cosigner-b"} 0`)
}

// Mode off: no node, nothing checked, only the mode series.
func TestObserveOff(t *testing.T) {
	o, err := Open(context.Background(), "gateway", Config{Mode: ModeOff}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := o.Observe(context.Background(), "j", []Input{{Txid: txidA}}); r != nil {
		t.Fatalf("mode off checked: %+v", r)
	}
	if err := o.Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	m := metrics(o)
	has(t, m, `qv_zone_chain_check_mode{party="gateway",mode="off"} 1`)
	if strings.Contains(m, "qv_zone_chain_check_total") {
		t.Fatalf("mode off writes check counters:\n%s", m)
	}
	var nilObs *Observer
	if nilObs.Observe(context.Background(), "j", nil) != nil || nilObs.Probe(context.Background()) != nil {
		t.Fatal("a nil observer did something")
	}
}

// Open in mode observe reads the auth file at start: a bad one stops the party.
func TestOpenReadsTheAuthFile(t *testing.T) {
	if _, err := Open(context.Background(), "gateway", Config{Mode: ModeObserve, RPCURL: "http://127.0.0.1:1", RPCAuthFile: authFile(t, "u:p", 0o644), AnchorMinConf: 1, InputMinConf: 1}, nil); err == nil {
		t.Fatal("a world-readable auth file was accepted")
	}
	var logs bytes.Buffer
	o, err := Open(context.Background(), "gateway", Config{Mode: ModeObserve, RPCURL: "http://127.0.0.1:1", RPCAuthFile: authFile(t, "u:secretpw", 0o600), AnchorMinConf: 6, InputMinConf: 1}, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil || o.Mode() != ModeObserve {
		t.Fatalf("%v", err)
	}
	if l := logs.String(); !strings.Contains(l, "mode=observe") || strings.Contains(l, "secretpw") {
		t.Fatalf("start log %q", l)
	}
}
