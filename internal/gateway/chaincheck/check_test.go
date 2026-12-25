package chaincheck

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
)

const txidA = "1111111111111111111111111111111111111111111111111111111111111111"

var scriptA = []byte{0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}

// fakeNode answers from a map of outpoints; err and ibd make it fail.
type fakeNode struct {
	outs   map[string]*TxOut
	err    error
	ibd    bool
	chain  string // "" is regtest
	txouts int
	infos  int
}

func (f *fakeNode) TxOut(_ context.Context, txid string, vout uint32) (*TxOut, error) {
	f.txouts++
	if f.err != nil {
		return nil, f.err
	}
	return f.outs[fmt.Sprintf("%s:%d", txid, vout)], nil
}

func (f *fakeNode) ChainInfo(context.Context) (ChainInfo, error) {
	f.infos++
	if f.err != nil {
		return ChainInfo{}, f.err
	}
	chain := f.chain
	if chain == "" {
		chain = "regtest"
	}
	return ChainInfo{Chain: chain, Blocks: 100, Headers: 100, InitialBlockDownload: f.ibd}, nil
}

func TestCheckReasons(t *testing.T) {
	p := Params{AnchorMinConf: 6, InputMinConf: 1, Network: "regtest"}
	node := func(conf int64, value uint64, script []byte) *fakeNode {
		return &fakeNode{outs: map[string]*TxOut{txidA + ":0": {Confirmations: conf, ValueSats: value, Script: script}}}
	}
	in := Input{Txid: txidA, Vout: 0, ValueSats: 50_000, Script: scriptA}
	anchor := in
	anchor.Anchor = true
	parent := in
	parent.OwnSignedParent = true
	other := in
	other.Vout = 1
	cases := []struct {
		name string
		node *fakeNode
		in   Input
		want Reason
	}{
		{"input ok at M", node(1, 50_000, scriptA), in, ResultOK},
		{"anchor ok at N", node(6, 50_000, scriptA), anchor, ResultOK},
		{"missing (null gettxout)", node(1, 50_000, scriptA), other, Missing},
		{"value one sat off", node(3, 50_001, scriptA), in, ValueMismatch},
		{"script of another key", node(3, 50_000, append([]byte{0x00, 0x14}, bytes.Repeat([]byte{9}, 20)...)), in, ScriptMismatch},
		{"no pinned script", node(3, 50_000, scriptA), Input{Txid: txidA, ValueSats: 50_000}, ScriptMismatch},
		{"anchor below N", node(5, 50_000, scriptA), anchor, TooFewConfirmations},
		{"input below M", node(0, 50_000, scriptA), in, TooFewConfirmations},
		{"node error", &fakeNode{err: errors.New("connection refused")}, in, ChainUnavailable},
		{"initial block download", &fakeNode{ibd: true, outs: node(9, 50_000, scriptA).outs}, in, ChainUnavailable},
		{"malformed txid", node(1, 50_000, scriptA), Input{Txid: "zz", ValueSats: 50_000, Script: scriptA}, Missing},
		{"node on another network", &fakeNode{chain: "main", outs: node(9, 50_000, scriptA).outs}, in, ChainUnavailable},
		// the caller's own signed CPFP parent: exempt, the node is not asked (its change is not in a block yet), and the result is a marker of its own,
		// never nil: a direct caller reading nil as ok does not count it ok
		{"own signed parent exempt", &fakeNode{err: errors.New("must not be asked")}, parent, ResultExempt},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := Check(context.Background(), c.node, p, c.in)
			if got := ReasonOf(err); got != c.want {
				t.Fatalf("reason %s, want %s (err %v)", got, c.want, err)
			}
			if (err == nil) != (c.want == ResultOK) {
				t.Fatalf("err %v for %s", err, c.want)
			}
			if c.want == ResultExempt && err != Exempt {
				t.Fatalf("exempt: got %v, want the Exempt marker", err)
			}
			if err != nil && err != Exempt {
				var e *Error
				if !errors.As(err, &e) || e.Outpoint != c.in.Outpoint() {
					t.Fatalf("not an *Error of the outpoint: %#v", err)
				}
				if e.Retryable() != (c.want == ChainUnavailable) {
					t.Fatalf("retryable %v for %s", e.Retryable(), c.want)
				}
			}
			if c.in.OwnSignedParent && (c.node.txouts != 0 || c.node.infos != 0) {
				t.Fatal("the node was asked about the own signed parent")
			}
			if c.name == "node on another network" && !strings.Contains(err.Error(), "node on network main, zone on regtest") || c.name == "node on another network" && !IsWrongNetwork(err) {
				t.Fatalf("wrong network text: %v", err)
			}
		})
	}
}

// bitcoind's answers as JSON-RPC, for the real client.
func rpcServer(t *testing.T, user, pass string, handle func(method string, params []json.RawMessage) (any, *rpcError)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != user || p != pass {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req struct {
			ID     int64             `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &req); err != nil {
			t.Errorf("bad request %s", b)
		}
		res, rerr := handle(req.Method, req.Params)
		json.NewEncoder(w).Encode(map[string]any{"result": res, "error": rerr, "id": req.ID})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func authFile(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "auth")
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestClientAgainstJSONRPC(t *testing.T) {
	srv := rpcServer(t, "u", "p", func(method string, params []json.RawMessage) (any, *rpcError) {
		switch method {
		case "getblockchaininfo":
			return map[string]any{"chain": "regtest", "blocks": 120, "headers": 120, "initialblockdownload": false}, nil
		case "gettxout":
			if len(params) != 3 || string(params[2]) != "false" {
				t.Errorf("gettxout must exclude the mempool: %s", params)
			}
			if string(params[1]) != "0" {
				return nil, nil // null: no such output
			}
			return json.RawMessage(`{"bestblock":"00","confirmations":7,"value":0.00050000,"scriptPubKey":{"hex":"0014` + strings.Repeat("ab", 20) + `","type":"witness_v0_keyhash"},"coinbase":false}`), nil
		}
		return nil, &rpcError{Code: -32601, Message: "Method not found"}
	})
	cfg := Config{Mode: ModeObserve, RPCURL: srv.URL, RPCAuthFile: authFile(t, "u:p\n", 0o600), AnchorMinConf: 6, InputMinConf: 1, Timeout: time.Second}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	out, err := c.TxOut(ctx, txidA, 0)
	if err != nil || out == nil || out.ValueSats != 50_000 || out.Confirmations != 7 || len(out.Script) != 22 || out.Script[2] != 0xab {
		t.Fatalf("txout %+v %v", out, err)
	}
	if out, err := c.TxOut(ctx, txidA, 1); out != nil || err != nil {
		t.Fatalf("null gettxout: %+v %v", out, err)
	}
	ci, err := c.ChainInfo(ctx)
	if err != nil || ci.Blocks != 120 || ci.InitialBlockDownload {
		t.Fatalf("chain info %+v %v", ci, err)
	}
	// the check on the real client, both ways
	in := Input{Txid: txidA, ValueSats: 50_000, Script: out.Script, Anchor: true}
	if err := Check(ctx, c, ParamsOf(cfg), in); err != nil {
		t.Fatal(err)
	}
	in.ValueSats++
	if r := ReasonOf(Check(ctx, c, ParamsOf(cfg), in)); r != ValueMismatch {
		t.Fatalf("one sat off: %s", r)
	}
	// wrong credentials: the node refuses, which the check counts as unavailable (retryable), never as a pass
	bad, err := NewClient(Config{RPCURL: srv.URL, RPCAuthFile: authFile(t, "u:wrong", 0o600), Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if r := ReasonOf(Check(ctx, bad, ParamsOf(cfg), in)); r != ChainUnavailable {
		t.Fatalf("refused credentials: %s", r)
	}
}

// A node that is down (nothing listens) and one that hangs past the timeout are chain_unavailable.
func TestCheckUnreachableNode(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	down := "http://" + ln.Addr().String()
	ln.Close()
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
		}
	}))
	defer hang.Close()
	auth := authFile(t, "u:p", 0o600)
	for name, u := range map[string]string{"down": down, "hangs": hang.URL} {
		t.Run(name, func(t *testing.T) {
			c, err := NewClient(Config{RPCURL: u, RPCAuthFile: auth, Timeout: 200 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			err = Check(context.Background(), c, Params{AnchorMinConf: 1, InputMinConf: 1}, Input{Txid: txidA, ValueSats: 1, Script: scriptA})
			var e *Error
			if !errors.As(err, &e) || e.Reason != ChainUnavailable || !e.Retryable() {
				t.Fatalf("got %v", err)
			}
			if time.Since(start) > 2*time.Second {
				t.Fatalf("the timeout did not bound the call: %s", time.Since(start))
			}
		})
	}
}

func TestClientAuthFile(t *testing.T) {
	for name, c := range map[string]struct {
		content string
		mode    os.FileMode
		ok      bool
	}{
		"0600":            {"u:p", 0o600, true},
		"0440 (fsGroup)":  {"u:p", 0o440, true},
		"world readable":  {"u:p", 0o604, false},
		"group writable":  {"u:p", 0o620, false},
		"no colon":        {"up", 0o600, false},
		"empty password":  {"u:", 0o600, false},
		"two lines":       {"u:p\nx", 0o600, false},
		"cookie newline":  {"__cookie__:abc\n", 0o600, true},
		"empty user":      {":p", 0o600, false},
		"whitespace only": {"  \n", 0o600, false},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewClient(Config{RPCURL: "http://127.0.0.1:1", RPCAuthFile: authFile(t, c.content, c.mode)})
			if (err == nil) != c.ok {
				t.Fatalf("ok=%v err=%v", c.ok, err)
			}
			if err != nil && strings.Contains(err.Error(), "p\n") {
				t.Fatal("the error carries the file's content")
			}
		})
	}
	if _, err := NewClient(Config{RPCAuthFile: filepath.Join(t.TempDir(), "none")}); err == nil {
		t.Fatal("a missing auth file was accepted")
	}
}

func TestConfigBuild(t *testing.T) {
	good := func() *File {
		return &File{Mode: "observe", RPCURL: "http://127.0.0.1:18443", RPCAuthFile: "/x", AnchorMinConf: 6}
	}
	c, err := (*File)(nil).Build()
	if err != nil || c.Mode != ModeOff {
		t.Fatalf("absent section: %+v %v", c, err)
	}
	c, err = (&File{}).Build()
	if err != nil || c.Mode != ModeOff {
		t.Fatalf("empty mode: %+v %v", c, err)
	}
	c, err = good().Build()
	if err != nil || c.Mode != ModeObserve || c.InputMinConf != 1 || c.AnchorMinConf != 6 || c.Timeout != DefaultTimeout || c.Budget != DefaultBudget {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	f := good()
	f.InputMinConf, f.Timeout, f.Budget = 3, "2s", "6s"
	if c, err = f.Build(); err != nil || c.InputMinConf != 3 || c.Timeout != 2*time.Second || c.Budget != 6*time.Second {
		t.Fatalf("explicit: %+v %v", c, err)
	}
	if !strings.Contains(c.String(), "mode=observe") || !strings.Contains(c.String(), "budget=6s") || strings.Contains(c.String(), "/x") {
		t.Fatalf("log string %q", c.String())
	}
	f = good()
	f.Mode = "enforce"
	if c, err = f.Build(); err != nil || c.Mode != ModeEnforce {
		t.Fatalf("enforce: %+v %v", c, err)
	}
	for name, mut := range map[string]func(*File){
		"budget below timeout": func(f *File) { f.Timeout, f.Budget = "8s", "4s" },
		"budget above 1m":      func(f *File) { f.Budget = "2m" },
		"bad budget":           func(f *File) { f.Budget = "later" },
		"unknown mode":         func(f *File) { f.Mode = "on" },
		"no url":               func(f *File) { f.RPCURL = "" },
		"not http":             func(f *File) { f.RPCURL = "tcp://127.0.0.1:1" },
		"credentials in url":   func(f *File) { f.RPCURL = "http://u:p@127.0.0.1:1" },
		"no auth file":         func(f *File) { f.RPCAuthFile = "" },
		"no anchor_min_conf":   func(f *File) { f.AnchorMinConf = 0 },
		"negative input conf":  func(f *File) { f.InputMinConf = -1 },
		"bad timeout":          func(f *File) { f.Timeout = "soon" },
		"timeout above 1m":     func(f *File) { f.Timeout = "2m" },
		"zero timeout":         func(f *File) { f.Timeout = "0s" },
	} {
		t.Run(name, func(t *testing.T) {
			f := good()
			mut(f)
			if _, err := f.Build(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	// off ignores the rest, so an operator can switch a party off without deleting its node settings
	if c, err := (&File{Mode: "off", AnchorMinConf: -5}).Build(); err != nil || c.Mode != ModeOff {
		t.Fatalf("off: %+v %v", c, err)
	}
}

// KeyPathScript is the P2WPKH script of the key at the path: what the chain shows for an output of that key path.
func TestKeyPathScript(t *testing.T) {
	master, err := hdkeychain.NewMaster(bytes.Repeat([]byte{7}, 32), &chaincfg.RegressionNetParams)
	if err != nil {
		t.Fatal(err)
	}
	pubKey, err := master.Neuter()
	if err != nil {
		t.Fatal(err)
	}
	acct, err := btc.NewAccount("regtest", pubKey.String())
	if err != nil {
		t.Fatal(err)
	}
	s, err := KeyPathScript(acct, 1, []uint32{1, 0})
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := acct.Pub([]uint32{1, 0})
	want := append([]byte{0x00, 0x14}, btcutil.Hash160(pub)...)
	if !bytes.Equal(s, want) {
		t.Fatalf("script %x, want %x", s, want)
	}
	if other, _ := KeyPathScript(acct, 1, []uint32{1, 1}); bytes.Equal(other, s) {
		t.Fatal("two paths, one script")
	}
	if _, err := KeyPathScript(acct, 1, []uint32{1 << 31, 0}); err == nil {
		t.Fatal("a hardened path was accepted")
	}
}

// InputsOf carries the pins over, marks input 0 the anchor only under the anchor rule, and marks the own signed parent.
func TestInputsOf(t *testing.T) {
	master, _ := hdkeychain.NewMaster(bytes.Repeat([]byte{8}, 32), &chaincfg.RegressionNetParams)
	pubKey, _ := master.Neuter()
	acct, err := btc.NewAccount("regtest", pubKey.String())
	if err != nil {
		t.Fatal(err)
	}
	txB := strings.Repeat("22", 32)
	p := btc.Payload{Version: 2, AnchorRule: true, Inputs: []btc.PayloadInput{
		{TxID: txidA, Vout: 1, Value: 70_000, Path: []uint32{1, 0}, Sequence: btc.SequenceRBF},
		{TxID: txB, Vout: 0, Value: 5_000, Path: []uint32{0, 7}, Sequence: btc.SequenceRBF},
	}}
	ins, err := InputsOf(p, acct, func(txid string, vout uint32) bool { return txid == txB && vout == 0 })
	if err != nil {
		t.Fatal(err)
	}
	s0, _ := KeyPathScript(acct, 1, []uint32{1, 0})
	s1, _ := KeyPathScript(acct, 1, []uint32{0, 7})
	if len(ins) != 2 || !ins[0].Anchor || ins[1].Anchor || ins[0].ValueSats != 70_000 || ins[0].Vout != 1 || !bytes.Equal(ins[0].Script, s0) ||
		!bytes.Equal(ins[1].Script, s1) || ins[0].OwnSignedParent || !ins[1].OwnSignedParent {
		t.Fatalf("%+v", ins)
	}
	p.AnchorRule = false
	if ins, _ = InputsOf(p, acct, nil); ins[0].Anchor || ins[1].OwnSignedParent {
		t.Fatalf("without the anchor rule or parents: %+v", ins)
	}
	p.Inputs[1].Path = []uint32{9}
	if _, err := InputsOf(p, acct, nil); err == nil {
		t.Fatal("a bad path was accepted")
	}
}
