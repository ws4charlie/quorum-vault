package custody

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/chain/sol"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/ledger"
)

// PC2 integration (Gate lead): a BTC abandon through the REAL prover, outside the e2e harness. A real bitcoind in regtest (QV_BTC_RPC, e.g.
// http://user:pass@127.0.0.1:18943, or the URL alone with bitcoind's cookie in QV_BTC_COOKIE_FILE; skipped without it unless QV_REQUIRE_CHAIN=1, which CI's
// chain-nodes job sets) and real Postgres. The hot key is the test's own (the account of
// xpubFor's zero seed), so S is signed here: the signing zone is NOT involved and not covered by this test (there is no full e2e of abandon on BTC:
// the e2e stack's MPC key signs only what the zone guard allows). The withdrawal w1's version spends the funding output F; S, a transaction of no
// version, spends F too. S one block deep (below depth 3): the proposal is refused "not yet" and nothing changes. At depth: the real evidence goes
// through propose, apply (its re-check) and the release transaction.

type btcNode struct {
	t    *testing.T
	base string
	user string
	pass string
}

func newBTCNode(t *testing.T) *btcNode {
	t.Helper()
	raw := os.Getenv("QV_BTC_RPC")
	if raw == "" {
		if os.Getenv("QV_REQUIRE_CHAIN") == "1" {
			t.Fatal("btc (QV_REQUIRE_CHAIN=1): QV_BTC_RPC is not set")
		}
		t.Skip("btc: QV_BTC_RPC is not set")
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("QV_BTC_RPC: %v", err)
	}
	n := &btcNode{t: t}
	if u.User != nil {
		n.user = u.User.Username()
		n.pass, _ = u.User.Password()
	} else { // bitcoind's cookie, as the e2e reads it (CI: the job copies it out of the container)
		c, err := os.ReadFile(os.Getenv("QV_BTC_COOKIE_FILE"))
		user, pass, ok := strings.Cut(strings.TrimSpace(string(c)), ":")
		if err != nil || !ok {
			t.Fatalf("QV_BTC_RPC has no user:password and QV_BTC_COOKIE_FILE gives none (%v)", err)
		}
		n.user, n.pass = user, pass
	}
	u.User = nil
	n.base = u.String()
	return n
}

func (n *btcNode) call(path string, out any, method string, params ...any) {
	n.t.Helper()
	if params == nil {
		params = []any{}
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "1.0", "id": "t", "method": method, "params": params})
	req, _ := http.NewRequest("POST", n.base+path, bytes.NewReader(b))
	req.SetBasicAuth(n.user, n.pass)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		n.t.Fatalf("%s: %v", method, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var r struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &r); err != nil || r.Error != nil {
		n.t.Fatalf("%s: %s %v", method, body, err)
	}
	if out != nil {
		if err := json.Unmarshal(r.Result, out); err != nil {
			n.t.Fatalf("%s: %v", method, err)
		}
	}
}

// btcNodeEnv is a custody core on the real bitcoind (the adapter of btc.New, confirmations 3), with a fresh wallet of the node that mines and funds.
type btcNodeEnv struct {
	*abEnv
	n    *btcNode
	a    *btc.Adapter
	w    string // the node wallet's path
	mine string // an address of the node wallet
	hot  string
}

func newBTCNodeEnv(t *testing.T) *btcNodeEnv {
	t.Helper()
	n := newBTCNode(t)
	pe := newPrEnv(t)
	e := &abEnv{prEnv: pe}
	cfg := e.s.Cfg.BTC
	cfg.RPCURL, cfg.RPCUser, cfg.RPCPass, cfg.Confirmations = n.base, n.user, n.pass, 3
	a, err := btc.New(e.ctx, cfg, e.s.Pool)
	if err != nil {
		t.Fatal(err)
	}
	e.s.Cfg.BTC, e.s.Chain = cfg, a
	wb := make([]byte, 4)
	_, _ = rand.Read(wb)
	wallet := "pc2-" + hex.EncodeToString(wb)
	n.call("", nil, "createwallet", wallet)
	ne := &btcNodeEnv{abEnv: e, n: n, a: a, w: "/wallet/" + wallet, hot: cfg.HotShards[0].Address}
	n.call(ne.w, &ne.mine, "getnewaddress")
	ne.gen(101)
	return ne
}

func (ne *btcNodeEnv) gen(k int) { ne.n.call(ne.w, nil, "generatetoaddress", k, ne.mine) }

// fund sends btcAmount from the node wallet to the hot address and mines it; it returns the output (txid, vout) and its script.
func (ne *btcNodeEnv) fund(btcAmount string) (string, uint32, []byte) {
	t := ne.t
	t.Helper()
	var ftx string
	ne.n.call(ne.w, &ftx, "sendtoaddress", ne.hot, btcAmount)
	ne.gen(1)
	var raw struct {
		Vout []struct {
			N            uint32 `json:"n"`
			ScriptPubKey struct {
				Address string `json:"address"`
				Hex     string `json:"hex"`
			} `json:"scriptPubKey"`
		} `json:"vout"`
	}
	ne.n.call("", &raw, "getrawtransaction", ftx, true)
	for _, o := range raw.Vout {
		if o.ScriptPubKey.Address == ne.hot {
			return ftx, o.N, mustHex(t, o.ScriptPubKey.Hex)
		}
	}
	t.Fatalf("no output of %s pays the hot address", ftx)
	return "", 0, nil
}

func TestParkedAbandonBTCNode(t *testing.T) {
	ne := newBTCNodeEnv(t)
	e, n, gen, mine := ne.abEnv, ne.n, ne.gen, ne.mine
	ctx := e.ctx
	ftx, vout, pkScript := ne.fund("0.01")
	const value = 1_000_000

	// w1, parked (a foreign spend), its hold, F reserved to it, and its one version (a send-track job) spending F
	e.withdrawal("w1", "broadcast", reasonForeign, false)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := e.s.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := InTx(ctx, e.s.Pool, func(tx pgx.Tx) error {
		return e.s.Led.Hold(ctx, tx, ledger.HoldReq{ID: "wd-hold:w1", Account: custAcct("c1", e.s.Cfg.Chain, btc.Native), CounterAccount: wdAcct(e.s.Cfg.Chain, btc.Native),
			Amount: big.NewInt(1000), Metadata: map[string]any{"withdrawal": "w1"}})
	}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO btc_utxos (chain, txid, vout, value, partition_id, path, status, owner_kind, owner_id) VALUES ($1, $2, $3, $4, $5, '1/0', 'reserved', 'withdrawal', 'w1')`,
		e.s.Cfg.Chain, ftx, vout, value, e.part)
	dest, _ := btc.DeriveHotAddress("regtest", xpubFor(t, &chaincfg.RegressionNetParams), 5)
	ver, _ := json.Marshal(btc.Payload{Version: 2, Inputs: []btc.PayloadInput{{TxID: ftx, Vout: vout, Value: value, Path: []uint32{1, 0}, Sequence: 0xfffffffd}},
		Outputs: []btc.PayloadOutput{{Address: dest, Value: value - 2_000}}})
	exec(`INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status) VALUES ('wd:w1:a1.0', $1, '1/0', $2, '{"ID":"w1"}', '\x01', $3::jsonb, 'done')`,
		e.part, e.s.Cfg.Chain, string(ver))

	// S: the test's own hot key spends F to the node's wallet (no version of w1)
	stx := signSpend(t, ftx, vout, value, pkScript, mine)
	var sid string
	n.call("", &sid, "sendrawtransaction", stx)
	gen(1)

	snapshot := func() string {
		var b strings.Builder
		for _, q := range []string{`SELECT count(*)::text FROM change_requests`, `SELECT status FROM btc_utxos WHERE txid='` + ftx + `'`,
			`SELECT status || ' ' || COALESCE(failure_reason,'') FROM withdrawals WHERE id='w1'`, `SELECT status FROM ledger_holds WHERE id='wd-hold:w1'`,
			`SELECT count(*)::text FROM btc_books_chain_diffs`, `SELECT count(*)::text FROM parked_resolutions`} {
			var v string
			_ = e.s.Pool.QueryRow(ctx, q).Scan(&v)
			b.WriteString(v + "|")
		}
		return b.String()
	}
	t.Run("S one block deep: not yet, nothing changes", func(t *testing.T) {
		before := snapshot()
		code, out := e.propose("k0", nil)
		if code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "not yet") {
			t.Fatalf("%d %v", code, out)
		}
		if after := snapshot(); after != before {
			t.Fatalf("changed:\n%s\n%s", before, after)
		}
	})
	t.Run("at depth: propose, apply with its re-check, release", func(t *testing.T) {
		gen(2)
		cid := e.approved("k1")
		var payload string
		if err := e.s.Pool.QueryRow(ctx, `SELECT payload::text FROM change_requests WHERE id=$1`, cid).Scan(&payload); err != nil || !strings.Contains(payload, sid) ||
			!strings.Contains(payload, ftx) {
			t.Fatalf("the change does not name S %s spending %s: %s %v", sid, ftx, payload, err)
		}
		if out, err := e.s.ApplyParkedRelease(ctx, cid); err != nil || out != ParkedApplied {
			t.Fatalf("apply: %s %v", out, err)
		}
		out, err := e.s.ReleaseAbandon(ctx, cid)
		if err != nil || out.Status != ResolutionAbandoned {
			t.Fatalf("release: %+v %v", out, err)
		}
		if e.holdStatus() != "voided" || e.s.mustWdStatus(t, "w1") != "failed" {
			t.Fatalf("hold %s, withdrawal %s", e.holdStatus(), e.s.mustWdStatus(t, "w1"))
		}
		bal, err := ledger.Postgres{}.Balance(ctx, e.s.Pool, custAcct("c1", e.s.Cfg.Chain, btc.Native))
		if err != nil || bal.Held.Sign() != 0 {
			t.Fatalf("the customer still has %v held (%v)", bal.Held, err)
		}
		var us string
		if err := e.s.Pool.QueryRow(ctx, `SELECT status FROM btc_utxos WHERE txid=$1 AND vout=$2`, ftx, vout).Scan(&us); err != nil || us != "quarantined" {
			t.Fatalf("F is %q (%v), want quarantined", us, err)
		}
		if e.count(`SELECT count(*) FROM btc_books_chain_diffs WHERE source='abandon' AND outpoint=$1`, fmt.Sprintf("%s:%d", ftx, vout)) != 1 {
			t.Fatal("no abandon books-vs-chain record for F")
		}
		if st, r := e.resolution(cid); st != ResolutionAbandoned || !strings.Contains(r, sid) {
			t.Fatalf("resolution %s %s", st, r)
		}
		if e.count(`SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='parked.resolution_ended' AND payload->>'status'='abandoned'`) != 1 {
			t.Fatal("no audit event")
		}
	})
}

// PC2-fix1b P2-1 (Gate item 7), on the real bitcoind: an input of w1 held as claimed/<w1's own intent> (F1; for example an earlier version's input,
// freed and held by HoldClaimed) is spent by S, a transaction of no version. The abandon quarantines F1 with its abandon record and holds the unspent F2
// under the intent. ReleaseClaimed then frees F2 and never F1 (before the fix Apply skipped the claimed row, and ReleaseClaimed made the spent F1
// available). Reconcile shows exactly the loss of F1: first as the quarantined output, then (after the operator's VB2 "spent") as the one record
// awaiting its write-off, nothing else red; clean after the VW1 write-off.
func TestParkedAbandonBTCNodeClaimedInput(t *testing.T) {
	ne := newBTCNodeEnv(t)
	e, ctx := ne.abEnv, ne.ctx
	const v1, v2 = 1_000_000, 2_000_000
	f1tx, f1v, f1pk := ne.fund("0.01")
	f2tx, f2v, f2pk := ne.fund("0.02")
	t.Cleanup(func() { // the hot address is the same in every run: what is left on it goes back to the node wallet, so the next run's Reconcile starts clean
		var st string
		if e.s.Pool.QueryRow(context.Background(), `SELECT status FROM btc_utxos WHERE txid=$1`, f2tx).Scan(&st) == nil {
			var id string
			ne.n.call("", &id, "sendrawtransaction", signSpend(t, f2tx, f2v, v2, f2pk, ne.mine))
			ne.gen(1)
		}
	})
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := e.s.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	hotAcct := change.HoldingAccount(change.HoldingHot, e.s.Cfg.Chain, btc.Native, e.part)
	if err := InTx(ctx, e.s.Pool, func(tx pgx.Tx) error { // the books hold both outputs (as their fundings booked them)
		for i, v := range []int64{v1, v2} {
			if err := e.s.Led.Transfer(ctx, tx, ledger.TransferReq{ID: fmt.Sprintf("seed-f%d", i+1), From: hotAcct, To: opFundAcct(e.s.Cfg.Chain, btc.Native), Amount: big.NewInt(v)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.withdrawal("w1", "broadcast", reasonForeign, false)
	if err := InTx(ctx, e.s.Pool, func(tx pgx.Tx) error {
		return e.s.Led.Hold(ctx, tx, ledger.HoldReq{ID: "wd-hold:w1", Account: custAcct("c1", e.s.Cfg.Chain, btc.Native), CounterAccount: wdAcct(e.s.Cfg.Chain, btc.Native),
			Amount: big.NewInt(1000), Metadata: map[string]any{"withdrawal": "w1"}})
	}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO btc_utxos (chain, txid, vout, value, partition_id, path, status, owner_kind, owner_id) VALUES ($1, $2, $3, $4, $5, '1/0', 'reserved', $6, 'w1')`,
		e.s.Cfg.Chain, f1tx, f1v, v1, e.part, btc.OwnerKindClaimed)
	exec(`INSERT INTO btc_utxos (chain, txid, vout, value, partition_id, path, status, owner_kind, owner_id) VALUES ($1, $2, $3, $4, $5, '1/0', 'reserved', 'withdrawal', 'w1')`,
		e.s.Cfg.Chain, f2tx, f2v, v2, e.part)
	dest, _ := btc.DeriveHotAddress("regtest", xpubFor(t, &chaincfg.RegressionNetParams), 5)
	ver, _ := json.Marshal(btc.Payload{Version: 2, Inputs: []btc.PayloadInput{{TxID: f1tx, Vout: f1v, Value: v1, Path: []uint32{1, 0}, Sequence: 0xfffffffd},
		{TxID: f2tx, Vout: f2v, Value: v2, Path: []uint32{1, 0}, Sequence: 0xfffffffd}}, Outputs: []btc.PayloadOutput{{Address: dest, Value: v1 + v2 - 3_000}}})
	exec(`INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status) VALUES ('wd:w1:a1.0', $1, '1/0', $2, '{"ID":"w1"}', '\x01', $3::jsonb, 'done')`,
		e.part, e.s.Cfg.Chain, string(ver))
	if rep := e.reconcile(); !rep.Clean {
		t.Fatalf("not Clean before S: %+v", rep.Failures())
	}

	// S spends F1 only
	var sid string
	ne.n.call("", &sid, "sendrawtransaction", signSpend(t, f1tx, f1v, v1, f1pk, ne.mine))
	ne.gen(3)
	cid := e.approved("k1")
	if out, err := e.s.ApplyParkedRelease(ctx, cid); err != nil || out != ParkedApplied {
		t.Fatalf("apply: %s %v", out, err)
	}
	if out, err := e.s.ReleaseAbandon(ctx, cid); err != nil || out.Status != ResolutionAbandoned {
		t.Fatalf("release: %+v %v", out, err)
	}
	row := func(txid string, vout uint32) string {
		var st, k, id string
		_ = e.s.Pool.QueryRow(ctx, `SELECT status, COALESCE(owner_kind,''), COALESCE(owner_id,'') FROM btc_utxos WHERE txid=$1 AND vout=$2`, txid, vout).Scan(&st, &k, &id)
		return st + "/" + k + "/" + id
	}
	if r := row(f1tx, f1v); !strings.HasPrefix(r, "quarantined/") {
		t.Fatalf("F1 (claimed under w1's intent, spent by S) is %s, want quarantined", r)
	}
	if r := row(f2tx, f2v); r != "reserved/"+btc.OwnerKindClaimed+"/w1" {
		t.Fatalf("F2 (unspent) is %s, want held under the intent", r)
	}
	var rec string
	if err := e.s.Pool.QueryRow(ctx, `SELECT id FROM btc_books_chain_diffs WHERE source='abandon' AND outpoint=$1`, fmt.Sprintf("%s:%d", f1tx, f1v)).Scan(&rec); err != nil {
		t.Fatalf("no abandon record for F1: %v", err)
	}

	// ReleaseClaimed (what option C's release ends with): F2 becomes available, F1 never
	var freed []string
	if err := InTx(ctx, e.s.Pool, func(tx pgx.Tx) error {
		var err error
		freed, err = ne.a.ReleaseClaimed(ctx, tx, "w1")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(freed) != 1 || freed[0] != fmt.Sprintf("%s:%d", f2tx, f2v) {
		t.Fatalf("released %v, want only F2", freed)
	}
	if r := row(f1tx, f1v); !strings.HasPrefix(r, "quarantined/") {
		t.Fatalf("after ReleaseClaimed F1 is %s", r)
	}

	// Reconcile right after the abandon: red, and only about F1 (the hot pair short by exactly F1's value; the quarantined F1 not on chain), as for any
	// quarantined output: the record is open until the operator resolves it (VB2)
	f1op := fmt.Sprintf("%s:%d", f1tx, f1v)
	rep := e.reconcile()
	if rep.Clean {
		t.Fatal("Clean right after the abandon: the loss of F1 is not shown")
	}
	for _, f := range rep.Failures() {
		switch {
		case f.Name == "hot" && f.Ledger == fmt.Sprint(v1+v2) && f.Chain == fmt.Sprint(v2):
		case f.Name == "outputs_on_chain" && strings.Contains(f.Detail, f1op) && !strings.Contains(f.Detail, f2tx):
		default:
			t.Fatalf("a failure that is not F1's loss: %+v (all: %+v)", f, rep.Failures())
		}
	}
	// VB2: the operator resolves F1 spent; then exactly F1 awaits its write-off, nothing else is red
	if _, err := e.s.ResolveBTCOutput(ctx, f1op, "spent", "ops", "spent by "+sid+" (abandon "+cid+")"); err != nil {
		t.Fatal(err)
	}
	rep = e.reconcile()
	aw := checkOf(rep, "awaiting_writeoff")
	if rep.Clean || aw.OK || aw.Ledger != fmt.Sprint(v1) || !strings.Contains(aw.Detail, rec) {
		t.Fatalf("after VB2: clean %v, %+v, failures %+v", rep.Clean, aw, rep.Failures())
	}
	if f := rep.Failures(); len(f) != 1 || f[0].Name != "awaiting_writeoff" {
		t.Fatalf("failures %+v, want only awaiting_writeoff", f)
	}
	// the VW1 write-off: Clean after
	code, out := e.request(rec, "k-wo")
	if code != 201 && code != 200 {
		t.Fatalf("write-off request: %d %v", code, out)
	}
	id := out["change"].(string)
	e.approve(id, "alice", "cred-a")
	if code, r := e.approve(id, "bob", "cred-b"); code != 200 || r["status"] != "approved" {
		t.Fatalf("bob: %d %v", code, r)
	}
	e.zone(id, true, "")
	if st := e.tick(id); st != ChangeApplied {
		t.Fatalf("tick: %s", st)
	}
	if rep := e.reconcile(); !rep.Clean {
		t.Fatalf("not Clean after the write-off: %+v", rep.Failures())
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// signSpend signs, with the hot key of xpubFor's zero seed (path 1/0), a transaction spending txid:vout (P2WPKH) to addr, and returns its hex.
func signSpend(t *testing.T, txid string, vout uint32, value int64, pkScript []byte, addr string) string {
	t.Helper()
	m, err := hdkeychain.NewMaster(make([]byte, 32), &chaincfg.RegressionNetParams)
	if err != nil {
		t.Fatal(err)
	}
	c, err := m.Derive(1)
	if err == nil {
		c, err = c.Derive(0)
	}
	if err != nil {
		t.Fatal(err)
	}
	priv, err := c.ECPrivKey()
	if err != nil {
		t.Fatal(err)
	}
	h, _ := chainhash.NewHashFromStr(txid)
	to, err := btcutil.DecodeAddress(addr, &chaincfg.RegressionNetParams)
	if err != nil {
		t.Fatal(err)
	}
	toScript, _ := txscript.PayToAddrScript(to)
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(h, vout), nil, nil))
	tx.AddTxOut(wire.NewTxOut(value-3_000, toScript))
	fetcher := txscript.NewCannedPrevOutputFetcher(pkScript, value)
	wit, err := txscript.WitnessSignature(tx, txscript.NewTxSigHashes(tx, fetcher), 0, value, pkScript, txscript.SigHashAll, priv, true)
	if err != nil {
		t.Fatal(err)
	}
	tx.TxIn[0].Witness = wit
	var b bytes.Buffer
	_ = tx.Serialize(&b)
	return hex.EncodeToString(b.Bytes())
}

// PC2 integration (Gate lead): a Solana abandon through the REAL prover, outside the e2e harness. A real solana-test-validator (QV_SOL_RPC; skipped
// without it unless QV_REQUIRE_CHAIN=1) and real Postgres. The hot key, the nonce authority, is the test's own, so S is signed here: the signing zone
// is NOT involved and not covered by this test (there is no full e2e of abandon on Solana). w1's version is a durable-nonce transfer on V; S is another
// durable-nonce transaction on V. S only confirmed (not finalized): the proposal is refused "not yet" and nothing changes. Finalized: the real evidence
// goes through propose, apply (its re-check) and the release transaction.
func TestParkedAbandonSOLNode(t *testing.T) {
	url := os.Getenv("QV_SOL_RPC")
	if url == "" {
		if os.Getenv("QV_REQUIRE_CHAIN") == "1" {
			t.Fatal("sol (QV_REQUIRE_CHAIN=1): QV_SOL_RPC is not set")
		}
		t.Skip("sol: QV_SOL_RPC is not set")
	}
	t.Setenv("QV_ENV", "test") // localnet's genesis is not pinned: refused in production
	ctx := context.Background()
	pubk, privk, _ := ed25519.GenerateKey(rand.Reader)
	var pub [32]byte
	copy(pub[:], pubk)
	f := solFile()
	f.Chain.SOL.RPCURL = url
	delete(f.Chain.Assets, "TKN") // no mint on this validator
	f.Chain.SOL.HotShards = []string{sol.Address(pub)}
	f.Chain.SOL.NoncePool, f.Chain.SOL.NonceRentLamports, f.Chain.SOL.ComputeUnitLimit, f.Chain.SOL.MaxMicroLamports = 1, sol.DefaultNonceRent, 200_000, 1_000
	cfg, err := f.Build()
	if err != nil {
		t.Fatal(err)
	}
	part := cfg.PartitionKey(sol.Native, 0).String()
	vpub, vkey, _ := ed25519.GenerateKey(rand.Reader)
	cfg.WriteoffVerdictKeys = []change.VerdictKey{{Kid: "zone-1", Key: vpub}}
	cfg.ParkedResolution = true
	pool := dbtest.New(t)
	a, err := sol.New(ctx, cfg.SOL, pool)
	if err != nil {
		t.Fatal(err)
	}
	s := New(pool, cfg, a, &movingReader{constant: true})
	if err := s.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	s.ChangeCfg = ChangeSettings{Org: "org-1", TTL: time.Hour}
	is, h := apiWith(t, s, false)
	e := &abEnv{prEnv: &prEnv{&woEnv{t: t, ctx: ctx, s: s, is: is, h: h, part: part, vkey: vkey}}}
	if _, _, err := s.CreateCustomer(ctx, "ops", "c1", ""); err != nil {
		t.Fatal(err)
	}
	if err := InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := s.ensureCustomerAccount(ctx, tx, "c1", sol.Native); err != nil {
			return err
		}
		if err := s.Led.Transfer(ctx, tx, ledger.TransferReq{ID: "seed-c1", From: opFundAcct(cfg.Chain, sol.Native), To: custAcct("c1", cfg.Chain, sol.Native), Amount: big.NewInt(5_000)}); err != nil {
			return err
		}
		return s.Led.Hold(ctx, tx, ledger.HoldReq{ID: "wd-hold:w1", Account: custAcct("c1", cfg.Chain, sol.Native), CounterAccount: wdAcct(cfg.Chain, sol.Native),
			Amount: big.NewInt(1000), Metadata: map[string]any{"withdrawal": "w1"}})
	}); err != nil {
		t.Fatal(err)
	}

	// the chain: K funded, its nonce account 0 storing V
	rpc := sol.NewRPC(url)
	send := func(msg []byte) string {
		t.Helper()
		raw := append(append([]byte{1}, ed25519.Sign(privk, msg)...), msg...)
		sig, err := rpc.SendRaw(ctx, raw)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	status := func(sig string) *sol.SigStatus {
		st, err := rpc.SignatureStatuses(ctx, []string{sig})
		if err != nil || len(st) != 1 {
			return nil
		}
		return st[0]
	}
	waitFor := func(sig, want string) {
		t.Helper()
		for i := 0; i < 600; i++ {
			if st := status(sig); st != nil && (st.Status == want || st.Status == sol.Finalized) {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("%s is not %s", sig, want)
	}
	recent := func() [32]byte {
		t.Helper()
		bh, err := rpc.LatestBlockhash(ctx, sol.Confirmed)
		if err != nil {
			t.Fatal(err)
		}
		return bh
	}
	var air string
	if err := rpc.Call(ctx, &air, "requestAirdrop", sol.Address(pub), 2_000_000_000, map[string]any{"commitment": sol.Confirmed}); err != nil {
		t.Fatal(err)
	}
	waitFor(air, sol.Finalized)
	acct := sol.NonceAddress(pub, 0)
	waitFor(send(sol.Compile(pub, recent(), sol.CreateNonceIxs(pub, 0, sol.DefaultNonceRent)...)), sol.Finalized)
	st, err := rpc.GetNonce(ctx, sol.Address(acct), sol.Finalized)
	if err != nil {
		t.Fatal(err)
	}
	v := st.Value

	// w1, parked (the gateway refused to cancel the nonce), its open allocation of (A, V) and its one version (a send-track job)
	ours := sol.Compile(pub, v, sol.AdvanceNonceIx(acct, pub), sol.TransferIx(pub, sol.NonceAddress(pub, 9), 1000))
	pl, _ := json.Marshal(sol.Payload{Message: ours})
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO withdrawals (id, customer_id, chain, asset, to_address, amount, partition_id, status, failure_reason) VALUES ('w1', 'c1', $1, $2, 'dest', 1000, $3, 'broadcast', $4)`,
			[]any{cfg.Chain, sol.Native, part, "parked: the gateway refused to cancel the nonce: keyset_state"}},
		{`INSERT INTO sol_nonce_allocations (chain, address, hot_address, nonce_value, owner_kind, owner_id, status, payload, price) VALUES ($1, $2, $3, $4, 'withdrawal', 'w1', 'broadcast', $5, 0)`,
			[]any{cfg.Chain, sol.Address(acct), sol.Address(pub), sol.Address(v), pl}},
		{`INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status) VALUES ('wd:w1:a1.0', $1, 'k', $2, '{"ID":"w1"}', '\x01', $3::jsonb, 'done')`,
			[]any{part, cfg.Chain, string(pl)}},
	} {
		if _, err := pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := func() string {
		var b strings.Builder
		for _, q := range []string{`SELECT count(*)::text FROM change_requests`, `SELECT status FROM sol_nonce_allocations WHERE owner_id='w1'`,
			`SELECT status || ' ' || COALESCE(failure_reason,'') FROM withdrawals WHERE id='w1'`, `SELECT status FROM ledger_holds WHERE id='wd-hold:w1'`,
			`SELECT count(*)::text FROM parked_resolutions`} {
			var x string
			_ = pool.QueryRow(ctx, q).Scan(&x)
			b.WriteString(x + "|")
		}
		return b.String()
	}

	// S: another durable-nonce transaction on V, signed by the nonce authority (the test's key)
	sid := send(sol.Compile(pub, v, sol.AdvanceNonceIx(acct, pub), sol.TransferIx(pub, sol.NonceAddress(pub, 8), 2000)))
	t.Run("S only confirmed: not yet, nothing changes", func(t *testing.T) {
		waitFor(sid, sol.Confirmed)
		before := snapshot()
		code, out := e.propose("k0", nil)
		if st := status(sid); st == nil || st.Status == sol.Finalized {
			t.Skip("S finalized before the proposal: the below-depth case was not reached on this run")
		}
		if code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "not yet") {
			t.Fatalf("%d %v", code, out)
		}
		if after := snapshot(); after != before {
			t.Fatalf("changed:\n%s\n%s", before, after)
		}
	})
	t.Run("finalized: propose, apply with its re-check, release", func(t *testing.T) {
		waitFor(sid, sol.Finalized)
		cid := e.approved("k1")
		var payload string
		if err := pool.QueryRow(ctx, `SELECT payload::text FROM change_requests WHERE id=$1`, cid).Scan(&payload); err != nil || !strings.Contains(payload, sid) {
			t.Fatalf("the change does not name S %s: %s %v", sid, payload, err)
		}
		if out, err := s.ApplyParkedRelease(ctx, cid); err != nil || out != ParkedApplied {
			t.Fatalf("apply: %s %v", out, err)
		}
		out, err := s.ReleaseAbandon(ctx, cid)
		if err != nil || out.Status != ResolutionAbandoned {
			t.Fatalf("release: %+v %v", out, err)
		}
		if e.holdStatus() != "voided" || s.mustWdStatus(t, "w1") != "failed" {
			t.Fatalf("hold %s, withdrawal %s", e.holdStatus(), s.mustWdStatus(t, "w1"))
		}
		bal, err := ledger.Postgres{}.Balance(ctx, pool, custAcct("c1", cfg.Chain, sol.Native))
		if err != nil || bal.Held.Sign() != 0 || bal.Posted.Int64() != 5_000 {
			t.Fatalf("customer posted %v held %v (%v)", bal.Posted, bal.Held, err)
		}
		var as string
		if err := pool.QueryRow(ctx, `SELECT status FROM sol_nonce_allocations WHERE owner_id='w1'`).Scan(&as); err != nil || as != "abandoned" {
			t.Fatalf("the allocation is %q (%v), want abandoned", as, err)
		}
		if st, r := e.resolution(cid); st != ResolutionAbandoned || !strings.Contains(r, sid) {
			t.Fatalf("resolution %s %s", st, r)
		}
		if e.count(`SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='parked.resolution_ended' AND payload->>'status'='abandoned'`) != 1 {
			t.Fatal("no audit event")
		}
	})
}
