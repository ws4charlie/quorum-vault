package btce2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/ledger"
)

// coreMetric reads one sample of the core's metrics (-1 when it is not there).
func (s *system) coreMetric(name, labels string) float64 {
	s.t.Helper()
	resp, err := http.Get(s.coreMetrics)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	m := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(name+"{"+labels+"}") + ` (\S+)$`).FindSubmatch(b)
	if m == nil {
		return -1
	}
	v, _ := strconv.ParseFloat(string(m[1]), 64)
	return v
}

func (s *system) reconcileRun() {
	s.t.Helper()
	if code, out := s.call("GET", "/v2/reconcile", nil); code != 200 {
		s.t.Fatalf("reconcile: %d %v", code, out)
	}
}

// reconcileTimer restarts the core with its Reconcile timer at every (the config's reconcile.interval). The test calls no Reconcile of its own while the
// timer runs fast: the two would collide in bitcoind, which runs one scantxoutset at a time.
func (s *system) reconcileTimer(every string) {
	s.t.Helper()
	s.core.stop()
	s.cf.Reconcile.Interval = every
	s.writeConfig(s.cf)
	s.startCore()
}

func (s *system) coreLogHas(sub string) bool { return fileContains(s.core.log, sub) }

// Books vs chain at Reconcile (VB2): a booked available hot output that is spent outside the system (as a leaked key would) is seen by the first
// Reconcile and quarantined by a later one across a new block, with an ALERT and the metric above 0; a withdrawal is still paid, from the other outputs; restore is
// refused while the chain lacks the output, and resolve spent closes it and brings the metric back to 0. The output is made with a books row for an
// output of the node's own wallet, which the wallet then spends. Before VB2 the row stayed available after any number of Reconcile runs.
// VW1: the output is booked to the hot partition too, so after resolve spent the ledger still holds it: Reconcile names it (awaiting_writeoff, not Clean)
// until an admin requests the write-off and two other people approve it. VW2: the signing zone verifies the approvals (a forged one is refused, the change
// cancelled, nothing booked); after its verdict the core's Reconcile timer applies the write-off and Reconcile is Clean.
func TestWithdrawalBooksVsChainReconcileQuarantinesAndResolveSpentClearsIt(t *testing.T) {
	s := withdrawalSystem(t, opts{console: true}, 20_000_000, 20_000_000)
	own := s.node.fresh()
	ftx := s.node.pay(map[string]string{own: btcAmount(30_000_000)})
	s.node.mine(1, "")
	var raw struct {
		Vout []struct {
			N            int `json:"n"`
			ScriptPubKey struct {
				Address string `json:"address"`
			} `json:"scriptPubKey"`
		} `json:"vout"`
	}
	if err := s.node.root.Call(s.ctx, &raw, "getrawtransaction", ftx, true); err != nil {
		t.Fatal(err)
	}
	vout := -1
	for _, o := range raw.Vout {
		if o.ScriptPubKey.Address == own {
			vout = o.N
		}
	}
	if vout < 0 {
		t.Fatalf("%s does not pay %s", ftx, own)
	}
	op := fmt.Sprintf("%s:%d", ftx, vout)
	var part, path string
	if err := s.pool.QueryRow(s.ctx, `SELECT partition_id, path FROM btc_utxos WHERE chain=$1 AND NOT deposit AND NOT cold AND status='available' LIMIT 1`, s.chain).Scan(&part, &path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(s.ctx, `INSERT INTO btc_utxos (chain, txid, vout, value, partition_id, path, created_at) VALUES ($1,$2,$3,30000000,$4,$5, now() - interval '1 day')`,
		s.chain, ftx, vout, part, path); err != nil {
		t.Fatal(err)
	}
	// and in the ledger, as the operator's own money put into the hot partition (the books hold it like any hot output)
	if err := custody.InTx(s.ctx, s.pool, func(tx pgx.Tx) error {
		return ledger.New().Transfer(s.ctx, tx, ledger.TransferReq{ID: "e2e-own-" + op, From: custody.HotAccount(part), To: "opfund:" + s.chain + ":BTC", Amount: big.NewInt(30_000_000)})
	}); err != nil {
		t.Fatal(err)
	}
	var unsigned, sent string
	var signed struct {
		Hex      string `json:"hex"`
		Complete bool   `json:"complete"`
	}
	if err := s.node.w.Call(s.ctx, &unsigned, "createrawtransaction", []map[string]any{{"txid": ftx, "vout": vout}}, map[string]string{s.node.fresh(): btcAmount(29_990_000)}); err != nil {
		t.Fatal(err)
	}
	if err := s.node.w.Call(s.ctx, &signed, "signrawtransactionwithwallet", unsigned); err != nil || !signed.Complete {
		t.Fatalf("sign the outside spend: %v (complete %v)", err, signed.Complete)
	}
	if err := s.node.w.Call(s.ctx, &sent, "sendrawtransaction", signed.Hex); err != nil {
		t.Fatal(err)
	}
	s.node.mine(1, "")
	status := func() string {
		t.Helper()
		var st string
		if err := s.pool.QueryRow(s.ctx, `SELECT status FROM btc_utxos WHERE chain=$1 AND txid=$2 AND vout=$3`, s.chain, ftx, vout).Scan(&st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	gone := fmt.Sprintf(`chain=%q,kind="row_gone_no_attempt"`, s.chain)

	// One run: seen, not quarantined.
	s.reconcileRun()
	if st := status(); st != "available" {
		t.Fatalf("after one Reconcile run the output is %s", st)
	}
	if v := s.coreMetric("qv_btc_books_chain_diffs", gone); v != 1 {
		t.Fatalf("qv_btc_books_chain_diffs{%s} = %v after one run, want 1", gone, v)
	}
	// Two runs, a block apart (two reads back to back do not count: the streak needs time or a new block): quarantined, ALERTed, the metric still
	// above 0.
	s.reconcileRun()
	if st := status(); st != "available" {
		t.Fatalf("two reads back to back quarantined the output (%s)", st)
	}
	s.node.mine(1, "")
	s.reconcileRun()
	if st := status(); st != "quarantined" {
		t.Fatalf("after two Reconcile runs the output is %s, want quarantined", st)
	}
	if v := s.coreMetric("qv_btc_books_chain_diffs", gone); v <= 0 {
		t.Fatalf("qv_btc_books_chain_diffs{%s} = %v after the quarantine, want > 0", gone, v)
	}
	if v := s.coreMetric("qv_btc_books_chain_diff_runs", gone); v < 2 {
		t.Fatalf("qv_btc_books_chain_diff_runs{%s} = %v, want >= 2", gone, v)
	}
	if want := "ALERT: BTC books vs chain drift: " + op + " (reconcile)"; !s.coreLogHas(want) {
		t.Fatalf("no %q in the core log", want)
	}

	// A withdrawal is paid from the other outputs, and no attempt spends the quarantined one (so the pre-sign check had nothing to find).
	dest := s.node.fresh()
	w := s.withdraw("ini", "k1", "c1", dest, 5_000_000)
	s.settle(w.ID)
	if r := s.received(dest, 1); r != 5_000_000 {
		t.Fatalf("received %d", r)
	}
	var uses int
	if err := s.pool.QueryRow(s.ctx, `SELECT count(*) FROM btc_attempts a, jsonb_array_elements(a.payload->'inputs') i WHERE a.chain=$1 AND i->>'txid' = $2`, s.chain, ftx).Scan(&uses); err != nil {
		t.Fatal(err)
	}
	if uses != 0 {
		t.Fatalf("%d attempts spend the quarantined output", uses)
	}

	// The operator: restore is refused (the chain does not have it); spent closes it, audited; a second spent changes nothing.
	resolve := "/v2/btc/utxos/" + op + "/resolve"
	if code, out := s.call("POST", resolve, map[string]any{"action": "restore", "reason": "e2e"}); code != 409 {
		t.Fatalf("restore of an output the chain spent: %d %v", code, out)
	}
	if code, out := s.call("POST", resolve, map[string]any{"action": "spent", "reason": "spent outside the system (e2e)"}); code != 200 || out["changed"] != true {
		t.Fatalf("resolve spent: %d %v", code, out)
	}
	if st := status(); st != "spent" {
		t.Fatalf("after resolve spent the output is %s", st)
	}
	if code, out := s.call("POST", resolve, map[string]any{"action": "spent", "reason": "again"}); code != 200 || out["changed"] != false {
		t.Fatalf("resolve spent again: %d %v", code, out)
	}
	var audited int
	if err := s.pool.QueryRow(s.ctx, `SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='btc_output.resolved' AND payload->>'id'=$1 AND payload->>'resolution'='spent'`, op).Scan(&audited); err != nil || audited != 1 {
		t.Fatalf("audit rows %d %v, want 1", audited, err)
	}
	s.reconcileRun()
	if v := s.coreMetric("qv_btc_books_chain_diffs", gone); v != 0 {
		t.Fatalf("qv_btc_books_chain_diffs{%s} = %v after resolve spent, want 0", gone, v)
	}

	// VW1: the ledger still holds the output. Reconcile names it and is not Clean; hot and hot_outputs compare what is left.
	var rec string
	if err := s.pool.QueryRow(s.ctx, `SELECT id FROM btc_books_chain_diffs WHERE chain=$1 AND outpoint=$2 AND status='resolved' AND resolution='spent'`, s.chain, op).Scan(&rec); err != nil {
		t.Fatal(err)
	}
	r := s.reconcile()
	if r.Clean || len(r.failed()) != 1 || r.failed()[0].Name != "awaiting_writeoff" || !strings.Contains(r.failed()[0].Detail, rec) {
		t.Fatalf("after resolve spent: clean %v, failed %+v", r.Clean, r.failed())
	}
	pend := fmt.Sprintf(`chain=%q`, s.chain)
	if v := s.coreMetric("qv_btc_writeoff_pending", pend); v != 1 {
		t.Fatalf("qv_btc_writeoff_pending{%s} = %v, want 1", pend, v)
	}
	hotBefore := s.posted(custody.HotAccount(part)).Int64()
	// request: an admin asks, the core builds the payload
	request := func(key string) (string, []byte) {
		t.Helper()
		code, out := s.callWith("POST", "/v2/btc/writeoffs", map[string]string{"X-Actor": "ops", "Idempotency-Key": key},
			map[string]any{"record": rec, "reason": "spent outside the system (e2e)", "incident": "INC-E2E"})
		if code != 201 {
			t.Fatalf("request the write-off: %d %v", code, out)
		}
		if p, _ := out["payload"].(map[string]any); p["value_sats"] != "30000000" || p["account"] != custody.HotAccount(part) || p["outpoint"] != op {
			t.Fatalf("payload %v", out["payload"])
		}
		h, err := hex.DecodeString(fmt.Sprint(out["hash"]))
		if err != nil || len(h) != 32 {
			t.Fatalf("hash %v", out["hash"])
		}
		id, _ := out["change"].(string)
		return id, h
	}
	// approve: an Ed25519 signature of the change's hash with the key given (the zone operator's, or a forger's)
	approve := func(id, who string, key ed25519.PrivateKey, hash []byte) (int, map[string]any) {
		return s.callWith("POST", "/v2/changes/"+id+"/approvals", map[string]string{"X-Actor": who}, map[string]any{"actor": who, "signature": hex.EncodeToString(ed25519.Sign(key, hash))})
	}
	chStatus := func(id string) string {
		var st string
		if err := s.pool.QueryRow(s.ctx, `SELECT status FROM change_requests WHERE id=$1`, id).Scan(&st); err != nil {
			t.Fatal(err)
		}
		return st
	}

	// VW2: a forged approval (bob's name, another key). The core counts two people and approves; the zone refuses it, the timer cancels it, nothing is booked.
	forged, fh := request("wo-forged-" + rec)
	_, forger, _ := ed25519.GenerateKey(rand.Reader)
	if code, out := approve(forged, "ops", s.woKeys["alice"], fh); code != 403 {
		t.Fatalf("the requester's approval: %d %v", code, out)
	}
	if code, out := approve(forged, "alice", s.woKeys["alice"], fh); code != 200 || out["status"] != "pending" {
		t.Fatalf("alice: %d %v", code, out)
	}
	if code, out := approve(forged, "bob", forger, fh); code != 200 || out["status"] != "approved" {
		t.Fatalf("the forged bob: %d %v", code, out)
	}
	s.reconcileTimer("2s") // the timer's ticks apply or cancel write-offs; no GET /v2/reconcile until it is slow again
	s.waitFor(60*time.Second, "the zone refuses the forged approval and the timer cancels the change", func() bool { return chStatus(forged) == "cancelled" })
	var zoneErr string
	if err := s.pool.QueryRow(s.ctx, `SELECT COALESCE(apply_error, '') FROM change_requests WHERE id=$1 AND zone_applied_at IS NULL`, forged).Scan(&zoneErr); err != nil || !strings.Contains(zoneErr, "1 valid signatures") {
		t.Fatalf("the zone's refusal: %q %v", zoneErr, err)
	}
	if err := s.pool.QueryRow(s.ctx, `SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='change.cancelled' AND payload->>'change'=$1 AND payload->>'reason'='writeoff_zone_refused'`, forged).Scan(&audited); err != nil || audited != 1 {
		t.Fatalf("writeoff_zone_refused audit rows %d %v", audited, err)
	}
	if got := s.posted(custody.HotAccount(part)).Int64(); got != hotBefore {
		t.Fatalf("hot posted %d after the refused write-off, want %d", got, hotBefore)
	}

	// The real one: alice and bob sign with their zone keys; the zone verifies, the timer applies.
	id, h := request("wo-" + rec)
	if code, out := approve(id, "alice", s.woKeys["alice"], h); code != 200 || out["status"] != "pending" {
		t.Fatalf("alice: %d %v", code, out)
	}
	if code, out := approve(id, "bob", s.woKeys["bob"], h); code != 200 || out["status"] != "approved" {
		t.Fatalf("bob: %d %v", code, out)
	}
	s.waitFor(60*time.Second, "the zone verifies the approvals and the timer applies the write-off", func() bool { return chStatus(id) == "applied" })
	s.reconcileTimer("1h")
	if got := s.posted(custody.HotAccount(part)).Int64(); got != hotBefore+30_000_000 {
		t.Fatalf("hot posted %d after the write-off, want %d", got, hotBefore+30_000_000)
	}
	if got := s.posted("loss:" + s.chain + ":BTC").Int64(); got != -30_000_000 {
		t.Fatalf("loss posted %d, want -30000000", got)
	}
	if err := s.pool.QueryRow(s.ctx, `SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='btc_output.written_off' AND payload->>'id'=$1`, op).Scan(&audited); err != nil || audited != 1 {
		t.Fatalf("written_off audit rows %d %v, want 1", audited, err)
	}
	if r := s.reconcileClean(); !r.has("writeoff_verdicts") {
		t.Fatal("Reconcile has no writeoff_verdicts check")
	}
	if v := s.coreMetric("qv_btc_writeoff_pending", pend); v != 0 {
		t.Fatalf("qv_btc_writeoff_pending{%s} = %v after the write-off, want 0", pend, v)
	}
	// VW1-fix2a: the zone signed both verdicts with its verdict key; the core logged the key's fingerprint and verified them (writeoff_verdicts above)
	var nSigned int
	if err := s.pool.QueryRow(s.ctx, `SELECT count(*) FROM change_requests WHERE id IN ($1, $2) AND zone_verdict_kid = 'e2e-zone-1' AND octet_length(zone_verdict_sig) = 64`, forged, id).
		Scan(&nSigned); err != nil || nSigned != 2 {
		t.Fatalf("signed verdicts %d %v, want 2", nSigned, err)
	}
	if !s.coreLogHas(`"zone verdict key"`) {
		t.Fatal("the core did not log the verdict key's fingerprint")
	}
	if v := s.coreMetric("qv_btc_writeoff_verdict_invalid", pend); v != 0 {
		t.Fatalf("qv_btc_writeoff_verdict_invalid{%s} = %v, want 0", pend, v)
	}
}

// A quarantined hot output that the chain has after all (a pre-sign check against a node that was behind) is reported as quarantined_on_chain; restore
// gives it back (the chain is asked again) and the report clears.
func TestWithdrawalBooksVsChainQuarantinedOnChainIsRestored(t *testing.T) {
	s := withdrawalSystem(t, opts{}, 20_000_000, 20_000_000)
	ptx := s.node.pay(map[string]string{s.hotAddr: btcAmount(7_000_000)})
	s.node.mine(6, "")
	var vout int
	s.waitFor(60*time.Second, "the payment to the hot address is recorded", func() bool {
		return s.pool.QueryRow(s.ctx, `SELECT vout FROM btc_utxos WHERE chain=$1 AND txid=$2 AND status='available'`, s.chain, ptx).Scan(&vout) == nil
	})
	op := fmt.Sprintf("%s:%d", ptx, vout)
	// Quarantined by mistake, as a pre-sign check against a node that was behind would.
	if _, err := s.pool.Exec(s.ctx, `INSERT INTO btc_books_chain_diffs (id, chain, outpoint, kind, source, status, quarantined_at) VALUES ('bcd-e2e', $1, $2, 'presign_missing', 'presign', 'quarantined', now())`,
		s.chain, op); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(s.ctx, `UPDATE btc_utxos SET status='quarantined', owner_kind='quarantine', owner_id='bcd-e2e' WHERE chain=$1 AND txid=$2 AND vout=$3`, s.chain, ptx, vout); err != nil {
		t.Fatal(err)
	}
	onChain := fmt.Sprintf(`chain=%q,kind="quarantined_on_chain"`, s.chain)
	s.reconcileRun()
	if v := s.coreMetric("qv_btc_books_chain_diffs", onChain); v != 1 {
		t.Fatalf("qv_btc_books_chain_diffs{%s} = %v, want 1", onChain, v)
	}
	if code, out := s.call("POST", "/v2/btc/utxos/"+op+"/resolve", map[string]any{"action": "restore", "reason": "on chain after all (e2e)"}); code != 200 || out["changed"] != true {
		t.Fatalf("restore: %d %v", code, out)
	}
	var st string
	if err := s.pool.QueryRow(s.ctx, `SELECT status FROM btc_utxos WHERE chain=$1 AND txid=$2 AND vout=$3`, s.chain, ptx, vout).Scan(&st); err != nil || st != "available" {
		t.Fatalf("after restore: %s %v", st, err)
	}
	s.reconcileRun()
	if v := s.coreMetric("qv_btc_books_chain_diffs", onChain); v != 0 {
		t.Fatalf("qv_btc_books_chain_diffs{%s} = %v after the restore, want 0", onChain, v)
	}
}
