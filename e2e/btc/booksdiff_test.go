package btce2e

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"testing"
	"time"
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

func (s *system) coreLogHas(sub string) bool { return fileContains(s.core.log, sub) }

// Books vs chain at Reconcile (VB2): a booked available hot output that is spent outside the system (as a leaked key would) is seen by the first
// Reconcile and quarantined by a later one across a new block, with an ALERT and the metric above 0; a withdrawal is still paid, from the other outputs; restore is
// refused while the chain lacks the output, and resolve spent closes it and brings the metric back to 0. The output is made with a books row for an
// output of the node's own wallet, which the wallet then spends. Before VB2 the row stayed available after any number of Reconcile runs.
func TestWithdrawalBooksVsChainReconcileQuarantinesAndResolveSpentClearsIt(t *testing.T) {
	s := withdrawalSystem(t, opts{}, 20_000_000, 20_000_000)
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
