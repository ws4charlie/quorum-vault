package btce2e

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// emptyBlocks mines n blocks with no transaction in them (generateblock with an empty list): what the mempool holds stays there.
func (s *system) emptyBlocks(n int) {
	s.t.Helper()
	for range n {
		var out json.RawMessage
		if err := s.node.root.Call(s.ctx, &out, "generateblock", s.node.fresh(), []string{}); err != nil {
			s.t.Fatal(err)
		}
	}
}

// A deep reorganization (VB5, docs/runbooks/btc-deep-reorg.md): a deposit and a withdrawal are mined in one block, credited (6 deep) and settled
// (2 deep); then that block is invalidated and a longer chain of empty blocks replaces it, past the scanner's depth, so both transactions are back in
// the mempool only.
//   - Without the rollback the scanner stays halted and the books keep the credit and the settle.
//   - The dry run returns the plan (the fork, the deposit reversed, the settle rolled back, the withdrawal re-confirming) and changes nothing.
//   - Apply: the credit is reversed, the settle undone, the withdrawal flagged reorged, the halt cleared.
//   - The two transactions are mined again in the new chain: the scanner credits the deposit again (a new row), the worker settles the withdrawal
//     again and clears its flag; Reconcile is clean and the ledger balances.
func TestWithdrawalDeepReorgRollbackRecoversTheBooks(t *testing.T) {
	s := withdrawalSystem(t, opts{}, 50_000_000, 30_000_000)
	addr := s.newCustomer("c2")
	dest := s.node.fresh()
	w := s.withdraw("ini", "k1", "c1", dest, 10_000_000)
	s.waitWd(w.ID, "broadcast", 60*time.Second)
	dep := s.node.pay(map[string]string{addr: "0.01"})
	first := s.node.mine(1, "")[0] // the deposit and the withdrawal
	forkHeight := s.node.height() - 1
	s.node.mine(7, "")
	s.waitWd(w.ID, "confirmed", 60*time.Second)
	s.waitAvailable("c2", 1_000_000, 60*time.Second)
	s.waitFor(30*time.Second, "the scan read past the block", func() bool { return s.cursor() > forkHeight+2 })
	wtx := s.getWd(w.ID).Tx
	var hash string
	if err := s.pool.QueryRow(s.ctx, `SELECT COALESCE(settled_block_hash,'') FROM btc_attempts WHERE chain=$1 AND txid=$2`, s.chain, wtx).Scan(&hash); err != nil || hash != first {
		t.Fatalf("the settle recorded block %q, want %s (%v)", hash, first, err)
	}

	s.node.invalidate(first)
	s.emptyBlocks(14)
	s.waitFor(60*time.Second, "scan halted", func() bool { return s.count(`SELECT count(*) FROM scan_halts WHERE chain=$1`, s.chain) == 1 })
	// Without the rollback nothing comes back: the scanner stays halted and the books keep what the orphaned block gave them.
	s.holds(5*time.Second, "halted, the credit and the settle kept", func() bool {
		return s.count(`SELECT count(*) FROM scan_halts WHERE chain=$1`, s.chain) == 1 && s.available("c2").Int64() == 1_000_000 &&
			s.count(`SELECT count(*) FROM btc_attempts WHERE chain=$1 AND txid=$2 AND settled_at IS NOT NULL`, s.chain, wtx) == 1
	})
	books := func() string {
		var b string
		if err := s.pool.QueryRow(s.ctx, `SELECT concat_ws('|', (SELECT next_height FROM chain_cursors WHERE chain=$1), (SELECT count(*) FROM scan_halts),
			(SELECT count(*) FROM ledger_txns), (SELECT count(*) FROM btc_utxos WHERE chain=$1), (SELECT string_agg(status, ',' ORDER BY id) FROM deposits WHERE chain=$1))`, s.chain).Scan(&b); err != nil {
			t.Fatal(err)
		}
		return b
	}

	before := books()
	code, plan := s.call("POST", "/v2/btc/reorg/rollback", map[string]any{})
	if code != 200 || plan["applied"] != false || plan["changed"] != true || plan["fork_height"] != float64(forkHeight) {
		t.Fatalf("dry run: %d %v", code, plan)
	}
	deps, _ := plan["deposits"].([]any)
	settles, _ := plan["settles"].([]any)
	if len(deps) != 1 || deps[0].(map[string]any)["action"] != "reversed" || len(settles) != 1 || settles[0].(map[string]any)["txid"] != wtx ||
		settles[0].(map[string]any)["action"] != "rolled_back" || fmt.Sprint(plan["withdrawals_reconfirming"]) != fmt.Sprintf("[%s]", w.ID) {
		t.Fatalf("plan: %v", plan)
	}
	if after := books(); after != before {
		t.Fatalf("the dry run changed the books: %s -> %s", before, after)
	}

	code, out := s.call("POST", "/v2/btc/reorg/rollback", map[string]any{"apply": true, "fork_height": forkHeight, "reason": "e2e deep reorg"})
	if code != 200 || out["applied"] != true || out["rollback_id"] == "" {
		t.Fatalf("apply: %d %v", code, out)
	}
	s.waitFor(10*time.Second, "the credit reversed and the halt cleared", func() bool {
		return s.available("c2").Sign() == 0 && s.count(`SELECT count(*) FROM scan_halts WHERE chain=$1`, s.chain) == 0
	})
	if r := s.getWd(w.ID).Raw; r["status"] != "confirmed" || r["reorged_reconfirming"] != true {
		t.Fatalf("the withdrawal after the rollback: %v", r)
	}

	// The new chain takes both transactions (they waited in the mempool): the deposit is credited again, the withdrawal settled again.
	s.node.mine(8, s.node.fresh())
	s.waitAvailable("c2", 1_000_000, 60*time.Second)
	s.waitFor(60*time.Second, "the withdrawal re-confirmed", func() bool { return s.getWd(w.ID).Raw["reorged_reconfirming"] == nil })
	if n := s.count(`SELECT count(*) FROM btc_attempts WHERE chain=$1 AND txid=$2 AND reorg_state='reconfirmed' AND settled_at IS NOT NULL AND settled_block_hash IS NOT NULL`, s.chain, wtx); n != 1 {
		t.Fatalf("the withdrawal's attempt is not settled again (%d)", n)
	}
	if n := s.count(`SELECT count(*) FROM deposits WHERE chain=$1 AND tx_hash=$2`, s.chain, dep); n != 2 {
		t.Fatalf("%d deposit rows for the payment, want the reorged one and the new one", n)
	}
	if got := s.received(dest, 1); got != 10_000_000 {
		t.Fatalf("the destination received %d", got)
	}
	s.waitFor(30*time.Second, "the scan caught up", func() bool { return s.cursor() > s.node.height()-6 })
	code, rep := s.call("GET", "/v2/reconcile", nil)
	if code != 200 || rep["clean"] != true {
		t.Fatalf("reconcile after the rollback: %d %v", code, rep)
	}
	s.ledgerOK()
}
