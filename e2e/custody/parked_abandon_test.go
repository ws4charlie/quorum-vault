package custody_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

// PC2: abandon of a parked EVM withdrawal. The withdrawal's transaction is dropped and a transaction this system never made (anvil impersonates the
// hot address: what a stolen key does) uses its nonce n, so the withdrawal parks with one key-compromise alert and its hold kept. Then an admin's
// POST /v2/parked/withdrawal/{id}/abandon: the core proves S (the sender's transaction at nonce n) and puts it in the change; two zone operators approve,
// the zone verifies, the core applies with the proof checked again, and ParkedResolve releases: the withdrawal is voided with its hold released once,
// the nonce allocation is "abandoned" (used, never handed out again), and the resolution ends "abandoned". The worker is restarted while the
// resolution runs; nothing happens twice. A next withdrawal takes a nonce above n and confirms.
func TestParkedAbandonEVM(t *testing.T) {
	s, _ := funded(t, opts{stuckAfter: "300s", parked: true}, "c-abandon", 5)
	dest := randAddr()
	s.automine(false)
	t.Cleanup(func() { s.automine(true) })
	w := s.withdraw("initiator", "k-abandon", "c-abandon", "ETH", dest, half())
	tx := s.waitBroadcast(w.ID)
	if err := s.rc.CallContext(s.ctx, nil, "anvil_dropTransaction", common.HexToHash(tx)); err != nil {
		t.Fatal(err)
	}
	hot := s.shardAddr[0]
	if err := s.rc.CallContext(s.ctx, nil, "anvil_impersonateAccount", hot); err != nil {
		t.Fatal(err)
	}
	n, err := s.ec.NonceAt(s.ctx, hot, nil)
	if err != nil {
		t.Fatal(err)
	}
	var stx string
	if err := s.rc.CallContext(s.ctx, &stx, "eth_sendTransaction", map[string]any{
		"from": hot, "to": randAddr(), "value": hexutil.EncodeBig(big.NewInt(1)), "nonce": hexutil.EncodeUint64(n), "gas": "0x5208",
	}); err != nil {
		t.Fatalf("impersonated send: %v", err)
	}
	_ = s.rc.CallContext(s.ctx, nil, "anvil_stopImpersonatingAccount", hot)
	s.automine(true)
	s.mine()
	s.waitFor(60*time.Second, "the withdrawal to be parked", func() bool { return strings.HasPrefix(s.getWd(w.ID).Reason, "parked:") })
	if a, h, _ := s.balance("c-abandon", "ETH"); a.Cmp(new(big.Int).Sub(eth(5), half())) != 0 || h.Cmp(half()) != 0 {
		t.Fatalf("available %s held %s before the abandon", a, h)
	}

	// the abandon: the core proves S and names it in the change
	code, out := s.call("POST", "/v2/parked/withdrawal/"+w.ID+"/abandon", map[string]string{"X-Actor": "ops", "Idempotency-Key": "ab-" + w.ID},
		map[string]any{"note": "e2e: the nonce was used by a transaction we did not make", "incident": "INC-E2E-ABANDON"})
	if code != 201 {
		t.Fatalf("propose: %d %v\n%s", code, out, s.parkedState(w.ID))
	}
	var payload string
	cid, _ := out["change"].(string)
	if err := s.pool.QueryRow(s.ctx, `SELECT payload::text FROM change_requests WHERE id=$1`, cid).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(payload), strings.ToLower(stx)) {
		t.Fatalf("the change does not name S %s: %s", stx, payload)
	}
	h, err := hex.DecodeString(fmt.Sprint(out["hash"]))
	if err != nil || len(h) != 32 {
		t.Fatalf("hash %v", out["hash"])
	}
	for i, who := range []string{"alice", "bob"} {
		want := []string{"pending", "approved"}[i]
		code, out := s.call("POST", "/v2/changes/"+cid+"/approvals", map[string]string{"X-Actor": who},
			map[string]any{"actor": who, "signature": hex.EncodeToString(ed25519.Sign(s.woKeys[who], h))})
		if code != 200 || out["status"] != want {
			t.Fatalf("%s approves: %d %v", who, code, out)
		}
	}
	resolution := func() (string, string) {
		var st, res string
		_ = s.pool.QueryRow(s.ctx, `SELECT status, COALESCE(result,'') FROM parked_resolutions WHERE change_id=$1`, cid).Scan(&st, &res)
		return st, res
	}
	s.waitFor(90*time.Second, "the zone verifies the approvals and the core applies the abandon", func() bool { st, _ := resolution(); return st != "" })
	// a restart of the worker while the resolution runs (or just after it ended)
	s.worker.stop()
	s.startWorker("")
	s.waitFor(120*time.Second, "ParkedResolve ends the resolution", func() bool { st, _ := resolution(); return st != "" && st != "open" })
	if st, res := resolution(); st != "abandoned" {
		t.Fatalf("the resolution ended %s (%s)\n%s", st, res, s.parkedState(w.ID))
	}
	if got := s.getWd(w.ID); got.Status != "failed" {
		t.Fatalf("the withdrawal is %s (%s), want it voided", got.Status, got.Reason)
	}
	if a, h, _ := s.balance("c-abandon", "ETH"); a.Cmp(eth(5)) != 0 || h.Sign() != 0 {
		t.Fatalf("available %s held %s: the hold of %s is released once", a, h, half())
	}
	if c := s.count(`SELECT count(*) FROM evm_nonce_allocations WHERE chain=$1 AND owner_kind='withdrawal' AND owner_id=$2 AND nonce=$3 AND status='abandoned'`,
		s.chainName, w.ID, int64(n)); c != 1 {
		t.Fatalf("%d abandoned allocations of nonce %d\n%s", c, n, s.parkedState(w.ID))
	}
	if s.ethBalance(dest).Sign() != 0 {
		t.Fatal("paid out")
	}

	// the next withdrawal takes a nonce above n and confirms
	w2 := s.withdraw("initiator", "k-abandon-2", "c-abandon", "ETH", dest, half())
	s.waitWd(w2.ID, "confirmed", 90*time.Second)
	if c := s.count(`SELECT count(*) FROM evm_nonce_allocations WHERE chain=$1 AND owner_id=$2 AND nonce > $3`, s.chainName, w2.ID, int64(n)); c == 0 {
		t.Fatalf("the next withdrawal did not take a nonce above %d\n%s", n, s.parkedState(w2.ID))
	}
	if got := s.ethBalance(dest); got.Cmp(half()) != 0 {
		t.Fatalf("destination = %s, want exactly %s", got, half())
	}
	if c := s.count(`SELECT count(*) FROM parked_resolutions WHERE owner_id=$1`, w.ID); c != 1 {
		t.Fatalf("%d resolutions of the withdrawal, want 1", c)
	}
}

// parkedState is the state of one owner for a failure message.
func (s *system) parkedState(id string) string {
	var b strings.Builder
	q := func(title, sql string) {
		rows, err := s.pool.Query(s.ctx, sql, id)
		if err != nil {
			fmt.Fprintf(&b, "%s: %v\n", title, err)
			return
		}
		defer rows.Close()
		fmt.Fprintf(&b, "%s:\n", title)
		for rows.Next() {
			v, _ := rows.Values()
			fmt.Fprintf(&b, "  %v\n", v)
		}
	}
	q("withdrawal", `SELECT status, COALESCE(failure_reason,'') FROM withdrawals WHERE id=$1`)
	q("allocations", `SELECT nonce, status FROM evm_nonce_allocations WHERE owner_id=$1 ORDER BY nonce`)
	q("resolutions", `SELECT action, status, COALESCE(result,'') FROM parked_resolutions WHERE owner_id=$1`)
	q("sign jobs", `SELECT id, status, COALESCE(reject_reason,'') FROM sign_jobs WHERE id LIKE '%' || $1 || '%' ORDER BY created_at`)
	fmt.Fprintf(&b, "worker log tail:\n%s\n", tailStr(readFile(s.worker.log), 4000))
	return b.String()
}
