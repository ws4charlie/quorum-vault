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
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/ws4charlie/quorum-vault/internal/hsm/hsmtest"
	qvsigner "github.com/ws4charlie/quorum-vault/internal/signer"
)

// PC2: abandon of a parked EVM withdrawal. The withdrawal's transaction is dropped and a transaction this system never made uses its nonce n: signed
// by the hot key itself, in the HSM token, outside the zone (what a stolen key does; opts.hsm keeps this test's hot key in SoftHSM even in the mpc lane,
// so S carries a real signature and the prover's signature check is exercised, never an impersonation), so the withdrawal parks with one key-compromise alert and its hold kept. Then an admin's
// POST /v2/parked/withdrawal/{id}/abandon: the core proves S (the sender's transaction at nonce n) and puts it in the change; two zone operators approve,
// the zone verifies, the core applies with the proof checked again, and ParkedResolve releases: the withdrawal is voided with its hold released once,
// the nonce allocation is "abandoned" (used, never handed out again), and the resolution ends "abandoned". The worker is restarted while the
// resolution runs; nothing happens twice. A next withdrawal takes a nonce above n and confirms.
func TestParkedAbandonEVM(t *testing.T) {
	s, _ := funded(t, opts{stuckAfter: "300s", parked: true, hsm: true}, "c-abandon", 5)
	dest := randAddr()
	s.automine(false)
	t.Cleanup(func() { s.automine(true) })
	w := s.withdraw("initiator", "k-abandon", "c-abandon", "ETH", dest, half())
	tx := s.waitBroadcast(w.ID)
	if err := s.rc.CallContext(s.ctx, nil, "anvil_dropTransaction", common.HexToHash(tx)); err != nil {
		t.Fatal(err)
	}
	hot := s.shardAddr[0]
	n, err := s.ec.NonceAt(s.ctx, hot, nil)
	if err != nil {
		t.Fatal(err)
	}
	stx := s.signAsHot(0, n, randAddr(), big.NewInt(1)).Hex()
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

// signAsHot signs, with hot shard i's key in the HSM token (outside the zone), a transfer of value to to at nonce n, sends it and returns its hash.
func (s *system) signAsHot(i int, n uint64, to common.Address, value *big.Int) common.Hash {
	s.t.Helper()
	if len(s.hsmKeys) <= i {
		s.t.Fatal("signAsHot needs HSM hot keys (opts.hsm)")
	}
	id, _ := hex.DecodeString(s.hsmKeys[i])
	tip, err := s.ec.SuggestGasTipCap(s.ctx)
	if err != nil {
		s.t.Fatal(err)
	}
	head, err := s.ec.HeaderByNumber(s.ctx, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	feeCap := new(big.Int).Add(new(big.Int).Mul(head.BaseFee, big.NewInt(2)), tip)
	chainID, err := s.ec.ChainID(s.ctx)
	if err != nil {
		s.t.Fatal(err)
	}
	signer := types.LatestSignerForChainID(chainID)
	tx := types.NewTx(&types.DynamicFeeTx{ChainID: chainID, Nonce: n, GasTipCap: tip, GasFeeCap: feeCap, Gas: 21000, To: &to, Value: value})
	digest := signer.Hash(tx)
	tok := hsmtest.Token(s.t, "quorumvault")
	r, sv, err := tok.SignECDSA(s.ctx, id, digest)
	if err != nil {
		s.t.Fatal(err)
	}
	sig := qvsigner.NormalizeLowS(qvsigner.Signature{R: r, S: sv})
	raw := make([]byte, 65)
	sig.R.FillBytes(raw[:32])
	sig.S.FillBytes(raw[32:64])
	for v := byte(0); v < 2; v++ {
		raw[64] = v
		if pub, err := crypto.SigToPub(digest[:], raw); err == nil && crypto.PubkeyToAddress(*pub) == s.shardAddr[i] {
			signed, err := tx.WithSignature(signer, raw)
			if err != nil {
				s.t.Fatal(err)
			}
			if err := s.ec.SendTransaction(s.ctx, signed); err != nil {
				s.t.Fatalf("send S: %v", err)
			}
			return signed.Hash()
		}
	}
	s.t.Fatal("the HSM signature does not recover to the hot address")
	return common.Hash{}
}
