package btce2e

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/ledger"
)

// PC1 (anchor_mode prerequisite (a)): the real cosigner refusal through row 1, then the parked resolution. An anchored withdrawal loses its non-anchor input
// after v1 is signed and broadcast (anchorDriftRun); by then the cosigner, and only the cosigner, has the generation marked compromised (applyToCosigner).
// The workflow's anchor replacement is admitted by the gateway and refused by the cosigner (keyset_state), so the withdrawal parks on row 1. Then the
// emergency order (the mark everywhere, the successor activated), then an admin's POST /v2/parked/withdrawal/{id}/cancel and two zone operators'
// approvals: the zone verifies, the core applies, ParkedResolve drives the cancel K, which the zone signs under btcCompromisedCancel; K settles, the hold is
// released once, and the drain moves K's output and the free input to the successor. Reconcile is clean.
func TestRecoveryParkedCancelAfterTheCosignerRefusesTheAnchorReplacement(t *testing.T) {
	parkedCancelRun(t, false)
}

// PC1-fix1a: the same, but the cancel is proposed and approved after the mark is everywhere and BEFORE the successor is active. The first cancel (not_after
// 0, as EnqueueCancel builds it for a send that was signed) is refused by the gateway as expired (keyset_state); the resolution renews it as case a (a new
// intent with a not_after), which the zone holds until the successor is active, then signs. It settles as above.
func TestRecoveryParkedCancelProposedBeforeTheSuccessorIsActive(t *testing.T) {
	parkedCancelRun(t, true)
}

func parkedCancelRun(t *testing.T, early bool) {
	var dir, comp, act string
	d := anchorDriftRunWith(t, opts{anchorMode: true, noEstimate: true, feeCaps: &feeCapsOpts{operators: 3}, console: true, parked: true}, func(d *anchorDrift) {
		s := d.s
		dir = filepath.Join(s.dir, "rekey")
		s.startReplacement(dir, s.ops)
		comp = s.treeChange("comp", 2, "-action", "mark-compromised", "-generation", "1", "-successor", "2", "-cap", "BTC=200000000")
		act = s.treeChange("act", 3, "-action", "activate", "-generation", "2")
		s.applyToCosigner(comp) // the cosigner has the mark, the gateway has not
		// the drifted output in the ledger too, as the operator's own money (as booksdiff_test does): the books held it like any hot output, so its
		// loss is written off at the end and Reconcile can be clean
		var part string
		if err := s.pool.QueryRow(s.ctx, `SELECT partition_id FROM btc_utxos WHERE chain=$1 AND txid || ':' || vout = $2`, s.chain, d.gone).Scan(&part); err != nil {
			t.Fatal(err)
		}
		if err := custody.InTx(s.ctx, s.pool, func(tx pgx.Tx) error {
			return ledger.New().Transfer(s.ctx, tx, ledger.TransferReq{ID: "e2e-own-" + d.gone, From: custody.HotAccount(part), To: "opfund:" + s.chain + ":BTC", Amount: big.NewInt(2_000_000)})
		}); err != nil {
			t.Fatal(err)
		}
	})
	s := d.s
	before := s.available("c1").Int64()

	// row 1: the gateway admitted the anchor replacement, the cosigner refused it by the keyset state, and the withdrawal parked
	s.waitFor(180*time.Second, "the withdrawal parks on row 1 (the replacement refused by the zone)", func() bool {
		return strings.Contains(s.getWd(d.w.ID).Reason, "parked: the replacement of an input spent by a transaction we did not make was refused by the zone")
	})
	if n := s.count(`SELECT count(*) FROM sign_jobs WHERE chain=$1 AND id LIKE $2 AND status='rejected' AND reject_reason LIKE 'signer_refused%keyset%'`, s.chain, "wd:"+d.w.ID+":%"); n == 0 {
		t.Fatalf("no replacement job refused by the cosigner for the keyset state:\n%s", s.stranded())
	}
	t.Logf("parked:\n%s", s.stranded())

	// the emergency order: the mark everywhere, then the successor active (its drain starts and moves every free coin; the parked owner's stay)
	s.rekeyMust(dir, "drain-start", "-compromised", "-cap", "BTC=200000000", "-change", comp)
	if !early {
		s.rekeyMust(dir, "activate", "-change", act)
	}
	stop := s.keepMining()
	defer func() { stop() }()

	// the parked resolution: an admin proposes, two zone operators approve with their keys
	code, out := s.callWith("POST", "/v2/parked/withdrawal/"+d.w.ID+"/cancel", map[string]string{"X-Actor": "ops", "Idempotency-Key": "pk-" + s.tag},
		map[string]any{"note": "e2e: the cosigner refused the anchor replacement under the compromised generation"})
	if code != 201 {
		t.Fatalf("propose: %d %v", code, out)
	}
	cid, _ := out["change"].(string)
	h, err := hex.DecodeString(fmt.Sprint(out["hash"]))
	if err != nil || len(h) != 32 {
		t.Fatalf("hash %v", out["hash"])
	}
	approve := func(who string, key ed25519.PrivateKey) (int, map[string]any) {
		return s.callWith("POST", "/v2/changes/"+cid+"/approvals", map[string]string{"X-Actor": who}, map[string]any{"actor": who, "signature": hex.EncodeToString(ed25519.Sign(key, h))})
	}
	if code, out := approve("alice", s.woKeys["alice"]); code != 200 || out["status"] != "pending" {
		t.Fatalf("alice: %d %v", code, out)
	}
	if code, out := approve("bob", s.woKeys["bob"]); code != 200 || out["status"] != "approved" {
		t.Fatalf("bob: %d %v", code, out)
	}
	resolution := func() string {
		var st string
		_ = s.pool.QueryRow(s.ctx, `SELECT status FROM parked_resolutions WHERE change_id = $1`, cid).Scan(&st)
		return st
	}
	s.waitFor(90*time.Second, "the zone verifies the approvals and the core applies the parked release", func() bool { return resolution() != "" })
	track := "cancel:withdrawal:" + d.w.ID
	if early {
		// the first cancel refused by the gateway (the successor not active, not_after 0), then a case a renewal: a new intent, held by the zone
		s.waitFor(120*time.Second, "the first cancel is refused and renewed as case a", func() bool {
			return s.count(`SELECT count(*) FROM sign_jobs WHERE id=$1 AND status='rejected' AND reject_reason LIKE 'keyset_state%expired%'`, track+":a1") == 1 &&
				s.count(`SELECT count(*) FROM sign_jobs WHERE id=$1 AND intent->>'ID' = id AND (intent->>'NotAfter')::bigint > extract(epoch FROM now())`, track+":n2:a1") == 1
		})
		time.Sleep(5 * time.Second)
		if st := resolution(); st != "open" {
			t.Fatalf("the resolution ended %s before the successor is active", st)
		}
		if n := s.count(`SELECT count(*) FROM sign_jobs WHERE starts_with(id, $1) AND status='done'`, track+":"); n != 0 {
			t.Fatalf("%d cancel jobs signed before the successor is active", n)
		}
		s.rekeyMust(dir, "activate", "-change", act)
	}
	s.waitFor(240*time.Second, "ParkedResolve drives the cancel to its settle", func() bool { st := resolution(); return st != "" && st != "open" })
	var result string
	_ = s.pool.QueryRow(s.ctx, `SELECT COALESCE(result,'') FROM parked_resolutions WHERE change_id = $1`, cid).Scan(&result)
	if st := resolution(); st != "settled" {
		t.Fatalf("the resolution ended %s (%s):\n%s", st, result, s.stranded())
	}
	// K was signed under the compromised-cancel rule and confirmed; the withdrawal is voided and its hold released once
	if n := s.count(`SELECT count(*) FROM btc_attempts WHERE chain=$1 AND owner_kind='withdrawal' AND owner_id=$2 AND kind='cancel' AND settled_at IS NOT NULL`, s.chain, d.w.ID); n != 1 {
		t.Fatalf("%d settled cancels of the withdrawal, want 1", n)
	}
	if w := s.getWd(d.w.ID); w.Status != "failed" {
		t.Fatalf("the withdrawal is %s (%s), want it voided", w.Status, w.Reason)
	}
	if early {
		if n := s.count(`SELECT count(*) FROM sign_jobs WHERE starts_with(id, $1) AND status='done'`, track+":n2:"); n == 0 {
			t.Fatalf("the renewal was not what got signed:\n%s", s.stranded())
		}
	}
	if a := s.available("c1").Int64(); a != before+5_000_000 {
		t.Fatalf("customer has %d, want %d: the hold of 5000000 is released once", a, before+5_000_000)
	}
	// the drain moves K's output and the free input to the successor
	drained := func() bool {
		g := s.treeKeysets()
		dr, _ := g[0]["drain"].(map[string]any)
		return len(g) == 2 && dr != nil && dr["state"] == "drained"
	}
	deadline := time.Now().Add(180 * time.Second)
	for time.Now().Before(deadline) && !drained() {
		time.Sleep(3 * time.Second)
	}
	if !drained() {
		t.Fatalf("the drain did not finish: %d sats left under the compromised hot shard\n%s", s.hotUnder("1/0"), s.stranded())
	}
	if left := s.hotUnder("1/0"); left > 1000 {
		t.Fatalf("%d sats left under the compromised hot shard", left)
	}
	stop()
	stop = func() {}
	// the drifted output (quarantined since the drift) is closed as the books-vs-chain runbook says: resolved spent, then written off by two operators
	if code, out := s.call("POST", "/v2/btc/utxos/"+d.gone+"/resolve", map[string]any{"action": "spent", "reason": "spent outside the system (e2e)"}); code != 200 {
		t.Fatalf("resolve spent: %d %v", code, out)
	}
	var rec string
	if err := s.pool.QueryRow(s.ctx, `SELECT id FROM btc_books_chain_diffs WHERE chain=$1 AND outpoint=$2 AND status='resolved' AND resolution='spent'`, s.chain, d.gone).Scan(&rec); err != nil {
		t.Fatal(err)
	}
	code, out = s.callWith("POST", "/v2/btc/writeoffs", map[string]string{"X-Actor": "ops", "Idempotency-Key": "wo-" + rec},
		map[string]any{"record": rec, "reason": "spent outside the system (e2e)", "incident": "INC-E2E"})
	if code != 201 {
		t.Fatalf("request the write-off: %d %v", code, out)
	}
	wid, _ := out["change"].(string)
	wh, _ := hex.DecodeString(fmt.Sprint(out["hash"]))
	for _, who := range []string{"alice", "bob"} {
		if code, out := s.callWith("POST", "/v2/changes/"+wid+"/approvals", map[string]string{"X-Actor": who},
			map[string]any{"actor": who, "signature": hex.EncodeToString(ed25519.Sign(s.woKeys[who], wh))}); code != 200 {
			t.Fatalf("%s approves the write-off: %d %v", who, code, out)
		}
	}
	s.reconcileTimer("2s")
	s.waitFor(90*time.Second, "the zone verifies the write-off and the timer applies it", func() bool {
		var st string
		_ = s.pool.QueryRow(s.ctx, `SELECT status FROM change_requests WHERE id=$1`, wid).Scan(&st)
		return st == "applied"
	})
	s.reconcileTimer("1h")
	s.reconcileClean()
	s.ledgerOK()
}
