package btce2e

import (
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
)

// VB3b S1 end to end. An anchored sweep of two deposit outputs: before the zone signs it, its second input (not the anchor) is spent by a transaction
// we did not make, and mined. The sweep is not parked: the gone input is quarantined, the sweep is cancelled without it (the cancel spends the anchor
// alone back to the hot shard), the cancel is signed by the real zone (an anchored cancel may leave out a gone input), mined, and the sweep settles
// with it. No "possible key compromise"; the books balance.
func TestRecoverySweepAnchoredGoneInputIsCancelledWithoutIt(t *testing.T) {
	s := sweepSystem(t, opts{anchorMode: true}, 50_000_000)
	_ = s.gateway.cmd.Process.Signal(syscall.SIGSTOP) // the sweep is built, not signed, while its input is spent outside
	addr := s.newCustomer("c1")
	s.node.pay(map[string]string{addr: btcAmount(30_000_000)})
	s.node.mine(3, "")
	s.node.pay(map[string]string{addr: btcAmount(20_000_000)})
	s.node.mine(6, "")
	s.waitAvailable("c1", 50_000_000, 60*time.Second)
	s.waitFor(90*time.Second, "the sweep of both outputs is built", func() bool {
		return s.count(`SELECT count(*) FROM btc_attempts WHERE chain=$1 AND owner_kind='sweep' AND kind='send'`, s.chain) == 1
	})
	var raw []byte
	var sweepID string
	if err := s.pool.QueryRow(s.ctx, `SELECT owner_id, payload FROM btc_attempts WHERE chain=$1 AND owner_kind='sweep' AND kind='send'`, s.chain).Scan(&sweepID, &raw); err != nil {
		t.Fatal(err)
	}
	p, err := btc.DecodePayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !p.AnchorRule || len(p.Inputs) != 2 {
		t.Fatalf("the sweep: anchor_rule %v, %d inputs", p.AnchorRule, len(p.Inputs))
	}
	anchor, bad := p.Inputs[0], p.Inputs[1]
	var idx uint32
	if err := s.pool.QueryRow(s.ctx, `SELECT d.derivation_index FROM btc_utxos u JOIN deposit_addresses d ON d.address=u.address WHERE u.chain=$1 AND u.txid=$2 AND u.vout=$3`,
		s.chain, bad.TxID, bad.Vout).Scan(&idx); err != nil {
		t.Fatal(err)
	}
	s.outsideSweepSpend(bad.TxID, bad.Vout, bad.Value, addr, idx)
	s.node.mine(2, "")
	stop := s.keepMining()
	defer stop()
	_ = s.gateway.cmd.Process.Signal(syscall.SIGCONT)

	var status, hash string
	s.waitFor(180*time.Second, "the sweep settles with its cancel", func() bool {
		return s.pool.QueryRow(s.ctx, `SELECT status, COALESCE(tx_hash,'') FROM sweeps WHERE id=$1`, sweepID).Scan(&status, &hash) == nil && status == "confirmed"
	})
	var craw []byte
	if err := s.pool.QueryRow(s.ctx, `SELECT payload FROM btc_attempts WHERE chain=$1 AND owner_id=$2 AND kind='cancel' AND settled_at IS NOT NULL`, s.chain, sweepID).Scan(&craw); err != nil {
		t.Fatalf("no settled cancel of the sweep (tx %s): %v", hash, err)
	}
	cp, err := btc.DecodePayload(craw)
	if err != nil || len(cp.Inputs) != 1 || cp.Inputs[0].TxID != anchor.TxID || cp.Inputs[0].Vout != anchor.Vout {
		t.Fatalf("the cancel spends %+v (%v), want the anchor alone", cp.Inputs, err)
	}
	if n := s.count(`SELECT count(*) FROM btc_utxos WHERE chain=$1 AND txid=$2 AND vout=$3 AND status=$4`, s.chain, bad.TxID, bad.Vout, btc.StatusQuarantined); n != 1 {
		t.Fatal("the gone input is not quarantined")
	}
	if !s.workerLogHas("cancelling without it") {
		t.Fatal("no ALERT naming the cancel without the gone input")
	}
	if s.workerLogHas("possible key compromise") || strings.HasPrefix(s.sweepRows()[0].Reason, "parked:") {
		t.Fatal("reported as a compromise, or parked")
	}
	stop()
	s.ledgerOK()
}
