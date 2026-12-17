package btce2e

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/wire"

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/pki/pkitest"
)

// withdrawalSystem is a system with the whole withdrawal path, a funded hot shard, and a customer with a deposit.
func withdrawalSystem(t *testing.T, o opts, hotSats, customerSats int64) *system {
	t.Helper()
	o.withdraw = true
	s := newSystem(t, o)
	s.cf.Withdrawal.HotWait = "3m"
	s.fundHot(hotSats)
	if customerSats > 0 {
		s.deposit("c1", customerSats)
	}
	return s
}

// settle waits for the withdrawal's broadcast, mines to the spend depth, and waits until it is settled.
func (s *system) settle(id string) wd {
	s.t.Helper()
	w := s.waitWd(id, "broadcast", 60*time.Second)
	s.node.mine(2, "")
	var tx struct {
		Confirmations int `json:"confirmations"`
	}
	s.waitFor(20*time.Second, "the transaction has 2 confirmations on the node", func() bool {
		return s.node.root.Call(s.ctx, &tx, "getrawtransaction", w.Tx, true) == nil && tx.Confirmations >= 2
	})
	return s.waitWd(id, "confirmed", 60*time.Second)
}

// keepMining mines a block every 700 ms until stopped, for tests that wait on a chain of withdrawals.
func (s *system) keepMining() (stop func()) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			case <-time.After(700 * time.Millisecond):
				var h []string
				_ = s.node.root.Call(context.Background(), &h, "generatetoaddress", 1, s.node.miner)
			}
		}
	}()
	return func() { close(done); wg.Wait() }
}

func (s *system) attemptInputs() map[string]int {
	s.t.Helper()
	rows, err := s.pool.Query(s.ctx, `SELECT payload FROM btc_attempts WHERE chain=$1`, s.chain)
	if err != nil {
		s.t.Fatal(err)
	}
	defer rows.Close()
	used := map[string]int{}
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			s.t.Fatal(err)
		}
		p, err := btc.DecodePayload(raw)
		if err != nil {
			s.t.Fatal(err)
		}
		for _, in := range p.Inputs {
			used[fmt.Sprintf("%s:%d", in.TxID, in.Vout)]++
		}
	}
	return used
}

func (s *system) withdrawalFee(id string) int64 {
	var f int64
	if err := s.pool.QueryRow(s.ctx, `SELECT COALESCE(fee,0) FROM withdrawals WHERE id=$1`, id).Scan(&f); err != nil {
		s.t.Fatal(err)
	}
	return f
}

// A full withdrawal with change: requested, approved by the automated key, built, signed by MPC through the gateway and party B's cosigner,
// broadcast, confirmed to the spend depth and settled. The ledger is balanced, the payment arrived, and the change is spendable by the next one.
func TestWithdrawalWithChangeThenTheChangeIsSpent(t *testing.T) {
	s := withdrawalSystem(t, opts{}, 100_000_000, 30_000_000)
	if got := s.hotPosted().Int64(); got != -100_000_000 {
		t.Fatalf("hot mirror %d after funding", got)
	}
	if got := s.posted("opfund:" + s.chain + ":BTC").Int64(); got != 100_000_000 {
		t.Fatalf("operator funding %d", got)
	}
	dest := s.node.fresh()
	w := s.withdraw("ini", "k1", "c1", dest, 10_000_000)
	if w.Code != 201 {
		t.Fatalf("request: %d %v", w.Code, w.Raw)
	}
	done := s.settle(w.ID)
	fee := s.withdrawalFee(w.ID)
	if fee <= 0 {
		t.Fatalf("fee %d", fee)
	}
	if got := s.received(dest, 1); got != 10_000_000 {
		t.Fatalf("the destination received %d", got)
	}
	if a := s.available("c1").Int64(); a != 20_000_000 {
		t.Fatalf("customer has %d", a)
	}
	if got := s.hotPosted().Int64(); got != -100_000_000+10_000_000+fee {
		t.Fatalf("hot mirror %d, want %d", got, -100_000_000+10_000_000+fee)
	}
	if s.utxoCount("spent") != 1 || s.utxoCount("available") != 1 || s.utxoCount("reserved") != 0 || s.utxoValue("available") != 100_000_000-10_000_000-fee {
		t.Fatalf("outputs: spent %d available %d (%d sats) reserved %d", s.utxoCount("spent"), s.utxoCount("available"), s.utxoValue("available"), s.utxoCount("reserved"))
	}
	s.ledgerOK()
	_ = done
	// The scan reaches the withdrawal's block at the deposit depth: our own change is not funding, and is not booked twice.
	s.node.mine(8, "")
	s.waitFor(60*time.Second, "the scan is past the withdrawal", func() bool { return s.cursor() >= s.node.height()-5 })
	if got := s.posted("opfund:" + s.chain + ":BTC").Int64(); got != 100_000_000 {
		t.Fatalf("operator funding %d after the scan saw our change", got)
	}
	if n := s.count(`SELECT count(*) FROM btc_utxos WHERE chain=$1 AND NOT deposit AND NOT cold`, s.chain); n != 2 {
		t.Fatalf("%d outputs: our change was recorded twice or as funding", n)
	}
	if got := s.hotPosted().Int64(); got != -100_000_000+10_000_000+fee {
		t.Fatalf("hot mirror %d after the scan, want %d", got, -100_000_000+10_000_000+fee)
	}

	// The change is spendable by the next withdrawal (it is the only output).
	dest2 := s.node.fresh()
	w2 := s.withdraw("ini", "k2", "c1", dest2, 20_000_000)
	s.settle(w2.ID)
	if got := s.received(dest2, 1); got != 20_000_000 {
		t.Fatalf("the second destination received %d", got)
	}
	if s.utxoCount("spent") != 2 || s.utxoCount("available") != 1 {
		t.Fatalf("outputs after the second: spent %d available %d", s.utxoCount("spent"), s.utxoCount("available"))
	}
	if n := s.count(`SELECT count(*) FROM btc_attempts WHERE chain=$1 AND broadcast_at IS NOT NULL`, s.chain); n != 2 {
		t.Fatalf("%d attempts for 2 withdrawals", n)
	}
	s.ledgerOK()
}

// Two inputs: the hot shard holds two small outputs, the withdrawal needs both.
func TestTwoInputWithdrawal(t *testing.T) {
	s := withdrawalSystem(t, opts{}, 5_000_000, 20_000_000)
	s.fundHot(5_000_000)
	dest := s.node.fresh()
	w := s.withdraw("ini", "k1", "c1", dest, 7_000_000)
	s.settle(w.ID)
	if got := s.received(dest, 1); got != 7_000_000 {
		t.Fatalf("received %d", got)
	}
	if s.utxoCount("spent") != 2 {
		t.Fatalf("%d inputs were spent, want both", s.utxoCount("spent"))
	}
	var n int
	s.pool.QueryRow(s.ctx, `SELECT jsonb_array_length(payload->'inputs') FROM btc_attempts WHERE chain=$1`, s.chain).Scan(&n)
	if n != 2 {
		t.Fatalf("the transaction has %d inputs", n)
	}
	s.ledgerOK()
}

// feeOf is the fee the builder pays at the fallback rate (5 sat/vB) for a transaction with one P2WPKH input and the given number of P2WPKH outputs
// (the payment, and change if any). The system must be started with noEstimate, so that the fallback rate is the rate.
func feeOf(s *system, outputs int) int64 {
	script, _ := btc.OutputScript(s.hotAddr, s.acct.Params)
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{})
	for i := 0; i < outputs; i++ {
		tx.AddTxOut(wire.NewTxOut(1, script))
	}
	return btc.EstimateVSize(tx) * 5
}

// A withdrawal keeps the fee-bump reserve in change: a shard that holds exactly the payment and the reserve (the fee cap for the final size plus dust) builds,
// pays today's fee, and keeps a change output that a bump to the cap leaves at dust. The fee booked is the one paid and the change coin is
// sum - payment - fee. (This replaces the exact-amount and dust-change cases, which cannot arise any more: every withdrawal has a change output.)
func TestWithdrawalKeepsTheBumpReserveInChange(t *testing.T) {
	s := newSystem(t, opts{withdraw: true, noEstimate: true})
	vs := uint64(feeOf(s, 2) / 5) // one input, the payment and the change
	need := btc.ReserveNeed(10_000_000, vs*5, vs, 100_000, 50)
	s.fundHot(int64(need)) // exactly the payment and the reserve
	s.deposit("c1", 30_000_000)
	dest := s.node.fresh()
	w := s.withdraw("ini", "exact", "c1", dest, 10_000_000)
	s.settle(w.ID)
	if got := s.received(dest, 1); got != 10_000_000 {
		t.Fatalf("received %d", got)
	}
	fee := s.withdrawalFee(w.ID)
	if fee != int64(vs*5) {
		t.Fatalf("fee %d, want today's %d", fee, vs*5)
	}
	var outs int
	s.pool.QueryRow(s.ctx, `SELECT jsonb_array_length(payload->'outputs') FROM btc_attempts WHERE chain=$1 AND owner_id=$2`, s.chain, w.ID).Scan(&outs)
	if outs != 2 {
		t.Fatalf("%d outputs, want the payment and the change", outs)
	}
	change := int64(need) - 10_000_000 - fee
	if s.utxoCount("available") != 1 || s.utxoValue("available") != change {
		t.Fatalf("available %d outputs worth %d, want one worth %d", s.utxoCount("available"), s.utxoValue("available"), change)
	}
	if left := change - int64(btc.FeeCap(100_000, 50, vs)-uint64(fee)); left != int64(btc.DustLimit(btc.KindP2WPKH)) {
		t.Fatalf("a bump to the cap would leave %d of change, want exactly dust", left)
	}
	s.ledgerOK()
	s.reconcileClean()
}

// A thin shard: the coins cover the payment and today's fee but not the reserve. Nothing is reserved, no transaction is built, one ALERT names the
// reserve and the amount that releases it (however many times the build is tried), and a refill releases it.
func TestWithdrawalWaitsForTheFeeBumpReserveAndAlertsOnce(t *testing.T) {
	s := newSystem(t, opts{withdraw: true, noEstimate: true})
	vs := uint64(feeOf(s, 2) / 5)
	need := btc.ReserveNeed(10_000_000, vs*5, vs, 100_000, 50)
	s.fundHot(int64(need) - 1) // one satoshi short of the reserve; plenty for the payment and the fee
	s.deposit("c1", 30_000_000)
	dest := s.node.fresh()
	w := s.withdraw("ini", "thin", "c1", dest, 10_000_000)
	s.waitFor(90*time.Second, "the ALERT for the reserve", func() bool { return s.workerLogCount("waiting for the fee-bump reserve") >= 1 })
	s.holds(20*time.Second, "waiting for the reserve: nothing reserved or built, one ALERT", func() bool {
		st := s.getWd(w.ID).Status
		return st != "failed" && st != "signing" && st != "broadcast" && st != "confirmed" && s.utxoCount("reserved") == 0 &&
			s.count(`SELECT count(*) FROM btc_attempts WHERE chain=$1`, s.chain) == 0 && s.workerLogCount("waiting for the fee-bump reserve") == 1
	})
	if !s.workerLogHas("one more output of at least") {
		t.Fatal("the ALERT does not say what releases the withdrawal")
	}
	s.fundHot(1_000_000) // a refill
	s.settle(w.ID)
	if got := s.received(dest, 1); got != 10_000_000 {
		t.Fatalf("received %d", got)
	}
	s.ledgerOK()
	s.reconcileClean()
}

// The signing zone judges the first send against its own caps: a core whose reserve is smaller than the zone's (here the zone's fee rate ceiling is four
// times the core's) builds a send the zone refuses, nothing is signed, and the money is released. The two keep the same caps in a deployment.
func TestWithdrawalRefusedByTheZoneWhenTheCoreReservesTooLittle(t *testing.T) {
	s := newSystem(t, opts{withdraw: true, noEstimate: true, zoneFeeRate: 200})
	vs := uint64(feeOf(s, 2) / 5)
	s.fundHot(int64(btc.ReserveNeed(10_000_000, vs*5, vs, 100_000, 50))) // exactly the core's reserve: 50 sat/vB, a quarter of what the zone wants
	s.deposit("c1", 30_000_000)
	dest := s.node.fresh()
	w := s.withdraw("ini", "k1", "c1", dest, 10_000_000)
	got := s.waitWd(w.ID, "failed", 90*time.Second)
	if !strings.Contains(got.Reason, "gateway refused") || !strings.Contains(got.Reason, "core and zone fee caps differ") {
		t.Fatalf("refused for another reason: %q", got.Reason)
	}
	if n := s.count(`SELECT count(*) FROM sign_jobs WHERE status='done'`); n != 0 {
		t.Fatalf("%d jobs were signed", n)
	}
	if !fileContains(s.gateway.log, "ALERT: the zone refused a first send") || !strings.Contains(got.Reason, "the zone needs at least") {
		t.Fatal("the mismatch is not named: want the zone's ALERT and the needed change in the reason")
	}
	if s.utxoCount("available") != 1 || s.utxoCount("reserved") != 0 || s.utxoCount("spent") != 0 {
		t.Fatalf("outputs: available %d reserved %d spent %d", s.utxoCount("available"), s.utxoCount("reserved"), s.utxoCount("spent"))
	}
	if a := s.available("c1").Int64(); a != 30_000_000 {
		t.Fatalf("customer has %d after the void", a)
	}
	s.ledgerOK()
}

// Fee caps that cannot let the largest transaction reach the rate ceiling refuse to start, in the core and in the signing zone, and the message shows
// the numbers and the fix.
func TestWithdrawalInconsistentFeeCapsRefuseToStartInTheCoreAndTheZone(t *testing.T) {
	s := newSystem(t, opts{withdraw: true})
	refuses := func(name string, p *proc, want string) {
		t.Helper()
		s.waitExit(p, name)
		b, _ := os.ReadFile(p.log)
		if p.err == nil || !strings.Contains(string(b), want) {
			t.Fatalf("%s: exit %v, log %q, want a refusal containing %q", name, p.err, b, want)
		}
	}
	// The core: 20 inputs at 50 sat/vB is 72,250 sats.
	var cf custody.File
	raw, _ := os.ReadFile(s.cfgPath)
	if err := json.Unmarshal(raw, &cf); err != nil {
		t.Fatal(err)
	}
	cf.Chain.BTC.MaxTxFeeSats = 50_000
	bad := filepath.Join(s.dir, "bad-core.json")
	b, _ := json.Marshal(cf)
	if err := os.WriteFile(bad, b, 0o600); err != nil {
		t.Fatal(err)
	}
	core := s.spawn("qv-core", append([]string{"-config", bad, "-dsn", s.bizDSN, "-addr", fmt.Sprintf("127.0.0.1:%d", freePort(t)), "-task-queue", s.queue}, pkitest.CoreArgs()...)...)
	refuses("qv-core with a low max_tx_fee_sats", core, "raise max_tx_fee_sats to at least 72250")
	// The zone: the same, from the gateway's own config.
	var gf gateway.File
	raw, _ = os.ReadFile(s.gwPath)
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatal(err)
	}
	ch := gf.Chains[s.chain]
	ch.BTC.MaxTxFeeSats = 50_000
	gf.Chains[s.chain] = ch
	badGW := filepath.Join(s.dir, "bad-gateway.json")
	b, _ = json.Marshal(gf)
	if err := os.WriteFile(badGW, b, 0o600); err != nil {
		t.Fatal(err)
	}
	jobs := dbtest.GatewayJobsDSN(s.bizDSN)
	gw := s.spawn("qv-gateway", "-config", badGW, "-jobs-dsn", jobs, "-guard-dsn", s.gwGuard, "-interval", "200ms", "-lease", s.lease, "-worker-id", "gw-bad")
	refuses("qv-gateway with a low max_tx_fee_sats", gw, "raise max_tx_fee_sats to at least 72250")
}

// Many withdrawals against few outputs: none picks an output twice, none fails; each builds, or waits for an output to free up (change of an
// earlier one) and then builds.
func TestManyConcurrentWithdrawalsAgainstFewOutputs(t *testing.T) {
	s := newSystem(t, opts{withdraw: true})
	s.cf.Withdrawal.HotWait = "4m"
	for i := 0; i < 3; i++ {
		s.fundHot(30_000_000)
	}
	s.deposit("c1", 100_000_000)
	stop := s.keepMining()
	defer stop()
	const n = 8
	dests := make([]string, n)
	ids := make([]string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		dests[i] = s.node.fresh()
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			w := s.withdraw("ini", fmt.Sprintf("k%d", i), "c1", dests[i], 5_000_000)
			ids[i] = w.ID
			if w.Code != 201 {
				t.Errorf("request %d: %d %v", i, w.Code, w.Raw)
			}
		}(i)
	}
	wg.Wait()
	for _, id := range ids {
		if id != "" {
			s.waitWd(id, "confirmed", 4*time.Minute)
		}
	}
	for k, c := range s.attemptInputs() {
		if c != 1 {
			t.Fatalf("output %s is spent by %d transactions", k, c)
		}
	}
	for i, d := range dests {
		if got := s.received(d, 1); got != 5_000_000 {
			t.Fatalf("destination %d received %d", i, got)
		}
	}
	if a := s.available("c1").Int64(); a != 100_000_000-n*5_000_000 {
		t.Fatalf("customer has %d", a)
	}
	if s.utxoCount("reserved") != 0 {
		t.Fatalf("%d outputs are still reserved", s.utxoCount("reserved"))
	}
	s.ledgerOK()
}

// Not enough outputs is not a failure: the ledger says the shard can pay, but its only output is reserved by a withdrawal in flight, so the second
// withdrawal waits (nothing is mined, so the first cannot settle and give its change back) and proceeds when it does.
func TestWithdrawalWaitsForAnOutputAndProceeds(t *testing.T) {
	s := withdrawalSystem(t, opts{}, 50_000_000, 60_000_000)
	d1, d2 := s.node.fresh(), s.node.fresh()
	w1 := s.withdraw("ini", "k1", "c1", d1, 30_000_000)
	s.waitWd(w1.ID, "broadcast", 60*time.Second) // its transaction is in the mempool, unconfirmed
	w2 := s.withdraw("ini", "k2", "c1", d2, 10_000_000)
	// The only output is reserved by w1: w2 neither builds nor fails while nothing is mined.
	s.holds(12*time.Second, "w2 waits", func() bool {
		w := s.getWd(w2.ID)
		return w.Status != "failed" && w.Status != "signing" && w.Status != "broadcast" && w.Status != "confirmed"
	})
	if n := s.count(`SELECT count(*) FROM btc_attempts WHERE chain=$1 AND owner_id=$2`, s.chain, w2.ID); n != 0 {
		t.Fatalf("w2 built a transaction while no output was available")
	}
	s.node.mine(2, "") // w1 settles, its change is available
	s.waitWd(w1.ID, "confirmed", 60*time.Second)
	s.settle(w2.ID)
	if s.received(d1, 1) != 30_000_000 || s.received(d2, 1) != 10_000_000 {
		t.Fatalf("received %d and %d", s.received(d1, 1), s.received(d2, 1))
	}
	s.ledgerOK()
}

// The gateway refuses (the destination is not on its list): nothing was signed, the hold is released and the outputs are available again.
func TestRefusedByTheGatewayReleasesTheOutputs(t *testing.T) {
	allowed := "bcrt1qq8j5kay3uhhfdys7g64nljk68ercvre0l570gs"
	s := withdrawalSystem(t, opts{gwDest: []string{allowed}}, 50_000_000, 30_000_000)
	dest := s.node.fresh() // not the allowed one
	w := s.withdraw("ini", "k1", "c1", dest, 10_000_000)
	got := s.waitWd(w.ID, "failed", 90*time.Second)
	if got.Reason == "" {
		t.Fatal("no failure reason")
	}
	t.Logf("refused: %s", got.Reason)
	if a := s.available("c1").Int64(); a != 30_000_000 {
		t.Fatalf("customer has %d after the void", a)
	}
	if s.utxoCount("available") != 1 || s.utxoCount("reserved") != 0 || s.utxoCount("spent") != 0 {
		t.Fatalf("outputs: available %d reserved %d spent %d", s.utxoCount("available"), s.utxoCount("reserved"), s.utxoCount("spent"))
	}
	if n := s.count(`SELECT count(*) FROM btc_attempts WHERE chain=$1 AND broadcast_at IS NOT NULL`, s.chain); n != 0 {
		t.Fatalf("%d broadcast attempts", n)
	}
	if n := s.count(`SELECT count(*) FROM sign_jobs WHERE status='done'`); n != 0 {
		t.Fatalf("%d jobs were signed", n)
	}
	if got := s.received(dest, 0); got != 0 {
		t.Fatalf("the destination received %d", got)
	}
	s.ledgerOK()
	// The outputs are usable: a withdrawal to the allowed address goes through.
	w2 := s.withdraw("ini", "k2", "c1", allowed, 10_000_000)
	s.settle(w2.ID)
}

// A reorganization removes a settled withdrawal for a while. Our own transaction spends only our own outputs, so nobody can double-spend it:
// a reorganization can only delay it. Settlement is at the spend depth (2), books stay as they are, no second payment is made, and when the
// transaction is mined again the payment on chain is the one payment.
func TestReorgRemovesASettledWithdrawalForAWhile(t *testing.T) {
	s := withdrawalSystem(t, opts{}, 50_000_000, 30_000_000)
	dest := s.node.fresh()
	w := s.withdraw("ini", "k1", "c1", dest, 10_000_000)
	s.settle(w.ID)
	fee := s.withdrawalFee(w.ID)
	txid := s.getWd(w.ID).Tx
	var tx struct {
		BlockHash     string `json:"blockhash"`
		Confirmations int    `json:"confirmations"`
	}
	if err := s.node.root.Call(s.ctx, &tx, "getrawtransaction", txid, true); err != nil || tx.BlockHash == "" {
		t.Fatalf("the transaction is not mined: %v %+v", err, tx)
	}
	hot, avail := s.hotPosted().Int64(), s.utxoCount("available")
	// The block that holds it is removed, and empty blocks replace it: the payment is gone from the chain for a while.
	s.node.invalidate(tx.BlockHash)
	for i := 0; i < 3; i++ {
		var out json.RawMessage
		if err := s.node.root.Call(s.ctx, &out, "generateblock", s.node.fresh(), []string{}); err != nil {
			t.Fatal(err)
		}
	}
	var after struct {
		BlockHash     string `json:"blockhash"`
		Confirmations int    `json:"confirmations"`
	}
	if err := s.node.root.Call(s.ctx, &after, "getrawtransaction", txid, true); err != nil || after.Confirmations != 0 || after.BlockHash != "" {
		t.Fatalf("after the reorganization the transaction should be in the mempool only: %v %+v", err, after)
	}
	if got := s.received(dest, 1); got != 0 {
		t.Fatalf("the destination still shows %d on chain", got)
	}
	// Nothing in the books changes, and no second payment is made.
	s.holds(6*time.Second, "books unchanged while the payment is off the chain", func() bool {
		return s.getWd(w.ID).Status == "confirmed" && s.hotPosted().Int64() == hot && s.utxoCount("available") == avail && s.available("c1").Int64() == 20_000_000
	})
	if n := s.count(`SELECT count(*) FROM withdrawals WHERE chain=$1`, s.chain); n != 1 {
		t.Fatalf("%d withdrawals", n)
	}
	// It is mined again, in the new chain: one payment on chain.
	s.node.mine(3, s.node.fresh())
	if got := s.received(dest, 1); got != 10_000_000 {
		t.Fatalf("the destination received %d after the transaction was mined again", got)
	}
	if got := s.withdrawalFee(w.ID); got != fee {
		t.Fatalf("fee changed from %d to %d", fee, got)
	}
	// The change, recorded at settlement, is spendable: the next withdrawal uses it.
	w2 := s.withdraw("ini", "k2", "c1", s.node.fresh(), 5_000_000)
	s.settle(w2.ID)
	s.ledgerOK()
	_ = custody.AutoApprover
}

// An output the books hold but the chain has spent (books vs chain drift) is checked before signing: it is quarantined with an ALERT, and the
// withdrawal is paid from the other outputs. The drift is made here with a books row for an outpoint of the node's own wallet, which the wallet then
// spends outside the system, as a leaked key would spend a hot output. Without the check that input was signed, the node refused the transaction,
// and the withdrawal was parked as a possible key compromise.
func TestWithdrawalSkipsAHotOutputTheChainSpentAndQuarantinesIt(t *testing.T) {
	s := withdrawalSystem(t, opts{}, 20_000_000, 20_000_000)
	// The wallet's own output, recorded as the shard's oldest available output (so the build takes it first).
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
	var part, path string
	if err := s.pool.QueryRow(s.ctx, `SELECT partition_id, path FROM btc_utxos WHERE chain=$1 AND NOT deposit AND NOT cold AND status='available' LIMIT 1`, s.chain).Scan(&part, &path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(s.ctx, `INSERT INTO btc_utxos (chain, txid, vout, value, partition_id, path, created_at) VALUES ($1,$2,$3,30000000,$4,$5, now() - interval '1 day')`,
		s.chain, ftx, vout, part, path); err != nil {
		t.Fatal(err)
	}
	// The wallet spends it, outside the system.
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

	dest := s.node.fresh()
	w := s.withdraw("ini", "k1", "c1", dest, 5_000_000)
	got := s.settle(w.ID)
	if r := s.received(dest, 1); r != 5_000_000 {
		t.Fatalf("received %d", r)
	}
	var st, kind, src, found string
	if err := s.pool.QueryRow(s.ctx, `SELECT u.status, d.kind, d.source, d.found_by FROM btc_utxos u JOIN btc_books_chain_diffs d ON d.id = u.owner_id
		WHERE u.chain=$1 AND u.txid=$2 AND u.vout=$3 AND u.owner_kind=$4`, s.chain, ftx, vout, btc.OwnerKindQuarantine).Scan(&st, &kind, &src, &found); err != nil {
		t.Fatalf("the spent output has no quarantine record: %v", err)
	}
	if st != btc.StatusQuarantined || kind != "presign_spent" || src != "presign" || found != "withdrawal "+w.ID {
		t.Fatalf("the spent output is %s (%s %s %q), want quarantined by the pre-sign check of the withdrawal", st, kind, src, found)
	}
	var uses int
	if err := s.pool.QueryRow(s.ctx, `SELECT count(*) FROM btc_attempts a, jsonb_array_elements(a.payload->'inputs') i WHERE a.chain=$1 AND i->>'txid' = $2`, s.chain, ftx).Scan(&uses); err != nil {
		t.Fatal(err)
	}
	if uses != 0 {
		t.Fatalf("%d attempts spend the output the chain had spent (the paying transaction is %s)", uses, got.Tx)
	}
	if want := fmt.Sprintf("ALERT: BTC books vs chain drift: %s:%d (withdrawal %s): spent", ftx, vout, w.ID); !s.workerLogHas(want) {
		t.Fatalf("no %q in the worker log", want)
	}
}
