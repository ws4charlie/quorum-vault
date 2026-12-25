package btce2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/gateway/gatewaytest"
	"github.com/ws4charlie/quorum-vault/internal/ledger"
)

const btcTier2 = "50000000" // withdrawals of at least 0.5 BTC need two approvals

// setupWithdrawals adds the withdrawal path to the system under construction: the hot shard in the business config, approvers, the automated key,
// the signing zone's config (gateway and cosigner), and party B's cosigner.
func (s *system) setupWithdrawals(o opts) {
	t := s.t
	acct, err := btc.NewAccount("regtest", s.xpub)
	if err != nil {
		t.Fatal(err)
	}
	s.acct = acct
	s.hotAddr, err = acct.Address([]uint32{1, 0})
	if err != nil {
		t.Fatal(err)
	}
	s.part = "qv-us/" + s.chain + "/BTC/hot/omnibus/0"
	s.cf.Chain.BTC.HotShards = []custody.BTCShardFile{{Address: s.hotAddr, Path: []uint32{1, 0}}}
	s.cf.Chain.BTC.SpendConfirmations = 2
	s.cf.Chain.BTC.AnchorMode = o.anchorMode
	s.cf.Chain.BTC.MaxFeeRate = 50
	s.cf.Chain.BTC.MaxTxFeeSats = 100_000 // at least max_fee_rate x the largest transaction (20 inputs: 50 x 1445 = 72,250): the start-up check
	if o.maxFeeRate > 0 {
		s.cf.Chain.BTC.MaxFeeRate = o.maxFeeRate
	}
	if b := o.batching; b != nil {
		s.cf.Chain.BTC.Batching = &custody.BatchingFile{Enabled: true, MaxOutputs: b.outputs, MaxWait: b.wait, MaxInFlight: b.inFlight}
	}
	s.cf.Withdrawal.Tiers = map[string][]custody.TierFile{"BTC": {{MinAmount: "0", Approvals: 1, Auto: true}, {MinAmount: btcTier2, Approvals: 2}}}
	s.cf.Withdrawal.HotWait = "4m"
	s.cf.Withdrawal.SignTimeout = "20s"
	s.cf.Withdrawal.StuckAfter = "10m"
	if o.stuckAfter != "" {
		s.cf.Withdrawal.StuckAfter = o.stuckAfter
	}
	if o.fallbackRate != 0 {
		s.cf.Chain.BTC.FallbackFeeRate = o.fallbackRate
	}
	s.cf.Withdrawal.MaxReplacements = o.maxReplacements
	s.cf.Withdrawal.CPFPAfter = o.cpfpAfter
	if o.consolidateAbove > 0 {
		s.setConsolidation(o.consolidateAbove, o.consolidateMaxRate)
	}
	s.lease = "30s"
	if o.lease != "" {
		s.lease = o.lease
	}

	s.approv = map[string]ed25519.PrivateKey{}
	apprFiles := map[string]gateway.ApproverFile{}
	for _, name := range []string{"alice", "bob", "carol", "auto"} {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		s.approv[name] = priv
		apprFiles[name] = gateway.ApproverFile{PublicKey: hex.EncodeToString(pub), Enabled: true}
	}
	s.keyPath = filepath.Join(s.dir, "auto.key")
	if err := os.WriteFile(s.keyPath, []byte(hex.EncodeToString(s.approv["auto"].Seed())), 0o600); err != nil {
		t.Fatal(err)
	}

	s.feeCapsCore(o)
	sweepsPerHour := 100000
	if o.gwSweepsPerHour > 0 {
		sweepsPerHour = o.gwSweepsPerHour
	}
	s.coldAddr = s.node.fresh()
	if o.refill {
		s.coldAddr = s.newColdKit(o)
	}
	s.cf.Cold.Addresses = map[string]string{"omnibus/native": s.coldAddr}
	s.cf.Cold.PlanInterval = "500ms"
	if o.coldHigh != "" {
		low := o.coldLow
		if low == "" {
			low = "0"
		}
		s.cf.Cold.Limits = map[string]custody.LimitFile{"BTC": {Low: low, High: o.coldHigh, Target: o.coldTarget}}
	}
	consolidations := 100000
	switch {
	case o.gwConsolidations > 0:
		consolidations = o.gwConsolidations
	case o.gwConsolidations < 0:
		consolidations = 0
	}
	toColdCap := "1000000000000"
	if o.toColdCap != "" {
		toColdCap = o.toColdCap
	}
	crt, key := s.mpc.CertGW.Write(t, s.mpc.Dir)
	asset := gateway.AssetFile{PerTxCap: "1000000000", DailyCap: "100000000000", ToColdDailyCap: toColdCap, Tiers: []gateway.TierFile{{MinAmount: "0", Approvals: 1}, {MinAmount: btcTier2, Approvals: 2}}}
	if len(o.gwDest) > 0 {
		asset.WithdrawalDestinations = o.gwDest
	} else {
		asset.AnyDestination = true
	}
	gf := gateway.File{
		Approvers: apprFiles, SignTimeout: "20s", MaxIntentAge: "24h",
		Signers: map[string]gateway.SignerFile{s.part: {Backend: "mpc", KeysetID: s.mpc.KeysetID, HardenedPath: btc.AccountPath("regtest"),
			MPC: &gateway.MPCSignerFile{Address: s.mpc.CallerA, CertFile: crt, KeyFile: key, ServerPin: s.mpc.CertA.Pin}}},
		Chains: map[string]gateway.ChainFile{s.chain: {Family: "btc", WithdrawalsPerHour: 100000, SweepsPerHour: sweepsPerHour, CancelsPerHour: 1000, ToColdPerHour: 1000, ConsolidationsPerHour: consolidations,
			BTC: &gateway.BTCFile{Network: "regtest", AccountXpub: s.xpub, ColdAddresses: map[string]string{"omnibus/native": s.coldAddr}, MaxTxFeeSats: s.zoneMaxTx(o), MaxFeeRate: s.zoneFeeRate(o), MaxInputs: 20,
				MaxBatchOutputs: zoneBatchOutputs(o), MaxBatchValueSats: zoneBatchValue(o),
				HotShards: map[string]gateway.HotShardFile{s.part: {Address: s.hotAddr, Path: []uint32{1, 0}}}},
			Assets: map[string]gateway.AssetFile{"BTC": asset}}},
	}
	s.feeCapsZone(&gf, o)
	if o.console { // VW2: the zone verifies write-off approvals by alice and bob
		if gf.Operators == nil {
			gf.Operators = &gateway.OperatorsFile{Keys: map[string]gateway.OperatorFile{}, MinOperators: 2}
		}
		s.woKeys = map[string]ed25519.PrivateKey{}
		for _, who := range []string{"alice", "bob"} {
			pub, priv, _ := ed25519.GenerateKey(rand.Reader)
			s.woKeys[who] = priv
			gf.Operators.Keys["wo-"+who] = gateway.OperatorFile{PublicKey: hex.EncodeToString(pub), Identity: who}
		}
		gf.ChangeOrg = "e2e-org"
		s.verdictKey(t)
		gf.WriteoffVerdictKey = &gateway.VerdictKeyFile{Kid: "e2e-zone-1", PrivateKeyFile: s.verdictKeyPath}
	}
	if o.chainCheck { // each party's config names that party's own node (VB4a); the decider checks first claims against it (VB4b)
		s.gwNode, s.cosNode = s.startPartyNode("bitcoind-gateway"), s.startPartyNode("bitcoind-cosigner-b")
		gf.BTCChainCheck = s.gwNode.chainCheckFile()
		gf.BTCChainCheck.LagGrace = o.gwLagGrace
		if o.gwChainCheck != "" {
			gf.BTCChainCheck.Mode = o.gwChainCheck
		}
		s.gwMetrics = filepath.Join(s.dir, "gateway-mpc.prom")
		port := strconv.Itoa(freePort(t))
		s.cosMetrics = "http://127.0.0.1:" + port + "/metrics"
		s.mpc.CosignerArgs = []string{"-metrics-listen", "127.0.0.1:" + port}
	}
	s.gwFile = gf
	s.gwPath = filepath.Join(s.dir, "gateway.json")
	writeJSONFile(t, s.gwPath, gf)
	cf := gf
	cf.Signers = nil
	if o.chainCheck {
		cf.BTCChainCheck = s.cosNode.chainCheckFile()
	}
	cosPath := filepath.Join(s.dir, "cosigner.json")
	s.cosPath = cosPath
	writeJSONFile(t, cosPath, cf)
	_, s.gwGuard = gatewaytest.NewGuardDB(t)
	_, cosGuard := gatewaytest.NewGuardDB(t)
	s.cosGuard = cosGuard
	s.mpc.StartCosigner(cosPath, cosGuard, s.gwGuard)
}

// zoneBatchOutputs is the zone's own ceiling on the payments of a batch (0: the zone signs no batches); zoneBatchValue its ceiling on their total.
func zoneBatchOutputs(o opts) int {
	b := o.batching
	switch {
	case b == nil:
		return 0
	case b.zoneOutputs > 0:
		return b.zoneOutputs
	}
	return 2 * b.outputs
}

func zoneBatchValue(o opts) uint64 {
	if o.batching == nil {
		return 0
	}
	return 10_000_000_000 // above the zone's per-transaction cap of 10 BTC, below its daily cap
}

// zoneFeeRate is the signing zone's max_fee_rate. The zone judges the first send of a withdrawal against its own caps, so the core's reserve must
// cover them: the two have the same caps, as a deployment keeps them (opts.zoneFeeRate makes the zone's higher, to show a core that reserves too little
// is refused).
func (s *system) zoneFeeRate(o opts) uint64 {
	if o.zoneFeeRate > 0 {
		return o.zoneFeeRate
	}
	return s.cf.Chain.BTC.MaxFeeRate
}

// zoneMaxTx is the zone's max_tx_fee_sats: the core's, or enough for the largest transaction at a higher zone rate.
func (s *system) zoneMaxTx(o opts) uint64 {
	if o.zoneFeeRate > 0 {
		return 300_000 // 20 inputs at 200 sat/vB is 289,000
	}
	return s.cf.Chain.BTC.MaxTxFeeSats
}

// setConsolidation turns consolidation on in the business config: the shard is merged when it holds more than above available outputs, at a fee rate of at
// most rate sat/vB (default 50, the whole range these systems allow, since the node's own estimate depends on what ran before). 0 turns it off. The caller
// writes the config and restarts what must read it.
func (s *system) setConsolidation(above int, rate uint64) {
	if rate == 0 {
		rate = 50
	}
	if above == 0 {
		rate = 0
	}
	s.cf.Chain.BTC.ConsolidateAbove, s.cf.Chain.BTC.ConsolidateMaxFeeRate = above, rate
}

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	b, _ := json.MarshalIndent(v, "", " ")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// startGateway lets role qv_gateway log in (it may only read and update sign_jobs) and starts qv-gateway.
func (s *system) startGateway() {
	url := os.Getenv("DATABASE_URL")
	c, err := pgx.Connect(s.ctx, url)
	if err != nil {
		s.t.Fatal(err)
	}
	if _, err := c.Exec(s.ctx, `ALTER ROLE qv_gateway LOGIN`); err != nil {
		s.t.Fatal(err)
	}
	c.Close(s.ctx)
	s.t.Cleanup(func() {
		if c, err := pgx.Connect(context.Background(), url); err == nil {
			c.Exec(context.Background(), `ALTER ROLE qv_gateway NOLOGIN`)
			c.Close(context.Background())
		}
	})
	jobs := dbtest.GatewayJobsDSN(s.bizDSN)
	args := []string{"-config", s.gwPath, "-jobs-dsn", jobs, "-guard-dsn", s.gwGuard, "-interval", "200ms", "-lease", s.lease, "-worker-id", "gw-" + uuid.NewString()[:6]}
	if s.gwMetrics != "" {
		args = append(args, "-mpc-metrics-file", s.gwMetrics)
	}
	s.gateway = s.spawn("qv-gateway", args...)
	p := s.gateway
	s.waitFor(30*time.Second, "gateway started", func() bool { return fileContains(p.log, "gateway") })
}

type wd struct {
	ID, Status, Reason, Tx string
	Code                   int
	Raw                    map[string]any
}

func (s *system) withdraw(actor, key, customer, to string, amount int64) wd {
	s.t.Helper()
	key += "~" + s.tag
	code, out := s.call2("POST", "/v2/withdrawals", map[string]string{"X-Actor": actor, "Idempotency-Key": key},
		map[string]any{"customer": customer, "asset": "BTC", "to": to, "amount": fmt.Sprint(amount)})
	w := wd{Code: code, Raw: out}
	if code == 200 || code == 201 {
		w.ID, _ = out["id"].(string)
		w.Status, _ = out["status"].(string)
	}
	return w
}

func (s *system) call2(method, path string, hdr map[string]string, body any) (int, map[string]any) {
	s.t.Helper()
	return s.callWith(method, path, hdr, body)
}

func (s *system) getWd(id string) wd {
	s.t.Helper()
	code, out := s.call("GET", "/v2/withdrawals/"+id, nil)
	if code != 200 {
		s.t.Fatalf("get withdrawal: %d %v", code, out)
	}
	w := wd{ID: id, Code: code, Raw: out}
	w.Status, _ = out["status"].(string)
	w.Reason, _ = out["failure_reason"].(string)
	w.Tx, _ = out["tx_hash"].(string)
	return w
}

func (s *system) waitWd(id, status string, timeout time.Duration) wd {
	s.t.Helper()
	var w wd
	s.waitFor(timeout, fmt.Sprintf("withdrawal %s = %s", id, status), func() bool {
		w = s.getWd(id)
		if w.Status == "failed" && status != "failed" {
			s.t.Fatalf("withdrawal %s failed: %s", id, w.Reason)
		}
		return w.Status == status
	})
	return w
}

// fundHot sends sats from the node's wallet to the hot address, mines to safe depth and waits until the scan has recorded it as an output and
// booked it as operator funding.
func (s *system) fundHot(sats int64) {
	s.t.Helper()
	before := s.count(`SELECT count(*) FROM btc_utxos WHERE chain=$1 AND NOT deposit AND NOT cold`, s.chain)
	s.node.pay(map[string]string{s.hotAddr: btcAmount(sats)})
	s.node.mine(6, "")
	s.waitFor(60*time.Second, "the hot funding is recorded", func() bool {
		return s.count(`SELECT count(*) FROM btc_utxos WHERE chain=$1 AND NOT deposit AND NOT cold`, s.chain) > before
	})
}

func btcAmount(sats int64) string { return fmt.Sprintf("%d.%08d", sats/1e8, sats%1e8) }

// deposit credits a customer: a payment to its deposit address, mined to the deposit depth.
func (s *system) deposit(customer string, sats int64) {
	s.t.Helper()
	addr := s.newCustomer(customer)
	s.node.pay(map[string]string{addr: btcAmount(sats)})
	s.node.mine(6, "")
	s.waitAvailable(customer, sats, 60*time.Second)
}

func (s *system) utxoCount(status string) int {
	return s.count(`SELECT count(*) FROM btc_utxos WHERE chain=$1 AND NOT deposit AND NOT cold AND status=$2`, s.chain, status)
}

func (s *system) utxoValue(status string) int64 {
	var v int64
	if err := s.pool.QueryRow(s.ctx, `SELECT COALESCE(SUM(value),0) FROM btc_utxos WHERE chain=$1 AND NOT deposit AND NOT cold AND status=$2`, s.chain, status).Scan(&v); err != nil {
		s.t.Fatal(err)
	}
	return v
}

// received is what the address has received on chain in blocks (at least minConf confirmations), in satoshis.
func (s *system) received(addr string, minConf int) int64 {
	s.t.Helper()
	var v json.Number
	if err := s.node.w.Call(s.ctx, &v, "getreceivedbyaddress", addr, minConf); err != nil {
		s.t.Fatal(err)
	}
	n, err := btc.Sats(v.String())
	if err != nil {
		s.t.Fatal(err)
	}
	return n.Int64()
}

func (s *system) ledgerOK() {
	s.t.Helper()
	if err := ledger.CheckInvariants(s.ctx, s.pool); err != nil {
		s.t.Fatal(err)
	}
}

func (s *system) posted(acct string) *big.Int {
	s.t.Helper()
	var v string
	if err := s.pool.QueryRow(s.ctx, `SELECT posted::text FROM ledger_accounts WHERE id=$1`, acct).Scan(&v); err != nil {
		s.t.Fatal(err)
	}
	n, _ := new(big.Int).SetString(v, 10)
	return n
}

func (s *system) hotPosted() *big.Int { return s.posted(custody.HotAccount(s.part)) }

var _ = bytes.NewReader
