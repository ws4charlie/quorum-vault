// Package btce2e is the end-to-end suite of the Bitcoin cell: a real bitcoind in regtest (docker compose profile btc), the real
// two-party mpc-party (A and B, SoftHSM sealing), Temporal, Postgres, and the real qv-core and qv-worker processes. Jobs are named
// e2e-btc-<group>. See the Makefile target test-e2e-btc-deposits.
package btce2e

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
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.temporal.io/sdk/client"

	"github.com/ws4charlie/quorum-vault/e2e/idp"
	"github.com/ws4charlie/quorum-vault/e2e/mpcstack"
	"github.com/ws4charlie/quorum-vault/e2e/phasetime"
	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/hsm"
	"github.com/ws4charlie/quorum-vault/internal/mpcsigner"
	"github.com/ws4charlie/quorum-vault/internal/pki/pkitest"
	"github.com/ws4charlie/quorum-vault/internal/workflow"
)

// bitcoind runs with cookie authentication: it writes a fresh user and password into its data directory every time it starts. The tests read the
// cookie from the container (docker compose exec, in the compose project of this lane), or from the file QV_BTC_COOKIE_FILE names.
var (
	credsMu    sync.Mutex
	credsCache *[2]string
)

// readCookie reads the cookie of bitcoind now.
func readCookie() (user, pass string, err error) {
	var b []byte
	if f := os.Getenv("QV_BTC_COOKIE_FILE"); f != "" {
		b, err = os.ReadFile(f)
	} else {
		cmd := exec.Command("docker", "compose", "--profile", "btc", "exec", "-T", "bitcoind", "cat", "/home/bitcoin/.bitcoin/regtest/.cookie")
		cmd.Dir = filepath.Join("..", "..")
		b, err = cmd.Output()
	}
	if err != nil {
		return "", "", err
	}
	u, p, ok := strings.Cut(strings.TrimSpace(string(b)), ":")
	if !ok {
		return "", "", fmt.Errorf("no user:password in the cookie")
	}
	return u, p, nil
}

// rpcCreds returns the current RPC user and password of bitcoind. The answer is cached until forgetRPCCreds (bitcoind was restarted).
func rpcCreds(t testing.TB) (user, pass string) {
	t.Helper()
	credsMu.Lock()
	defer credsMu.Unlock()
	if credsCache == nil {
		u, p, err := readCookie()
		if err != nil {
			t.Fatalf("bitcoind cookie: %v (make btc-up)", err)
		}
		credsCache = &[2]string{u, p}
	}
	return credsCache[0], credsCache[1]
}

// forgetRPCCreds drops the cached cookie: the next rpcCreds reads the one of the restarted bitcoind.
func forgetRPCCreds() {
	credsMu.Lock()
	credsCache = nil
	credsMu.Unlock()
}

func newRPCWith(rawurl, user, pass string) *btc.RPC { return btc.NewRPC(rawurl, user, pass) }

// newRPC is a client of bitcoind (or of one of its wallets, by the path in rawurl) with the current cookie.
func newRPC(t testing.TB, rawurl string) *btc.RPC {
	t.Helper()
	u, p := rpcCreds(t)
	return btc.NewRPC(rawurl, u, p)
}

var (
	binDir   string
	buildErr error
	mpcBin   mpcstack.Binaries
)

func TestMain(m *testing.M) {
	mpcstack.ReaperMain() // in the reaper process: waits for this binary to die, kills the children, never returns
	if err := idp.Init(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	stopReaper := func() {}
	code := 0
	if os.Getenv("QV_REQUIRE_BTC") == "1" {
		dir, err := os.MkdirTemp("", "qv-e2e-btc-bin-")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		binDir = dir
		built := time.Now()
		if stop, err := mpcstack.StartReaper(); err != nil {
			fmt.Fprintln(os.Stderr, "warning:", err) // the tests run, but a killed binary would leave its children
		} else {
			stopReaper = stop
		}
		if mpcBin, err = mpcstack.Build(dir); err != nil {
			buildErr = err
		}
		for _, b := range []string{"qv-worker", "qv-core", "qv-gateway", "qv-cold", "qv-btc-xpub", "qv-fee-caps", "qv-approvers", "qv-keysets", "qv-rekey"} {
			if buildErr != nil {
				break
			}
			tags := ""
			if b == "qv-worker" { // only a worker built with -tags devauth has the crash-test failpoints (QV_FAILPOINT)
				tags = "devauth"
			}
			if err := mpcstack.GoBuild(".", filepath.Join(dir, b), "github.com/ws4charlie/quorum-vault/cmd/"+b, tags); err != nil {
				buildErr = err
			}
		}
		fmt.Printf("qv-timing-main package=e2e/btc build=%.1f\n", time.Since(built).Seconds()) // compiling the binaries the tests start
	}
	code = m.Run()
	stopReaper()
	if binDir != "" {
		os.RemoveAll(binDir)
	}
	os.Exit(code)
}

// requireBTC is the one place a Bitcoin e2e test may skip: when the suite was not asked to run (QV_REQUIRE_BTC unset). Every CI job and make target sets it,
// and then a missing service fails the test instead.
func requireBTC(t *testing.T) {
	t.Helper()
	if os.Getenv("QV_REQUIRE_BTC") != "1" {
		t.Skip("QV_REQUIRE_BTC != 1 (`make btc-up infra-up softhsm mpc-build test-e2e-btc-deposits`)")
	}
	if buildErr != nil {
		t.Fatal(buildErr)
	}
}

func nodeURL() string {
	if v := os.Getenv("QV_BTC_RPC"); v != "" {
		return v
	}
	return "http://127.0.0.1:18443"
}

// node is bitcoind with a wallet of its own for the test: it pays. It does not mine for itself: the node has one faucet wallet that holds the block
// rewards, and each test wallet is funded from it by an ordinary payment, so no test spends the (halving) reward on 101 blocks of its own.
type node struct {
	t          *testing.T
	root       *btc.RPC
	w          *btc.RPC
	miner      string // where the blocks a test mines for confirmations are paid: an address of the faucet wallet, never of the test's wallet
	walletName string
}

const (
	faucetWallet   = "faucet"
	faucetBTC      = 5   // what a test wallet is funded with, in BTC
	faucetLowBTC   = 500 // below this the faucet mines again
	faucetTopUpBlk = 250 // blocks mined to the faucet while the reward is high
)

// faucet returns the node's faucet wallet, creating and funding it if it is not there: idempotent across tests and across test binaries (it is loaded if
// it exists). It is funded once by mining about 250 blocks to it while the reward is high, so it holds thousands of BTC, and again only if it runs short.
func faucet(t *testing.T) (*btc.RPC, string) {
	t.Helper()
	ctx := context.Background()
	root := newRPC(t, nodeURL())
	var loaded []string
	if err := root.Call(ctx, &loaded, "listwallets"); err != nil {
		t.Fatal(err)
	}
	have := false
	for _, w := range loaded {
		have = have || w == faucetWallet
	}
	if !have {
		if err := root.Call(ctx, nil, "loadwallet", faucetWallet); err != nil {
			if err := root.Call(ctx, nil, "createwallet", faucetWallet); err != nil {
				t.Fatalf("the faucet wallet: %v", err)
			}
		}
	}
	f := newRPC(t, nodeURL()+"/wallet/"+faucetWallet)
	var bal float64
	if err := f.Call(ctx, &bal, "getbalance"); err != nil {
		t.Fatal(err)
	}
	if bal < faucetLowBTC {
		var addr string
		if err := f.Call(ctx, &addr, "getnewaddress"); err != nil {
			t.Fatal(err)
		}
		var hashes []string
		if err := root.Call(ctx, &hashes, "generatetoaddress", faucetTopUpBlk, addr); err != nil {
			t.Fatal(err)
		}
		if err := f.Call(ctx, &bal, "getbalance"); err != nil {
			t.Fatal(err)
		}
		if bal < 10*faucetBTC {
			t.Fatalf("the faucet holds %v BTC after %d more blocks: the regtest block reward is spent (a node that mined for years); recreate the node once", bal, faucetTopUpBlk)
		}
	}
	var miner string
	if err := f.Call(ctx, &miner, "getnewaddress", "miner"); err != nil {
		t.Fatal(err)
	}
	return f, miner
}

func newNode(t *testing.T) *node {
	t.Helper()
	ctx := context.Background()
	n := &node{t: t, root: newRPC(t, nodeURL())}
	var info struct{ Chain string }
	if err := n.root.Call(ctx, &info, "getblockchaininfo"); err != nil {
		t.Fatalf("bitcoind: %v (make btc-up)", err)
	}
	if info.Chain != "regtest" {
		t.Fatalf("refusing to run on bitcoind chain %q", info.Chain)
	}
	f, miner := faucet(t)
	name := "e2e-" + uuid.NewString()[:8]
	if err := n.root.Call(ctx, nil, "createwallet", name); err != nil {
		t.Fatal(err)
	}
	n.walletName = name
	n.w = newRPC(t, nodeURL()+"/wallet/"+name)
	var addr string
	if err := n.w.Call(ctx, &addr, "getnewaddress"); err != nil {
		t.Fatal(err)
	}
	var txid string
	if err := f.Call(ctx, &txid, "sendtoaddress", addr, faucetBTC); err != nil {
		t.Fatalf("the faucet cannot fund the test wallet: %v", err)
	}
	n.miner = miner
	n.mine(1, "") // the payment is confirmed: no block is mined for maturity
	return n
}

func (n *node) height() int64 {
	var h int64
	if err := n.root.Call(context.Background(), &h, "getblockcount"); err != nil {
		n.t.Fatal(err)
	}
	return h
}

// mine mines count blocks to addr (the wallet's own when empty) and returns their hashes.
func (n *node) mine(count int, addr string) []string {
	n.t.Helper()
	if addr == "" {
		addr = n.miner
	}
	var hashes []string
	if err := n.root.Call(context.Background(), &hashes, "generatetoaddress", count, addr); err != nil {
		n.t.Fatal(err)
	}
	return hashes
}

// pay sends amount BTC (a decimal string) to each address in one transaction and returns its txid.
func (n *node) pay(outs map[string]string) string {
	n.t.Helper()
	var txid string
	if err := n.w.Call(context.Background(), &txid, "sendmany", "", outs); err != nil {
		n.t.Fatal(err)
	}
	return txid
}

// fresh is a new address of the wallet. After a block was invalidated, mine to a fresh address: blocks to the same address at the same
// second would be the very block that was just invalidated, and the node refuses it.
func (n *node) fresh() string {
	n.t.Helper()
	var a string
	if err := n.w.Call(context.Background(), &a, "getnewaddress"); err != nil {
		n.t.Fatal(err)
	}
	return a
}

// coinbaseTo is the amount, in satoshis, that the coinbase of the block at height pays to addr.
func (n *node) coinbaseTo(height int64, addr string) int64 {
	n.t.Helper()
	blk, err := newRPC(n.t, nodeURL()).GetBlock(context.Background(), n.blockHash(height))
	if err != nil {
		n.t.Fatal(err)
	}
	for _, o := range blk.Tx[0].Vout {
		if o.ScriptPubKey.Address == addr {
			v, err := btc.Sats(o.Value.String())
			if err != nil {
				n.t.Fatal(err)
			}
			return v.Int64()
		}
	}
	n.t.Fatalf("the coinbase of block %d does not pay %s", height, addr)
	return 0
}

func (n *node) blockHash(height int64) string {
	var h string
	if err := n.root.Call(context.Background(), &h, "getblockhash", height); err != nil {
		n.t.Fatal(err)
	}
	return h
}

func (n *node) invalidate(hash string) {
	n.t.Helper()
	if err := n.root.Call(context.Background(), nil, "invalidateblock", hash); err != nil {
		n.t.Fatal(err)
	}
}

type proc struct {
	name string
	cmd  *exec.Cmd
	log  string
	done chan struct{}
	mu   sync.Mutex
	err  error
}

func (p *proc) stop() {
	select {
	case <-p.done:
		return
	default:
	}
	_ = p.cmd.Process.Signal(os.Interrupt)
	select {
	case <-p.done:
	case <-time.After(10 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.done
	}
}

type system struct {
	t           *testing.T
	ctx         context.Context
	dir         string
	pool        *pgxpool.Pool
	bizDSN      string
	mpc         *mpcstack.Stack
	node        *node
	xpub        string
	chain       string
	queue       string
	cfgPath     string
	cf          custody.File
	apiURL      string
	coreMetrics string // the core's metrics (plain http, loopback)
	worker      *proc
	core        *proc
	start       int64 // the height the scan starts from
	tm          *phasetime.Timer

	// withdrawals (opts.withdraw)
	acct     *btc.Account
	part     string // the hot partition
	hotAddr  string // its address, [1,0]
	approv   map[string]ed25519.PrivateKey
	keyPath  string
	gateway  *proc
	gwPath   string
	gwFile   gateway.File
	coldAddr string
	kit      *coldKit
	gwGuard  string
	cosGuard string // party B's cosigner's guard database (withdraw)
	cosPath  string // party B's cosigner's zone config (withdraw)
	// opts.chainCheck: each zone party's own regtest node (VB4a), and where each process writes its chain check metrics (VB4b): the gateway's textfile
	// (-mpc-metrics-file; the series are in its -chaincheck.prom sibling) and the cosigner's loopback /metrics
	gwNode, cosNode       partyNode
	gwMetrics, cosMetrics string
	ops                   map[string]ed25519.PrivateKey
	woKeys                map[string]ed25519.PrivateKey // opts.console: the zone operators alice and bob (VW2)
	// opts.console: the zone's write-off verdict key (VW1-fix2a), generated per test into its temp dir (never in the repo); the gateway signs with it
	verdictKeyPath, verdictPub string
	tc                         client.Client
	tag                        string

	workerFailpoint string
	lease           string
	coreEnv         []string // extra environment of qv-core (opts.console)
}

type opts struct {
	// noEstimate puts a proxy between the core and bitcoind that answers estimatesmartfee as a node without data does, for tests that assume the
	// fallback fee rate whatever ran on the node before.
	noEstimate bool
	// proxy puts a feeProxy between the system and bitcoind (it also answers estimatesmartfee as a node without data, like noEstimate): the test
	// makes the node refuse transactions below a minimum fee, or for another reason, whenever it likes.
	proxy      *feeProxy
	minDeposit string // default 1000 sats
	conf       uint64 // default 6
	// withdraw starts the whole withdrawal path: the signing gateway and party B's cosigner, one hot shard, approvers and the automated key.
	withdraw bool
	// anchorMode builds withdrawals under the zone's anchor rule (chain.btc.anchor_mode).
	anchorMode bool
	// chainCheck (with withdraw) starts each zone party's own regtest node (compose bitcoind-gateway and bitcoind-cosigner-b, following bitcoind over P2P) and
	// puts the zone chain check in mode observe against it into that party's config (VB4a, zonecheck_test.go).
	chainCheck bool
	// gwChainCheck is the gateway's btc_chain_check mode with chainCheck (default observe; the cosigner stays in observe).
	gwChainCheck string
	// gwLagGrace is the gateway's btc_chain_check lag_grace with chainCheck ("": the default).
	gwLagGrace string
	// console turns the core's console on (org e2e-org), which change requests need (the write-off of an output resolved spent is one). With withdraw it
	// also makes alice and bob Ed25519 zone operators (change_org e2e-org), so the gateway verifies write-off approvals (VW2). The core's Reconcile timer
	// is on but at 1h (write-off requests need it on); a test that needs its ticks restarts the core with reconcileTimer("2s") for that stretch only:
	// a timer run and the test's own GET /v2/reconcile would collide in bitcoind (one scantxoutset at a time). min_gap stays 5m.
	console bool
	// parked (with console) turns on the core's parked_resolution (PC1: POST /v2/parked/..., the ParkedResolve workflow).
	parked bool
	// failpoint arms the first worker ("withdrawal.after_build", ...): it exits there, and the test restarts it without.
	failpoint string
	// maxFeeRate is the builder's fee rate ceiling in sat/vB (default 50, withdrawals only): the fee cap of a transaction is that times its size (a valid
	// config keeps max_tx_fee_sats at or above the ceiling for the largest transaction, so the rate is what binds). zoneFeeRate is the signing zone's
	// (default: the builder's).
	maxFeeRate, zoneFeeRate uint64
	// fallbackRate is the builder's fee rate in sat/vB when the node has no estimate (default 5); stuckAfter how long a broadcast transaction may wait
	// before it is bumped (default 10m, so a test that does not bump never does); lease how long the gateway keeps a claimed job (default 30s).
	fallbackRate uint64
	stuckAfter   string
	lease        string
	// maxReplacements is how many fee-bumped replacements a stuck send gets before RBF is exhausted (default 5); cpfpAfter how long after that a CPFP child
	// takes over (default: no CPFP).
	maxReplacements int
	cpfpAfter       string
	// sweep turns the sweep planner on (it needs withdraw: the gateway signs sweeps). By default the rule's floor is so high that nothing is ever
	// swept, so tests of other things keep their outputs where they are. minSweep is the floor in satoshis, sweepK the fee multiple, maxInputs the
	// input cap of a transaction, spendConf the spend depth (default 2).
	sweep     bool
	minSweep  string
	sweepK    int
	maxInputs int
	spendConf uint64
	// sweepMaxRate and sweepUrgent are the sweep fee ceiling (sat/vB) and the amount (sats) from which a sweep ignores it; gwSweepsPerHour the gateway's
	// limit (default: no practical limit); retryAfter how long the planner leaves an address after a failed sweep.
	sweepMaxRate    uint64
	sweepUrgent     uint64
	gwSweepsPerHour int
	retryAfter      string
	// coldHigh, coldLow and coldTarget (satoshis) turn the hot-to-cold planner on for the hot shard; toColdCap is the gateway's daily cap for moves
	// (default: far above any test).
	coldHigh, coldLow, coldTarget string
	toColdCap                     string
	// refill puts the cold key in the qv-cold token (a separate process; only files cross) and uses its address as the pool's cold address; refillTTL is how
	// long a request may wait for its signed file; refillPoll how often the workflow looks.
	refill     bool
	refillTTL  string
	refillPoll string
	// refillStuck is when a broadcast refill that has not confirmed raises its ALERT (default 10m).
	refillStuck string
	// gwDest, when set, is the only list of destinations the gateway lets withdrawals pay (otherwise any).
	gwDest []string
	// consolidateAbove turns consolidation on for the hot shard (it must exceed maxInputs); consolidateMaxRate is its fee ceiling in sat/vB (default 50);
	// gwConsolidations is the gateway's limit per hour (0: no practical limit, -1: none allowed).
	consolidateAbove   int
	consolidateMaxRate uint64
	gwConsolidations   int
	// batching turns batching on for the hot shard (it needs withdraw).
	batching *batchingOpts
	// feeCaps turns on signed fee-cap changes in the core's and the zone's config (feecaps_harness_test.go; it needs withdraw).
	feeCaps *feeCapsOpts
}

// batchingOpts are the batching settings of a test: the core's max_outputs, max_wait ("10m", "0s" for none) and max_in_flight, and the signing zone's own
// ceiling on the payments of a batch (default: twice max_outputs).
type batchingOpts struct {
	outputs     int
	wait        string
	inFlight    int
	zoneOutputs int
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func (s *system) spawn(name string, args ...string) *proc { return s.spawnEnv(name, nil, args...) }

func (s *system) spawnEnv(name string, env []string, args ...string) *proc {
	s.t.Helper()
	logPath := filepath.Join(s.dir, fmt.Sprintf("%s-%d.log", name, time.Now().UnixNano()))
	lf, err := os.Create(logPath)
	if err != nil {
		s.t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(binDir, name), dbtest.RoleArgs(s.t, name, args)...)
	cmd.Env = append(append(append(os.Environ(), "SOFTHSM2_CONF="+hsm.SoftHSMConf()), pkitest.EnvFor(name)...), env...)
	cmd.Stdout, cmd.Stderr = lf, lf
	mpcstack.Guard(cmd)
	if err := cmd.Start(); err != nil {
		s.t.Fatalf("start %s: %v", name, err)
	}
	p := &proc{name: name, cmd: cmd, log: logPath, done: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		lf.Close()
		close(p.done)
	}()
	s.t.Cleanup(func() {
		p.stop()
		if s.t.Failed() {
			b, _ := os.ReadFile(p.log)
			if len(b) > 6000 {
				b = b[len(b)-6000:]
			}
			s.t.Logf("---- %s log tail ----\n%s", name, b)
		}
	})
	return p
}

func fileContains(path, sub string) bool {
	b, _ := os.ReadFile(path)
	return strings.Contains(string(b), sub)
}

// scale stretches every condition wait on a slow runner (QV_E2E_TIMEOUT_SCALE, as in the EVM suite).
func scale(d time.Duration) time.Duration {
	if v, err := strconv.Atoi(os.Getenv("QV_E2E_TIMEOUT_SCALE")); err == nil && v > 1 {
		return d * time.Duration(v)
	}
	return d
}

func (s *system) waitFor(timeout time.Duration, what string, f func() bool) {
	s.t.Helper()
	start := time.Now()
	dl := start.Add(scale(timeout))
	for {
		if f() {
			s.tm.Wait(what, time.Since(start))
			return
		}
		if time.Now().After(dl) {
			s.t.Fatalf("timed out after %s waiting for %s", timeout, what)
		}
		time.Sleep(150 * time.Millisecond)
	}
}

// holds checks that cond stays true for d.
func (s *system) holds(d time.Duration, what string, cond func() bool) {
	s.t.Helper()
	dl := time.Now().Add(d)
	for time.Now().Before(dl) {
		if !cond() {
			s.t.Fatalf("did not hold: %s", what)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// accountXpub asks party A for the account node m/84'/coin'/0' and builds the xpub the core is configured with. It is the helper the
// qv-btc-xpub command uses, so the suite runs on the command's own path.
func accountXpub(t *testing.T, mpc *mpcstack.Stack, network string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	x, err := mpcsigner.AccountXpub(ctx, mpc.Client, mpc.KeysetID, network)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func newMPC(t *testing.T, dir string) *mpcstack.Stack {
	t.Helper()
	m := mpcstack.New(t, filepath.Join(dir, "mpc"), mpcBin, mpcstack.Opts{})
	m.DKG()
	return m
}

func newSystem(t *testing.T, o opts) *system {
	t.Helper()
	requireBTC(t)
	if o.minDeposit == "" {
		o.minDeposit = "1000"
	}
	tm := phasetime.Start(t, "btc")
	s := &system{t: t, ctx: context.Background(), dir: t.TempDir(), chain: "btc-" + uuid.NewString()[:8], queue: "qv-e2e-btc-" + uuid.NewString()[:8], tm: tm}
	// The two parties take about a second to boot: they start first and are waited for after the node and the database are set up.
	s.mpc = mpcstack.Start(t, filepath.Join(s.dir, "mpc"), mpcBin, mpcstack.Opts{})
	tm.Phase("mpc-start")
	s.node = newNode(t)
	tm.Phase("chain")
	s.pool = dbtest.New(t)
	s.bizDSN = dbtest.DSN(s.pool)
	tm.Phase("db")
	s.mpc.WaitReady(60 * time.Second)
	tm.Phase("mpc-wait")
	s.mpc.DKG()
	tm.Phase("dkg")
	s.xpub = accountXpub(t, s.mpc, "regtest")
	tm.Phase("xpub")
	s.start = s.node.height() + 1
	cookieUser, cookiePass := rpcCreds(t)
	rpcURL := nodeURL()
	if o.noEstimate {
		rpcURL = noEstimateProxy(t)
	}
	if o.proxy != nil {
		rpcURL = o.proxy.url
	}
	s.cf = custody.File{
		Entity: "qv-us",
		Chain: custody.ChainFile{Family: "btc", Name: s.chain,
			BTC:    &custody.BTCFile{Network: "regtest", RPCURL: rpcURL, RPCUser: cookieUser, RPCPassword: cookiePass, Confirmations: o.conf, AccountXpub: s.xpub},
			Assets: map[string]custody.AssetFile{"BTC": {Decimals: 8, MinDeposit: o.minDeposit}}},
		Withdrawal: custody.WithdrawalFile{ApprovalWindow: "10m", ApprovalTimeout: "20s", ActivityTimeout: "5s"},
		Scan:       custody.ScanFile{Interval: "300ms", StartHeight: uint64(s.start)},
	}
	s.cfgPath = filepath.Join(s.dir, "custody.json")
	s.tag = uuid.NewString()[:8]
	s.cf.Sweep = custody.SweepFile{MinSweepWei: "100000000000", PlanInterval: "500ms"} // 1000 BTC: nothing is swept
	if o.sweep {
		s.cf.Sweep.MinSweepWei, s.cf.Sweep.K = "0", o.sweepK
		if o.minSweep != "" {
			s.cf.Sweep.MinSweepWei = o.minSweep
		}
	}
	if o.retryAfter != "" {
		s.cf.Sweep.RetryAfter = o.retryAfter
	}
	if o.console {
		s.cf.Reconcile.Interval, s.cf.Reconcile.BooksChain.MinGap = "1h", "5m"
		s.cf.WriteoffVerdictKeys = []custody.VerdictKeyFile{{Kid: "e2e-zone-1", PublicKey: s.verdictKey(t)}}
		s.cf.ParkedResolution = o.parked
	}
	s.cf.Chain.BTC.SweepMaxFeeRate, s.cf.Chain.BTC.SweepUrgentValue = o.sweepMaxRate, o.sweepUrgent
	if o.maxInputs > 0 {
		s.cf.Chain.BTC.MaxInputs = o.maxInputs
	}
	if o.withdraw {
		s.setupWithdrawals(o)
	}
	if o.spendConf > 0 {
		s.cf.Chain.BTC.SpendConfirmations = o.spendConf
	}
	s.writeConfig(s.cf)
	tm.Phase("configs") // includes the keys, gateway config and cosigner of a withdrawal test

	addr := os.Getenv("QV_TEMPORAL_ADDR")
	if addr == "" {
		addr = "127.0.0.1:7233"
	}
	rctx, cancel := context.WithTimeout(s.ctx, 60*time.Second)
	defer cancel()
	if err := workflow.RegisterNamespace(rctx, addr, "default", client.ConnectionOptions{TLS: pkitest.AdminTLS("temporal", "temporal")}); err != nil {
		t.Fatal(err)
	}
	tc, err := client.DialContext(s.ctx, client.Options{HostPort: addr, Namespace: "default", ConnectionOptions: client.ConnectionOptions{TLS: pkitest.AdminTLS("temporal", "temporal")}})
	if err != nil {
		t.Fatal(err)
	}
	s.tc = tc
	t.Cleanup(tc.Close)
	t.Cleanup(func() { // the workflows outlive their worker: end them with the test
		ids := []string{workflow.ScanID(s.chain), workflow.ReconcilerID(s.chain), workflow.PlannerID(s.chain)}
		if rows, err := s.pool.Query(context.Background(), `SELECT id FROM btc_batches`); err == nil {
			for rows.Next() {
				var id string
				if rows.Scan(&id) == nil {
					ids = append(ids, id)
				}
			}
			rows.Close()
		}
		if rows, err := s.pool.Query(context.Background(), `SELECT id FROM sweeps`); err == nil {
			for rows.Next() {
				var id string
				if rows.Scan(&id) == nil {
					ids = append(ids, id)
				}
			}
			rows.Close()
		}
		if rows, err := s.pool.Query(context.Background(), `SELECT id FROM withdrawals`); err == nil {
			for rows.Next() {
				var id string
				if rows.Scan(&id) == nil {
					ids = append(ids, id)
				}
			}
			rows.Close()
		}
		for _, id := range ids {
			_ = tc.TerminateWorkflow(context.Background(), id, "", "test over")
		}
	})
	tm.Phase("temporal")
	if o.withdraw {
		s.startGateway()
	}
	s.workerFailpoint = o.failpoint
	if o.console {
		s.coreEnv = []string{"QV_CONSOLE=1", "QV_CONSOLE_ORG=e2e-org", "QV_CONSOLE_ORIGINS=http://127.0.0.1:9", "QV_APPROVAL_PAGE_ORIGIN=http://127.0.0.1:8",
			"QV_CONSOLE_RECONCILE_INTERVAL=0"}
	}
	s.startWorker()
	s.startCore()
	tm.Phase("spawn")
	tm.Ready(t)
	return s
}

func (s *system) writeConfig(cf custody.File) {
	s.t.Helper()
	b, _ := json.MarshalIndent(cf, "", "  ")
	if err := os.WriteFile(s.cfgPath, b, 0o600); err != nil {
		s.t.Fatal(err)
	}
}

func (s *system) startWorker() {
	args := []string{"-config", s.cfgPath, "-dsn", s.bizDSN, "-task-queue", s.queue}
	if s.keyPath != "" {
		args = append(args, "-auto-approver-key-file", s.keyPath)
	}
	s.worker = s.spawnEnv("qv-worker", []string{"QV_FAILPOINT=" + s.workerFailpoint}, args...)
	p := s.worker
	s.waitFor(30*time.Second, "worker started", func() bool { return fileContains(p.log, "qv-worker started") })
}

func (s *system) restartWorker() {
	s.worker.stop()
	s.workerFailpoint = ""
	s.startWorker()
}

// waitExit waits for a process to die (a failpoint), and restarts nothing.
func (s *system) waitExit(p *proc, what string) {
	s.t.Helper()
	select {
	case <-p.done:
	case <-time.After(scale(90 * time.Second)):
		s.t.Fatalf("%s did not stop", what)
	}
}

func (s *system) startCore() {
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(s.t))
	maddr := fmt.Sprintf("127.0.0.1:%d", freePort(s.t))
	s.core = s.spawnEnv("qv-core", s.coreEnv, append([]string{"-config", s.cfgPath, "-dsn", s.bizDSN, "-addr", addr, "-task-queue", s.queue, "-metrics-listen", maddr}, pkitest.CoreArgs()...)...)
	s.coreMetrics = "http://" + maddr + "/metrics"
	s.apiURL = "https://" + addr
	s.waitFor(30*time.Second, "qv-core listening", func() bool {
		resp, err := pkitest.PeopleClient().Get(s.apiURL + "/v2/reconcile")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return true
	})
}

func (s *system) call(method, path string, body any) (int, map[string]any) {
	return s.callWith(method, path, map[string]string{"X-Actor": "ops"}, body)
}

func (s *system) callWith(method, path string, hdr map[string]string, body any) (int, map[string]any) {
	s.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, s.apiURL+path, rd)
	if err != nil {
		s.t.Fatal(err)
	}
	idp.SetHeaders(req.Header, hdr)
	resp, err := pkitest.PeopleClient().Do(req)
	if err != nil {
		s.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

// newCustomer creates a customer and returns the Bitcoin address of its deposits.
func (s *system) newCustomer(id string) string {
	s.t.Helper()
	if code, out := s.call("POST", "/v2/customers", map[string]any{"id": id}); code != 201 && code != 200 {
		s.t.Fatalf("create customer: %d %v", code, out)
	}
	code, out := s.call("POST", "/v2/customers/"+id+"/deposit-addresses", map[string]any{"chain": s.chain})
	if code != 200 {
		s.t.Fatalf("deposit address: %d %v", code, out)
	}
	return out["address"].(string)
}

func (s *system) available(customer string) *big.Int {
	s.t.Helper()
	code, out := s.call("GET", "/v2/customers/"+customer+"/balances", nil)
	if code != 200 {
		s.t.Fatalf("balances: %d %v", code, out)
	}
	v := new(big.Int)
	for _, b := range out["balances"].([]any) {
		m := b.(map[string]any)
		if m["asset"] == "BTC" {
			v.SetString(m["available"].(string), 10)
		}
	}
	return v
}

func (s *system) waitAvailable(customer string, want int64, timeout time.Duration) {
	s.t.Helper()
	s.waitFor(timeout, fmt.Sprintf("%s available = %d sats", customer, want), func() bool { return s.available(customer).Cmp(big.NewInt(want)) == 0 })
}

func (s *system) count(q string, args ...any) int {
	s.t.Helper()
	var n int
	if err := s.pool.QueryRow(s.ctx, q, args...).Scan(&n); err != nil {
		s.t.Fatal(err)
	}
	return n
}

func (s *system) cursor() int64 {
	var n int64
	if err := s.pool.QueryRow(s.ctx, `SELECT next_height FROM chain_cursors WHERE chain=$1`, s.chain).Scan(&n); err != nil {
		return -1
	}
	return n
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

// verdictKey makes the zone's write-off verdict key once per test (a mock key: a fresh seed in the test's temp dir, mode 0600) and returns its public key in hex.
func (s *system) verdictKey(t *testing.T) string {
	t.Helper()
	if s.verdictPub != "" {
		return s.verdictPub
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.verdictKeyPath = filepath.Join(s.dir, "writeoff-verdict.key")
	if err := os.WriteFile(s.verdictKeyPath, []byte(hex.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.verdictPub = hex.EncodeToString(pub)
	return s.verdictPub
}
