// Package custody_test runs the whole closed loop with real components: a
// fresh Postgres database, Temporal, Redpanda, anvil, SoftHSM, and the
// qv-gateway, qv-relay, qv-worker and qv-core binaries as separate processes
// that the tests kill and restart. Skipped unless QV_REQUIRE_CUSTODY=1.
//
// Prerequisites (see the task doc): Postgres on DATABASE_URL, Temporal on
// 127.0.0.1:7233, Redpanda on 127.0.0.1:19092, anvil (chain id 11155111) on
// QV_ANVIL_RPC (default http://127.0.0.1:18545), SoftHSM set up.
package custody_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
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
	"syscall"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.temporal.io/sdk/client"

	"github.com/ws4charlie/quorum-vault/e2e"
	"github.com/ws4charlie/quorum-vault/e2e/idp"
	"github.com/ws4charlie/quorum-vault/e2e/mpcstack"
	"github.com/ws4charlie/quorum-vault/e2e/phasetime"
	"github.com/ws4charlie/quorum-vault/internal/chain/evm"
	"github.com/ws4charlie/quorum-vault/internal/chain/evm/evmtest"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/hsm"
	"github.com/ws4charlie/quorum-vault/internal/hsm/hsmtest"
	"github.com/ws4charlie/quorum-vault/internal/hsmsigner"
	"github.com/ws4charlie/quorum-vault/internal/pki/pkitest"
	"github.com/ws4charlie/quorum-vault/internal/webauthn"
	"github.com/ws4charlie/quorum-vault/internal/webauthn/webauthntest"
	"github.com/ws4charlie/quorum-vault/internal/workflow"
)

const ether = 1_000_000_000_000_000_000

var (
	binDir   string
	buildErr error
	mpcBin   mpcstack.Binaries
)

// kafkaBrokers is the Redpanda address: QV_KAFKA_BROKERS, default 127.0.0.1:19092 (a parallel local run gives each its own).
func kafkaBrokers() string {
	if v := os.Getenv("QV_KAFKA_BROKERS"); v != "" {
		return v
	}
	return "127.0.0.1:19092"
}

// mpcMode reports whether the hot keys are two-party MPC keys (QV_CUSTODY_SIGNER=mpc) instead of HSM keys (hsm, the default).
func mpcMode() bool { return os.Getenv("QV_CUSTODY_SIGNER") == "mpc" }

// useMPC says whether this system's hot keys are MPC keys: mpcMode, unless the test asks for HSM keys (opts.hsm).
func useMPC(o opts) bool { return mpcMode() && !o.hsm }

// teeMode reports whether the three parties run in the SIMULATED enclave run mode (QV_CUSTODY_TEE=sim, with QV_CUSTODY_SIGNER=mpc): parties built
// with -tags teesim on the attested sealer, one broker each (e2e/mpcstack/tee.go, docs/runbooks/tee-broker.md). Any mpc test runs in it.
func teeMode() bool { return mpcMode() && os.Getenv("QV_CUSTODY_TEE") == "sim" }

func TestMain(m *testing.M) {
	mpcstack.ReaperMain() // in the reaper process: waits for this binary to die, kills the children, never returns
	if err := idp.Init(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	stopReaper := func() {}
	code := 0
	if os.Getenv("QV_REQUIRE_CUSTODY") == "1" {
		dir, err := os.MkdirTemp("", "qv-e2e-bin-")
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
		switch os.Getenv("QV_CUSTODY_SIGNER") {
		case "", "hsm", "mpc":
		default:
			fmt.Fprintf(os.Stderr, "QV_CUSTODY_SIGNER=%q: want hsm or mpc\n", os.Getenv("QV_CUSTODY_SIGNER"))
			os.Exit(1)
		}
		if mpcMode() { // the production mpc-party (needs the cb-mpc build) and qv-cosigner
			build := mpcstack.Build
			if teeMode() {
				build = mpcstack.BuildTeeSim // distinct binaries, marked as simulation
			}
			if mpcBin, err = build(dir); err != nil {
				buildErr = err
			}
		}
		for _, b := range []string{"qv-gateway", "qv-relay", "qv-worker", "qv-core", "qv-cold", "qv-guardian", "qv-keysets", "qv-rekey", "qv-approval-web", "qv-approvers"} {
			// The worker is built with -tags devauth: only then does it have the crash-test failpoints (QV_FAILPOINT).
			tags := ""
			if b == "qv-worker" { // only a worker built with -tags devauth has the crash-test failpoints (QV_FAILPOINT)
				tags = "devauth"
			}
			if err := mpcstack.GoBuild(".", filepath.Join(dir, b), "github.com/ws4charlie/quorum-vault/cmd/"+b, tags); err != nil {
				buildErr = err
				break
			}
		}
		fmt.Printf("qv-timing-main package=e2e/custody build=%.1f\n", time.Since(built).Seconds()) // compiling the binaries the tests start
	}
	code = m.Run()
	stopReaper()
	if binDir != "" {
		os.RemoveAll(binDir)
	}
	os.Exit(code)
}

func requireCustody(t *testing.T) {
	t.Helper()
	if os.Getenv("QV_REQUIRE_CUSTODY") != "1" {
		t.Skip("QV_REQUIRE_CUSTODY != 1")
	}
	if buildErr != nil {
		t.Fatal(buildErr)
	}
}

// opts tunes a system. Zero values give the standard setup.
type opts struct {
	shards          int      // hot shards, default 1
	frozen          bool     // factory deployed frozen and left frozen
	gwETHPerTx      string   // gateway per-tx cap for ETH (wei), default huge
	gwETHDest       []string // when set, the gateway lets ETH withdrawals pay only these addresses (default: any_destination)
	webauthn        bool     // enrol "dave", a simulated WebAuthn approver (s.wa["dave"])
	approvalWeb     bool     // the approval page test (approvalweb_test.go): operators in the zone config, and "bob" is not a bootstrap approver (the page enrols his passkey)
	businessOneTier bool     // business config knows only the lowest tier (the gateway still has two)
	approvalTimeout string   // default 20s
	stuckAfter      string   // default 4s (scaled)
	noRelay         bool
	minSweepWei     string
	// signTimeout overrides the gateway sign timeout (and with it the retry window and the lease) for a test whose signatures are
	// made slow on purpose.
	signTimeout string
	mpcProxy    bool              // mpc mode: A reaches B through the session proxy (partition, latency, tamper)
	tee         *mpcstack.TEEOpts // tee-sim mode (QV_CUSTODY_TEE=sim): options of the simulated enclave side; nil: defaults
	cold        *coldOpts
	// seed is how many ETH each hot shard starts with, on chain and in the books (default 100 each). A shard that starts with 0 is dry.
	seed []int64
	// rebalance puts rebalance targets into the business config, so the worker's planner moves funds between shards by itself.
	// Without it the worker plans no rebalance and a test calls PlanRebalances on the in-process service.
	rebalance *rebalOpts
	// route (mpc mode) turns on the gateway's routing of 2-of-3 signatures: health checks of the parties and the operators' preferred pair.
	route *routeOpts
	// gwRefuse makes the gateway (and the cosigner) refuse every job of one kind: "sweep", "to-cold" or "rebalance" (its per-hour limit is 0).
	gwRefuse string
	// keysets gives the signing zone an operators section (three operators, two must sign: s.ops) so qv-keysets can change keyset states, and the business
	// config short drain timings (drain_test.go).
	keysets bool
	// gate is the GATE-CONNECT demo (gate_test.go): the node takes chain id 84532 (Base Sepolia) for the test, USDT is the EIP-3009 test token, the
	// business config and the zone sign x402 authorizations of USDT on shard 1 (two shards at least), which is a Gate-governed wallet (gateDemoWallet), and the zone has two
	// operators (op1, op2) to sign its gate setting. The test signs and applies that setting itself (gate_test.go).
	gate bool
	// parked (PC2) turns on the core's console (org e2e-org) and parked_resolution (POST /v2/parked/..., the ParkedResolve workflow), and makes alice and
	// bob Ed25519 zone operators (change_org e2e-org, s.woKeys) whose approvals the zone verifies, as the Bitcoin suite's console option does.
	parked bool
	// hsm keeps the hot keys in SoftHSM (the hsm backend) even when QV_CUSTODY_SIGNER=mpc, and records their HSM key ids (s.hsmKeys): a test that must
	// sign a transaction of the hot key itself (PC2's abandon: S, "what a stolen key does") does it with a real signature, never an impersonation.
	hsm bool
}

// routeOpts are the health rules of the mpc_route section (zero: the gateway's defaults).
type routeOpts struct {
	interval     string
	failCount    int
	window       string
	recoverCount int
}

// rebalOpts are the rebalance targets of the business config: "ETH" or "USDT" for every shard, "ETH/1" for one (base units).
type rebalOpts struct{ targets map[string]string }

// coldOpts turns hot-to-cold on: the business config gets the cold address and these limits (base units; target defaults to
// halfway). The gateway and the cosigner always know the cold address.
type coldOpts struct {
	ethLow, ethHigh, ethTarget    string
	usdtLow, usdtHigh, usdtTarget string
	// coldHSM puts the cold key in the qv-cold token (as in production) and prepares the offline signer's config and three
	// operators (2 of 3 must approve). refillStuck is the ALERT time for a broadcast refill that does not confirm (default 30m).
	coldHSM     bool
	refillStuck string
	// factoryAdmin makes the cold key the forwarder factory's admin (the production arrangement); the factory's destination is
	// then only changed by a ceremony. Needs coldHSM.
	factoryAdmin bool
}

type proc struct {
	name string
	cmd  *exec.Cmd
	log  string
	done chan struct{}
	mu   sync.Mutex
	err  error
}

func (p *proc) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// exitCode waits for the process to end; ok is false on timeout.
func (p *proc) exitCode(timeout time.Duration) (int, bool) {
	select {
	case <-p.done:
		return p.cmd.ProcessState.ExitCode(), true
	case <-time.After(timeout):
		return 0, false
	}
}

func (p *proc) kill() {
	if p == nil || p.exited() {
		return
	}
	_ = p.cmd.Process.Signal(syscall.SIGKILL)
	<-p.done
}

func (p *proc) stop() {
	if p == nil || p.exited() {
		return
	}
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		p.kill()
	}
}

type system struct {
	t   *testing.T
	ctx context.Context
	o   opts

	pool     *pgxpool.Pool
	bizDSN   string
	guardDSN string
	rpcURL   string
	rc       *rpc.Client
	ec       *ethclient.Client

	deployer, admin, guardian *ecdsa.PrivateKey
	factory, usdt             common.Address
	tokABI                    abi.ABI
	factoryABI                abi.ABI
	shardAddr                 []common.Address
	coldAddr                  common.Address   // the cold address both zones are configured with
	cold                      *coldKit         // the offline signer's side, when opts.cold.coldHSM
	mpc                       *mpcstack.Stack3 // mpc mode only: parties A, B, C, a cosigner next to B and one next to C; one 2-of-3 keyset per hot shard
	tm                        *phasetime.Timer
	cf                        custody.File // the files as written, so a test can change one and restart
	gf                        gateway.File
	cosPath                   string
	metricsPath               string         // the gateway's MPC route metrics file (mpc mode with opts.route)
	cosGuardDSN               string         // B's cosigner's replay guard
	cosCGuardDSN              string         // C's cosigner's own replay guard
	base                      *evmtest.Node  // opts.gate: the node as Base Sepolia (its facilitator account submits authorizations)
	x402                      *evmtest.Token // opts.gate: the EIP-3009 token, also s.usdt
	chainName                 string
	queue                     string

	cfg     *custody.Config
	cfgPath string
	gwPath  string
	keyPath string
	dir     string
	approv  map[string]ed25519.PrivateKey
	ops     map[string]ed25519.PrivateKey          // the zone operators (opts.keysets)
	woKeys  map[string]ed25519.PrivateKey          // opts.parked: the zone operators alice and bob
	hsmKeys []string                               // the hot keys' HSM key ids, hex (HSM mode)
	coreEnv []string                               // opts.parked: the core's console environment
	wa      map[string]*webauthntest.Authenticator // SIMULATED WebAuthn approvers (software authenticators)

	svc *custody.Service
	tc  client.Client

	gateway, relay, worker, core *proc
	apiURL                       string
	extraEnv                     []string
	tag                          string // makes withdrawal IDs unique to this system (see withdraw)
	auditSrc                     string // the names this system's audit heads are published under (the topic is shared between runs)
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func (s *system) mustSend(key *ecdsa.PrivateKey, to *common.Address, value *big.Int, data []byte) *types.Receipt {
	s.t.Helper()
	from := crypto.PubkeyToAddress(key.PublicKey)
	nonce, err := s.ec.PendingNonceAt(s.ctx, from)
	if err != nil {
		s.t.Fatal(err)
	}
	gas, err := s.ec.EstimateGas(s.ctx, ethereum.CallMsg{From: from, To: to, Value: value, Data: data})
	if err != nil {
		s.t.Fatalf("estimate gas: %v", err)
	}
	h, err := s.ec.HeaderByNumber(s.ctx, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	tip := big.NewInt(2e9)
	chainID := big.NewInt(11155111)
	if s.o.gate {
		chainID = big.NewInt(evmtest.BaseSepoliaChainID)
	}
	tx := types.NewTx(&types.DynamicFeeTx{ChainID: chainID, Nonce: nonce, GasTipCap: tip,
		GasFeeCap: new(big.Int).Add(new(big.Int).Mul(h.BaseFee, big.NewInt(2)), tip), Gas: gas * 12 / 10, To: to, Value: value, Data: data})
	signed, err := types.SignTx(tx, types.LatestSignerForChainID(tx.ChainId()), key)
	if err != nil {
		s.t.Fatal(err)
	}
	if err := s.ec.SendTransaction(s.ctx, signed); err != nil {
		s.t.Fatalf("send: %v", err)
	}
	for i := 0; i < 200; i++ {
		if r, err := s.ec.TransactionReceipt(s.ctx, signed.Hash()); err == nil {
			if r.Status != 1 {
				s.t.Fatalf("tx %s reverted", signed.Hash())
			}
			return r
		}
		time.Sleep(50 * time.Millisecond)
	}
	s.t.Fatalf("no receipt for %s", signed.Hash())
	return nil
}

func readBin(t *testing.T, name string) []byte {
	b, err := os.ReadFile(filepath.Join("..", "..", "internal", "chain", "evm", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return common.FromHex(strings.TrimSpace(string(b)))
}

func (s *system) fundETH(a common.Address, wei *big.Int) {
	s.t.Helper()
	if err := s.rc.CallContext(s.ctx, nil, "anvil_setBalance", a, (*hexutil.Big)(wei)); err != nil {
		s.t.Fatal(err)
	}
}

func eth(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(ether)) }

func newSystem(t *testing.T, o opts) *system {
	t.Helper()
	requireCustody(t)
	tm := phasetime.Start(t, os.Getenv("QV_CUSTODY_SIGNER")) // registered first, so it logs last: after everything is torn down
	if o.shards == 0 {
		o.shards = 1
	}
	if o.gate && o.shards < 2 {
		o.shards = 2 // shard 1 is Gate's (a Gate shard is Gate's alone: sweeps and Vault's withdrawals stay on shard 0)
	}
	if o.approvalTimeout == "" {
		o.approvalTimeout = "20s"
	}
	if o.stuckAfter == "" {
		o.stuckAfter = sd(4 * time.Second)
	}
	if o.gwETHPerTx == "" {
		o.gwETHPerTx = "1000000000000000000000000"
	}
	if o.minSweepWei == "" {
		o.minSweepWei = "1000000000000000" // 0.001 ETH
	}
	dir := t.TempDir()
	if keep := os.Getenv("QV_E2E_LOGDIR"); keep != "" { // keep every process log of a run
		dir = filepath.Join(keep, strings.ReplaceAll(t.Name(), "/", "_")+"-"+uuid.NewString()[:6])
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	s := &system{t: t, o: o, ctx: context.Background(), approv: map[string]ed25519.PrivateKey{}, wa: map[string]*webauthntest.Authenticator{}, dir: dir, tag: uuid.NewString()[:8], tm: tm}
	s.rpcURL = os.Getenv("QV_ANVIL_RPC")
	if s.rpcURL == "" {
		s.rpcURL = "http://127.0.0.1:18545"
	}
	cctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	defer cancel()
	if err := e2e.CheckLocalChain(cctx, s.rpcURL); err != nil {
		t.Fatalf("refusing to run: %v", err)
	}
	var err error
	if s.rc, err = rpc.DialContext(s.ctx, s.rpcURL); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.rc.Close)
	_ = s.rc.CallContext(s.ctx, nil, "evm_setAutomine", true)
	s.ec = ethclient.NewClient(s.rc)
	if o.gate { // the lane's node stands in for Base Sepolia; its chain id goes back to 11155111 when the test ends, after every process has stopped
		t.Setenv("QV_ANVIL_RPC", s.rpcURL)
		s.base = evmtest.Anvil(t, evmtest.BaseSepoliaChainID)
	}

	if useMPC(o) { // the two parties take about a second to boot: they start now, while the databases and the chain are set up, and are waited for below
		s.mpc = mpcstack.Start3(t, filepath.Join(dir, "mpc"), mpcBin, mpcstack.Opts{Proxy: o.mpcProxy, TEE: teeOptsFor(o)})
		s.tm.Phase("mpc-start")
	}
	// Databases: the business database, and the gateway's own replay guard.
	s.pool = dbtest.New(t)
	s.bizDSN = dbtest.DSN(s.pool)
	s.guardDSN = s.newGuardDB()
	s.gatewayLogin()

	s.chainName = "evm-" + uuid.NewString()[:8]
	s.queue = "qv-e2e-" + uuid.NewString()[:8]
	s.auditSrc = "e2e-" + uuid.NewString()[:8]

	s.tm.Phase("db")
	// Chain: factory (deployed frozen), token, keys. All keys are generated now.
	s.deployer, _ = crypto.GenerateKey()
	s.admin, _ = crypto.GenerateKey()
	s.guardian, _ = crypto.GenerateKey()
	for _, k := range []*ecdsa.PrivateKey{s.deployer, s.admin, s.guardian} {
		s.fundETH(crypto.PubkeyToAddress(k.PublicKey), eth(1_000_000))
	}
	if raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "chain", "evm", "testdata", "Token.abi.json")); err != nil {
		t.Fatal(err)
	} else if s.tokABI, err = abi.JSON(bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	s.factoryABI, _ = abi.JSON(strings.NewReader(`[{"type":"function","name":"setDestination","inputs":[{"name":"d","type":"address"}]},{"type":"function","name":"freeze","inputs":[]}]`))
	adminAddr := crypto.PubkeyToAddress(s.admin.PublicKey)
	if o.cold != nil && o.cold.coldHSM && o.cold.factoryAdmin {
		s.cold = newColdKey(t, s, "cold")
		adminAddr = s.cold.addr
	}
	s.factory = s.mustSend(s.deployer, nil, new(big.Int), evm.FactoryDeployData(common.Address{}, adminAddr, crypto.PubkeyToAddress(s.guardian.PublicKey))).ContractAddress
	if o.gate {
		s.x402 = s.base.DeployToken(t, "USDC") // name "USDC", version "2", 6 decimals: the EIP-712 domain of Circle's USDC
		s.usdt = s.x402.Address
	} else {
		s.usdt = s.mustSend(s.deployer, nil, new(big.Int), readBin(t, "UsdtLike.bin")).ContractAddress
	}

	s.tm.Phase("chain")
	// Hot shards: HSM keys that never leave the token, or (mpc mode) one 2-of-3 keyset per shard whose shares live in
	// three parties' own HSM tokens.
	signers := map[string]gateway.SignerFile{}
	var keys []struct{ id, pub string }
	var mpcShards []mpcstack.Shard
	if useMPC(o) {
		s.mpc.WaitReady(60 * time.Second)
		s.tm.Phase("mpc-wait")
		s.mpc.DKG()
		s.tm.Phase("dkg")
		for i := 0; i < o.shards; i++ {
			sh := s.mpc.Derive(i)
			mpcShards = append(mpcShards, sh)
			s.shardAddr = append(s.shardAddr, sh.Addr)
			s.fundETH(s.shardAddr[i], eth(0))
		}
	} else {
		tok := hsmtest.Token(t, "quorumvault")
		gen := hsmsigner.NewGenerator(tok)
		for i := 0; i < o.shards; i++ {
			k, err := gen.Generate(s.ctx, "p3b-"+uuid.NewString()[:8], 1)
			if err != nil {
				t.Fatal(err)
			}
			id := k.HSMKeyID
			t.Cleanup(func() { tok.DestroyPrivateKey(context.Background(), id) })
			s.shardAddr = append(s.shardAddr, common.HexToAddress(k.Address))
			keys = append(keys, struct{ id, pub string }{hex.EncodeToString(k.HSMKeyID), hex.EncodeToString(k.PublicKey)})
			s.hsmKeys = append(s.hsmKeys, hex.EncodeToString(k.HSMKeyID))
			s.fundETH(s.shardAddr[i], eth(0)) // exists, empty; funded below with the ledger entry
		}
	}

	s.tm.Phase("keys")
	// Approvers.
	apprFiles := map[string]gateway.ApproverFile{}
	for _, name := range []string{"alice", "bob", "carol", "auto"} {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		s.approv[name] = priv
		apprFiles[name] = gateway.ApproverFile{PublicKey: hex.EncodeToString(pub), Enabled: true}
	}
	if o.webauthn {
		a := webauthntest.New(t, webauthn.ES256, waRPID, waOrigin)
		s.wa["dave"] = a
		apprFiles["dave"] = gateway.ApproverFile{Enabled: true, Scheme: "webauthn", Alg: webauthn.ES256, PublicKey: a.PublicKeyHex(), CredentialID: a.CredentialIDString(), RPID: waRPID, Origins: []string{waOrigin}}
	}
	if o.approvalWeb {
		delete(apprFiles, "bob") // the person bob approves with a passkey enrolled through the page, under his own name (the approval's actor is the token's sub)
	}
	seed := s.approv["auto"].Seed()
	s.keyPath = filepath.Join(s.dir, "auto.key")
	if err := os.WriteFile(s.keyPath, []byte(hex.EncodeToString(seed)), 0o600); err != nil {
		t.Fatal(err)
	}

	// Business config.
	hexAddrs := make([]string, len(s.shardAddr))
	for i, a := range s.shardAddr {
		hexAddrs[i] = a.Hex()
	}
	tiers := map[string][]custody.TierFile{
		"ETH":  {{MinAmount: "0", Approvals: 1, Auto: true}, {MinAmount: fmt.Sprint(int64(ether)), Approvals: 2}},
		"USDT": {{MinAmount: "0", Approvals: 1, Auto: true}, {MinAmount: "2000000000", Approvals: 2}},
	}
	if o.businessOneTier {
		tiers = map[string][]custody.TierFile{"ETH": {{MinAmount: "0", Approvals: 1, Auto: true}}, "USDT": {{MinAmount: "0", Approvals: 1, Auto: true}}}
	}
	startHeight, err := s.ec.BlockNumber(s.ctx)
	if err != nil {
		t.Fatal(err)
	}
	cf := custody.File{
		Entity: "qv-us",
		Chain: custody.ChainFile{Name: s.chainName, ChainID: 11155111, RPCURL: s.rpcURL, Confirmations: 0,
			Factory: s.factory.Hex(), SweepDestination: s.shardAddr[0].Hex(), HotShards: hexAddrs, MaxTxFeeWei: "100000000000000000",
			Assets: map[string]custody.AssetFile{
				"ETH":  {Decimals: 18, MinDeposit: "0", PriceWei: "1"},
				"USDT": {Address: s.usdt.Hex(), Decimals: 6, MinDeposit: "1000", PriceWei: "300000000"},
			}},
		Sweep: custody.SweepFile{K: 20, MinSweepWei: o.minSweepWei, PlanInterval: "300ms"},
		Withdrawal: custody.WithdrawalFile{ApprovalWindow: "10m", ApprovalTimeout: o.approvalTimeout, SignTimeout: signTimeout(o), StuckAfter: o.stuckAfter, ActivityTimeout: sd(5 * time.Second),
			HotWait: "1m", MaxReplacements: 3, Tiers: tiers},
		Scan: custody.ScanFile{Interval: "500ms", StartHeight: startHeight},
	}
	s.coldAddr = randAddr()
	if o.cold != nil && o.cold.coldHSM {
		if s.cold == nil {
			s.cold = newColdKey(t, s, "cold")
		}
		s.cold.configure(s)
		s.coldAddr = s.cold.addr
	}
	if o.cold != nil {
		cf.Cold = custody.ColdFile{
			Addresses: map[string]string{"omnibus/native": s.coldAddr.Hex(), "omnibus/token": s.coldAddr.Hex()},
			Limits: map[string]custody.LimitFile{
				"ETH":  {Low: o.cold.ethLow, High: o.cold.ethHigh, Target: o.cold.ethTarget},
				"USDT": {Low: o.cold.usdtLow, High: o.cold.usdtHigh, Target: o.cold.usdtTarget},
			},
			PlanInterval: "1s",
			Refill:       custody.RefillFile{Poll: "1s", StuckAfter: o.cold.refillStuck},
		}
	}
	if o.rebalance != nil {
		cf.Cold.Rebalance = custody.RebalanceFile{Targets: o.rebalance.targets}
		if o.cold == nil {
			cf.Cold.PlanInterval = "1s"
		}
	}
	if o.keysets {
		cf.Cold.PlanInterval = "1s"
		cf.Cold.Drain = custody.DrainFile{Window: sd(20 * time.Second), RetryAfter: sd(4 * time.Second)}
	}
	if o.gate {
		cf.Chain.ChainID = evmtest.BaseSepoliaChainID
		cf.Chain.L1Fee = "none" // anvil keeps the chain id but never reports an OP-stack l1Fee (docs/limits.md)
		cf.Chain.X402 = map[string]custody.X402File{"USDT": {Name: "USDC", Version: "2", MaxWindowSeconds: 600, PerPaymentLimit: "500000", Shard: gateDemoShard}}
	}
	var verdictPath string
	if o.parked {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader) // a mock verdict key: a fresh seed in the test's temp dir, never in the repo
		verdictPath = filepath.Join(s.dir, "verdict.key")
		if err := os.WriteFile(verdictPath, []byte(hex.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cf.Reconcile.Interval = "1h"
		cf.WriteoffVerdictKeys = []custody.VerdictKeyFile{{Kid: "e2e-zone-1", PublicKey: hex.EncodeToString(pub)}}
		cf.ParkedResolution = true
		s.coreEnv = []string{"QV_CONSOLE=1", "QV_CONSOLE_ORG=e2e-org", "QV_CONSOLE_ORIGINS=http://127.0.0.1:9", "QV_APPROVAL_PAGE_ORIGIN=http://127.0.0.1:8",
			"QV_CONSOLE_RECONCILE_INTERVAL=0"}
	}
	s.cf = cf
	s.cfgPath = filepath.Join(s.dir, "custody.json")
	writeJSON(t, s.cfgPath, cf)
	if s.cfg, err = custody.LoadConfig(s.cfgPath); err != nil {
		t.Fatal(err)
	}
	if o.gate { // the Gate-governed wallet is USDT's shard 1, named by its partition id, which the loaded config knows
		cf.Gate = &custody.GateFile{Audience: gateDemoAudience, Wallets: map[string]custody.GateWalletFile{gateDemoWallet: {Partition: s.cfg.PartitionKey("USDT", gateDemoShard).String()}}}
		s.cf = cf
		writeJSON(t, s.cfgPath, cf)
		if s.cfg, err = custody.LoadConfig(s.cfgPath); err != nil {
			t.Fatal(err)
		}
	}

	// Signing-zone config: separate file, separate trust.
	hot := map[string]string{}
	for _, sym := range s.cfg.AssetList {
		for i := range s.shardAddr {
			p := s.cfg.PartitionKey(sym, i).String()
			hot[p] = s.shardAddr[i].Hex()
			if useMPC(o) {
				signers[p] = s.mpc.GatewaySigner(mpcShards[i])
			} else {
				signers[p] = gateway.SignerFile{Token: "quorumvault", KeyID: keys[i].id, PublicKey: keys[i].pub}
			}
		}
	}
	gf := gateway.File{
		Approvers: apprFiles, Signers: signers, SignTimeout: signTimeout(o), MaxIntentAge: "24h",
		Chains: map[string]gateway.ChainFile{s.chainName: {
			EVM: &gateway.EVMFile{ChainID: 11155111, Factory: s.factory.Hex(), SweepDestination: s.shardAddr[0].Hex(), HotAddresses: hot,
				ColdAddresses: map[string]string{"omnibus/native": s.coldAddr.Hex(), "omnibus/token": s.coldAddr.Hex()},
				Tokens:        map[string]gateway.TokenFile{"USDT": {Address: s.usdt.Hex(), Decimals: 6}}, MaxTxFeeWei: "100000000000000000"},
			Assets: map[string]gateway.AssetFile{
				"ETH": {AnyDestination: true, PerTxCap: o.gwETHPerTx, DailyCap: "1000000000000000000000000000",
					Tiers: []gateway.TierFile{{MinAmount: "0", Approvals: 1}, {MinAmount: fmt.Sprint(int64(ether)), Approvals: 2}}, ToColdDailyCap: "1000000000000000000000000000", RebalanceDailyCap: "1000000000000000000000000000"},
				"USDT": {AnyDestination: true, PerTxCap: "1000000000000000", DailyCap: "1000000000000000000", ToColdDailyCap: "1000000000000000000", RebalanceDailyCap: "1000000000000000000",
					Tiers: []gateway.TierFile{{MinAmount: "0", Approvals: 1}, {MinAmount: "2000000000", Approvals: 2}}},
			},
			SweepsPerHour: 100000, WithdrawalsPerHour: 100000, CancelsPerHour: 1000, ToColdPerHour: 1000, RebalancePerHour: 1000}},
	}
	if o.gate {
		e := gf.Chains[s.chainName].EVM
		e.ChainID = evmtest.BaseSepoliaChainID
		e.X402 = map[string]gateway.X402File{"USDT": {Name: "USDC", Version: "2", MaxWindowSeconds: 600, PerPaymentLimit: "500000"}}
		gf.Operators = s.newOperators()
	}
	if len(o.gwETHDest) > 0 {
		a := gf.Chains[s.chainName].Assets["ETH"]
		a.AnyDestination, a.WithdrawalDestinations = false, o.gwETHDest
		gf.Chains[s.chainName].Assets["ETH"] = a
	}
	if o.gwRefuse != "" {
		c := gf.Chains[s.chainName]
		switch o.gwRefuse {
		case "sweep":
			c.SweepsPerHour = 0
		case "to-cold":
			c.ToColdPerHour = 0
		case "rebalance":
			c.RebalancePerHour = 0
		default:
			t.Fatalf("gwRefuse %q", o.gwRefuse)
		}
		gf.Chains[s.chainName] = c
	}
	if useMPC(o) && o.route != nil {
		gf.MPCRoute = s.mpc.RouteFile(o.route.interval, o.route.failCount, o.route.window, o.route.recoverCount)
	}
	if o.approvalWeb {
		gf.Operators = s.newOperators()
	}
	if o.keysets {
		opf := &gateway.OperatorsFile{Keys: map[string]gateway.OperatorFile{}, MinOperators: 2}
		s.ops = map[string]ed25519.PrivateKey{}
		for _, name := range []string{"op1", "op2", "op3"} {
			pub, priv, _ := ed25519.GenerateKey(rand.Reader)
			s.ops[name] = priv
			opf.Keys[name] = gateway.OperatorFile{PublicKey: hex.EncodeToString(pub)}
			if err := os.WriteFile(filepath.Join(s.dir, name+".key"), []byte(hex.EncodeToString(priv.Seed())), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		gf.Operators = opf
		// every refused attempt of a drain counts against the zone's hourly limit (default 10), and a test retries every few seconds
		c := gf.Chains[s.chainName]
		perHour := 1000
		c.DrainsPerHour = &perHour
		gf.Chains[s.chainName] = c
	}
	if o.parked {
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
		gf.WriteoffVerdictKey = &gateway.VerdictKeyFile{Kid: "e2e-zone-1", PrivateKeyFile: verdictPath}
	}
	s.gf = gf
	s.gwPath = filepath.Join(s.dir, "gateway.json")
	writeJSON(t, s.gwPath, gf)
	if useMPC(o) {
		// The cosigner (party B's authorizer) has its own copy of the signing-zone rules, without any signer entries, and
		// its own replay-guard database. It also reads the gateway's guard to see what the gateway reserved.
		cf2 := gf
		cf2.Signers = nil
		cf2.MPCRoute = nil // routing is the gateway's business
		cosPath := filepath.Join(s.dir, "cosigner.json")
		s.cosPath = cosPath
		writeJSON(t, cosPath, cf2)
		s.cosGuardDSN = s.newGuardDB()
		s.mpc.StartCosigner(cosPath, s.cosGuardDSN, s.guardDSN)
		// Party C's cosigner: its own config file (the same rules and trust roots as B's), its own replay-guard database.
		cosCPath := filepath.Join(s.dir, "cosigner-c.json")
		writeJSON(t, cosCPath, cf2)
		s.cosCGuardDSN = s.newGuardDB()
		s.mpc.StartCosignerC(cosCPath, s.cosCGuardDSN, s.guardDSN)
	}

	s.tm.Phase("configs")
	// In-process service for funding and Reconcile (reads only, plus FundHot).
	adapter, err := evm.New(s.ctx, s.cfg.EVM, s.pool)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(adapter.Close)
	reader, err := custody.NewEVMReader(s.ctx, s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reader.Close)
	s.svc = custody.New(s.pool, s.cfg, adapter, reader)
	if err := s.svc.Bootstrap(s.ctx); err != nil {
		t.Fatal(err)
	}

	s.tm.Phase("service")
	// Temporal.
	addr := os.Getenv("QV_TEMPORAL_ADDR")
	if addr == "" {
		addr = "127.0.0.1:7233"
	}
	rctx, rcancel := context.WithTimeout(s.ctx, 60*time.Second)
	defer rcancel()
	if err := workflow.RegisterNamespace(rctx, addr, "default", client.ConnectionOptions{TLS: pkitest.AdminTLS("temporal", "temporal")}); err != nil {
		t.Fatal(err)
	}
	dl := time.Now().Add(60 * time.Second)
	for {
		s.tc, err = client.DialContext(s.ctx, client.Options{HostPort: addr, Namespace: "default", ConnectionOptions: client.ConnectionOptions{TLS: pkitest.AdminTLS("temporal", "temporal")}})
		if err == nil {
			if _, err = s.tc.CheckHealth(s.ctx, &client.CheckHealthRequest{}); err == nil {
				break
			}
		}
		if time.Now().After(dl) {
			t.Fatalf("temporal: %v", err)
		}
		time.Sleep(time.Second)
	}
	t.Cleanup(s.tc.Close)
	t.Cleanup(s.terminateWorkflows)

	s.tm.Phase("temporal")
	// Fund the hot wallets: gas money on chain and in the books.
	for i, a := range s.shardAddr {
		n := int64(100)
		if i < len(o.seed) {
			n = o.seed[i]
		}
		if n == 0 {
			continue
		}
		s.fundETH(a, eth(n))
		if err := s.svc.FundHot(s.ctx, fmt.Sprintf("seed-%d", i), i, eth(n)); err != nil {
			t.Fatal(err)
		}
	}
	if !o.frozen {
		s.setDestination(s.shardAddr[0])
	}

	s.tm.Phase("fund")
	s.startGateway()
	if !o.noRelay {
		s.startRelay()
	}
	s.startWorker("")
	s.startCore()
	s.tm.Phase("spawn")
	s.tm.Ready(t) // registers the end of the body last, so it runs first
	return s
}

// signTimeout bounds one signer call at the gateway, and is also how long a reserved digest counts as "being signed" (a retry
// after an outage waits that long) and, with the lease, how long a failed attempt keeps its job. An HSM answers in milliseconds
// and two parties in about 50 ms, so the test values are short (QV_E2E_DELAY_SCALE stretches them):
// 3 s for the HSM, 5 s for two parties. A test that makes signatures slow on purpose sets opts.signTimeout. The business config's
// sign_timeout (how long the workflow waits before it re-enqueues a failed job) is the same value.
// QV_CUSTODY_SIGN_TIMEOUT overrides everything.
func signTimeout(o opts) string {
	if v := os.Getenv("QV_CUSTODY_SIGN_TIMEOUT"); v != "" {
		return v
	}
	if o.signTimeout != "" {
		return o.signTimeout
	}
	if useMPC(o) {
		return sd(5 * time.Second)
	}
	return "3s"
}

// gatewayLease is how long a claimed job stays with its worker before another may take it: longer than one signer call.
func gatewayLease(o opts) string {
	d, err := time.ParseDuration(signTimeout(o))
	if err != nil {
		return "30s"
	}
	return (d + sdur(3*time.Second)).String()
}

// sd is a delay of the system under test written as a config string (an engine timeout, the stuck-after interval, the gateway's lease),
// stretched by QV_E2E_DELAY_SCALE (default 1).
func sd(d time.Duration) string { return sdur(d).String() }

// sdur is such a delay as a duration. These are NOT stretched by QV_E2E_TIMEOUT_SCALE: they are not limits the test waits against but time the
// system takes to react (a killed worker is noticed after the activity timeout, a stuck transaction is bumped after stuck-after), so every crash and
// recovery test pays them in full. With CI's QV_E2E_TIMEOUT_SCALE=3 they were three times longer there than on a laptop and cost the EVM jobs
// about 30% of their time (docs/measurements/e2e-timing.md). The Bitcoin suite never stretched them and passes on the same runners. If a slow runner
// ever needs longer delays, set QV_E2E_DELAY_SCALE (only the delays) rather than QV_E2E_TIMEOUT_SCALE.
func sdur(d time.Duration) time.Duration {
	if v, err := strconv.ParseFloat(os.Getenv("QV_E2E_DELAY_SCALE"), 64); err == nil && v > 0 {
		return time.Duration(float64(d) * v)
	}
	return d
}

// scaled stretches the limit of a wait by QV_E2E_TIMEOUT_SCALE (default 1; CI sets a larger value). Every wait in these tests is on a
// condition, so the scale only changes how long a slow machine is given before the test calls it stuck.
func scaled(d time.Duration) time.Duration {
	if v, err := strconv.ParseFloat(os.Getenv("QV_E2E_TIMEOUT_SCALE"), 64); err == nil && v > 0 {
		return time.Duration(float64(d) * v)
	}
	return d
}

func writeJSON(t *testing.T, path string, v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (s *system) newGuardDB() string {
	return dbtest.CreateGuardDB(s.t, "qv_guard_") // on the signing zone's Postgres
}

// gatewayLogin lets the gateway connect as role qv_gateway (SELECT and UPDATE on
// sign_jobs only). The migration creates it NOLOGIN; operators grant LOGIN.
func (s *system) gatewayLogin() {
	url := os.Getenv("DATABASE_URL")
	c, err := pgx.Connect(s.ctx, url)
	if err != nil {
		s.t.Fatal(err)
	}
	defer c.Close(s.ctx)
	if _, err := c.Exec(s.ctx, `ALTER ROLE qv_gateway LOGIN`); err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() {
		c, err := pgx.Connect(context.Background(), url)
		if err == nil {
			c.Exec(context.Background(), `ALTER ROLE qv_gateway NOLOGIN`)
			c.Close(context.Background())
		}
	})
}

func (s *system) gatewayJobsDSN() string {
	return dbtest.GatewayJobsDSN(s.bizDSN)
}

func (s *system) setDestination(dest common.Address) {
	s.t.Helper()
	data, err := s.factoryABI.Pack("setDestination", dest)
	if err != nil {
		s.t.Fatal(err)
	}
	s.mustSend(s.admin, &s.factory, new(big.Int), data)
}

// ---- processes ----

func (s *system) spawn(name string, env []string, args ...string) *proc {
	s.t.Helper()
	logPath := filepath.Join(s.dir, fmt.Sprintf("%s-%d.log", name, time.Now().UnixNano()))
	lf, err := os.Create(logPath)
	if err != nil {
		s.t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(binDir, name), dbtest.RoleArgs(s.t, name, args)...)
	cmd.Env = append(append(os.Environ(), pkitest.EnvFor(name)...), env...)
	cmd.Env = append(cmd.Env, "SOFTHSM2_CONF="+hsm.SoftHSMConf())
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
			s.t.Logf("---- %s log (%s) tail ----\n%s", name, filepath.Base(p.log), b)
		}
	})
	return p
}

func (s *system) startGateway() {
	s.metricsPath = filepath.Join(s.dir, "mpc-metrics.prom")
	// The PIN reaches the gateway as a file (QV_HSM_PIN_FILE, mode 0400, in the run's temp directory), the way it does in production.
	pinFile := filepath.Join(s.dir, "hsm-pin")
	if _, err := os.Stat(pinFile); err != nil { // the gateway restarts in some tests
		if err := os.WriteFile(pinFile, []byte(hsmtest.PIN(s.t)+"\n"), 0o400); err != nil {
			s.t.Fatal(err)
		}
	}
	s.gateway = s.spawn("qv-gateway", []string{"QV_HSM_PIN=", "QV_HSM_PIN_FILE=" + pinFile},
		"-mpc-metrics-file", s.metricsPath, "-config", s.gwPath, "-jobs-dsn", s.gatewayJobsDSN(), "-guard-dsn", s.guardDSN, "-interval", "200ms", "-lease", gatewayLease(s.o),
		"-worker-id", "gw-"+uuid.NewString()[:6], "-brokers", kafkaBrokers(), "-audit-source", s.auditSrc+"-gateway", "-anchor-interval", "2s")
}

func (s *system) startRelay() {
	s.relay = s.spawn("qv-relay", nil, "-dsn", s.bizDSN, "-brokers", kafkaBrokers(), "-idle", "200ms",
		"-audit-source", s.auditSrc+"-core", "-anchor-interval", "2s")
}

// startWorker starts qv-worker; failpoint "" arms nothing.
func (s *system) startWorker(failpoint string) {
	env := []string{"QV_FAILPOINT=" + failpoint}
	s.worker = s.spawn("qv-worker", env, "-config", s.cfgPath, "-dsn", s.bizDSN, "-task-queue", s.queue, "-auto-approver-key-file", s.keyPath)
	// Never stop a worker before it is polling: a task dispatched to a poller
	// that dies at once is stranded until the server gives up on it.
	p := s.worker
	s.waitFor(30*time.Second, "worker started", func() bool { return fileContains(p.log, "qv-worker started") })
}

func (s *system) startCore() {
	port := freePort(s.t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	args := []string{"-config", s.cfgPath, "-dsn", s.bizDSN, "-addr", addr, "-task-queue", s.queue}
	if s.o.gate { // as the qv-business chart does with agentgate.enabled: AgentGate's certificate joins the core's service allow-list
		args = append(args, "-service-allow", "business/guardian,business/worker,business/agentgate")
	}
	s.core = s.spawn("qv-core", s.coreEnv, append(args, pkitest.CoreArgs()...)...)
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

func (s *system) terminateWorkflows() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ids := []string{workflow.ScanID(s.chainName), workflow.PlannerID(s.chainName), workflow.ReconcilerID(s.chainName), workflow.ColdPlannerID(s.chainName), workflow.DrainPlannerID(s.chainName)}
	for _, q := range []string{`SELECT id FROM withdrawals`, `SELECT id FROM sweeps`, `SELECT id FROM cold_moves`, `SELECT id FROM rebalance_moves`, `SELECT id FROM drain_moves`, `SELECT id FROM refills`} {
		rows, err := s.pool.Query(ctx, q)
		if err != nil {
			continue
		}
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				ids = append(ids, id)
			}
		}
		rows.Close()
	}
	for _, id := range ids {
		_ = s.tc.TerminateWorkflow(ctx, id, "", "test finished")
	}
}

// ---- helpers ----

func (s *system) waitFor(timeout time.Duration, what string, f func() bool) {
	s.t.Helper()
	timeout = scaled(timeout)
	start := time.Now()
	dl := start.Add(timeout)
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

// historyLen is the number of history events of a workflow's latest run.
func (s *system) historyLen(id string) int {
	d, err := s.tc.DescribeWorkflowExecution(s.ctx, id, "")
	if err != nil {
		return 0
	}
	return int(d.WorkflowExecutionInfo.HistoryLength)
}

// waitHistory waits until the workflow has written n more history events: it has run again. (A run that continued as new counts as
// progress.)
func (s *system) waitHistory(id string, n int) {
	s.t.Helper()
	base := s.historyLen(id)
	s.waitFor(30*time.Second, fmt.Sprintf("%s to write %d more history events", id, n), func() bool {
		cur := s.historyLen(id)
		return cur >= base+n || cur < base
	})
}

// waitPasses waits for a long-running loop workflow to go round a few more times (each pass writes at least six events).
func (s *system) waitPasses(id string, passes int) { s.t.Helper(); s.waitHistory(id, passes*6) }

// holds asserts that cond stays true for d (a negative check cannot be a condition wait: something that must NOT happen is only
// shown by waiting). d is stretched by QV_E2E_DELAY_SCALE like the delays of the system it watches (not by QV_E2E_TIMEOUT_SCALE: it is a
// duration to wait out, not a limit).
func (s *system) holds(d time.Duration, what string, cond func() bool) {
	s.t.Helper()
	end := time.Now().Add(sdur(d))
	for time.Now().Before(end) {
		if !cond() {
			s.t.Fatalf("%s: stopped being true", what)
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func (s *system) call(method, path string, hdr map[string]string, body any) (int, map[string]any) {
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
	if hdr == nil && method == http.MethodGet {
		hdr = map[string]string{"X-Actor": "ops"} // reads name nobody: the operator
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

func (s *system) newCustomer(id string) common.Address {
	s.t.Helper()
	if code, out := s.call("POST", "/v2/customers", map[string]string{"X-Actor": "ops"}, map[string]any{"id": id}); code != 201 && code != 200 {
		s.t.Fatalf("create customer: %d %v", code, out)
	}
	code, out := s.call("POST", "/v2/customers/"+id+"/deposit-addresses", map[string]string{"X-Actor": "ops"}, map[string]any{"chain": s.chainName})
	if code != 200 {
		s.t.Fatalf("deposit address: %d %v", code, out)
	}
	return common.HexToAddress(out["address"].(string))
}

func (s *system) sendETH(to common.Address, wei *big.Int) { s.mustSend(s.deployer, &to, wei, nil) }

func (s *system) mintUSDT(to common.Address, amt int64) {
	data, err := s.tokABI.Pack("mint", to, big.NewInt(amt))
	if err != nil {
		s.t.Fatal(err)
	}
	s.mustSend(s.deployer, &s.usdt, new(big.Int), data)
}

func (s *system) ethBalance(a common.Address) *big.Int {
	b, err := s.ec.BalanceAt(s.ctx, a, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	return b
}

func (s *system) usdtBalance(a common.Address) *big.Int {
	data, _ := s.tokABI.Pack("balanceOf", a)
	out, err := s.ec.CallContract(s.ctx, ethereum.CallMsg{To: &s.usdt, Data: data}, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	return new(big.Int).SetBytes(out)
}

func (s *system) chainBalance(asset string, a common.Address) *big.Int {
	if asset == "ETH" {
		return s.ethBalance(a)
	}
	return s.usdtBalance(a)
}

// customer balance fields for an asset, as big ints.
func (s *system) balance(customer, asset string) (avail, held, posted *big.Int) {
	s.t.Helper()
	code, out := s.call("GET", "/v2/customers/"+customer+"/balances", nil, nil)
	if code != 200 {
		s.t.Fatalf("balances: %d %v", code, out)
	}
	zero := func() *big.Int { return new(big.Int) }
	avail, held, posted = zero(), zero(), zero()
	for _, b := range out["balances"].([]any) {
		m := b.(map[string]any)
		if m["asset"] == asset {
			avail.SetString(m["available"].(string), 10)
			held.SetString(m["held"].(string), 10)
			posted.SetString(m["posted"].(string), 10)
		}
	}
	return
}

func (s *system) waitAvailable(customer, asset string, want *big.Int, timeout time.Duration) {
	s.t.Helper()
	s.waitFor(timeout, fmt.Sprintf("%s %s available = %s", customer, asset, want), func() bool {
		a, _, _ := s.balance(customer, asset)
		return a.Cmp(want) == 0
	})
}

type wd struct {
	ID, Status, Reason, Tx string
	Code                   int
	Raw                    map[string]any
}

func (s *system) withdraw(actor, key, customer, asset string, to common.Address, amount *big.Int) wd {
	s.t.Helper()
	// A withdrawal's workflow ID is derived from (actor, key). Tests share one
	// Temporal server, so identical keys in two runs would give identical workflow
	// IDs, and a workflow left running by an earlier (killed) run would be joined
	// instead of a new one started. A per-system tag keeps IDs unique.
	key += "~" + s.tag
	code, out := s.call("POST", "/v2/withdrawals", map[string]string{"X-Actor": actor, "Idempotency-Key": key},
		map[string]any{"customer": customer, "asset": asset, "to": to.Hex(), "amount": amount.String()})
	w := wd{Code: code, Raw: out}
	if code == 200 || code == 201 {
		w.ID, _ = out["id"].(string)
		w.Status, _ = out["status"].(string)
	}
	return w
}

func (s *system) getWd(id string) wd {
	s.t.Helper()
	code, out := s.call("GET", "/v2/withdrawals/"+id, nil, nil)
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

// approve fetches the intent the way an approver would, signs its hash, and posts the approval.
func (s *system) approve(actor, id string) (int, map[string]any) {
	s.t.Helper()
	code, in := s.call("GET", "/v2/withdrawals/"+id+"/intent", nil, nil)
	if code != 200 {
		s.t.Fatalf("intent: %d %v", code, in)
	}
	h, err := hex.DecodeString(in["hash"].(string))
	if err != nil {
		s.t.Fatal(err)
	}
	sig := ed25519.Sign(s.approv[actor], h)
	return s.call("POST", "/v2/withdrawals/"+id+"/approvals", map[string]string{"X-Actor": actor},
		map[string]any{"actor": actor, "signature": hex.EncodeToString(sig)})
}

// SIMULATED WebAuthn relying party of the e2e approvers.
const (
	waRPID   = "approve.example.com"
	waOrigin = "https://approve.example.com"
)

// approveWebAuthn is approve for a WebAuthn approver: it asserts over the hash of withdrawal hashFrom's intent (the right one when hashFrom == id) and posts
// the assertion as the approval of withdrawal id.
func (s *system) approveWebAuthn(actor, id, hashFrom string) (int, map[string]any) {
	s.t.Helper()
	code, in := s.call("GET", "/v2/withdrawals/"+hashFrom+"/intent", nil, nil)
	if code != 200 {
		s.t.Fatalf("intent: %d %v", code, in)
	}
	h, err := hex.DecodeString(in["hash"].(string))
	if err != nil {
		s.t.Fatal(err)
	}
	as := s.wa[actor].Assert(h, webauthntest.Options{})
	b64 := base64.RawURLEncoding.EncodeToString
	return s.call("POST", "/v2/withdrawals/"+id+"/approvals", map[string]string{"X-Actor": actor},
		map[string]any{"actor": actor, "webauthn": map[string]string{"credential_id": b64(as.CredentialID), "authenticator_data": b64(as.AuthenticatorData),
			"client_data_json": b64(as.ClientDataJSON), "signature": b64(as.Signature)}})
}

func (s *system) count(query string, args ...any) int {
	var n int
	if err := s.pool.QueryRow(s.ctx, query, args...).Scan(&n); err != nil {
		s.t.Fatalf("%s: %v", query, err)
	}
	return n
}

func (s *system) posted(acct string) *big.Int {
	var p string
	if err := s.pool.QueryRow(s.ctx, `SELECT posted::text FROM ledger_accounts WHERE id=$1`, acct).Scan(&p); err != nil {
		s.t.Fatalf("account %s: %v", acct, err)
	}
	n, _ := new(big.Int).SetString(p, 10)
	return n
}

// reconcileClean waits for Reconcile to come back clean (the scan may still be catching up) and fails with the report otherwise.
func (s *system) reconcileClean() custody.Report {
	s.t.Helper()
	var rep custody.Report
	dl := time.Now().Add(scaled(45 * time.Second))
	for {
		var err error
		rep, err = s.svc.Reconcile(s.ctx)
		if err != nil {
			s.t.Fatal(err)
		}
		if rep.Clean {
			return rep
		}
		if time.Now().After(dl) {
			b, _ := json.MarshalIndent(rep.Failures(), "", "  ")
			s.t.Fatalf("Reconcile is not clean: in flight %d, height %d, cursor %d\n%s", rep.InFlight, rep.Height, rep.ScanCursor, b)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func (s *system) sweepsConfirmed() int {
	return s.count(`SELECT count(*) FROM sweeps WHERE status='confirmed'`)
}

func (s *system) openWork() int {
	return s.count(`SELECT (SELECT count(*) FROM sweeps WHERE status NOT IN ('confirmed','failed')) + (SELECT count(*) FROM withdrawals WHERE status NOT IN ('confirmed','failed')) + (SELECT count(*) FROM cold_moves WHERE status NOT IN ('confirmed','failed')) + (SELECT count(*) FROM rebalance_moves WHERE status NOT IN ('confirmed','failed'))`)
}

// waitIdle waits until no sweep or withdrawal is open.
func (s *system) waitIdle(timeout time.Duration) {
	s.t.Helper()
	s.waitFor(timeout, "no open sweeps or withdrawals", func() bool { return s.openWork() == 0 })
}

func randAddr() common.Address {
	k, _ := crypto.GenerateKey()
	return crypto.PubkeyToAddress(k.PublicKey)
}

func common20(hex string) common.Address { return common.HexToAddress(hex) }

func fileContains(path, sub string) bool {
	b, err := os.ReadFile(path)
	return err == nil && strings.Contains(string(b), sub)
}

func readFile(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

// dump prints the state of everything a stuck money flow could be waiting on.
func (s *system) dump(label string) {
	s.t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "==== state dump: %s ====\n", label)
	q := func(title, sql string) {
		rows, err := s.pool.Query(context.Background(), sql)
		if err != nil {
			fmt.Fprintf(&b, "%s: %v\n", title, err)
			return
		}
		defer rows.Close()
		fmt.Fprintf(&b, "-- %s\n", title)
		for rows.Next() {
			vals, _ := rows.Values()
			fmt.Fprintf(&b, "   %v\n", vals)
		}
	}
	q("withdrawals (id, status, reason, job, tx)", `SELECT id, status, COALESCE(failure_reason,''), COALESCE(job_id,''), COALESCE(tx_hash,'') FROM withdrawals ORDER BY created_at`)
	q("open or parked sweeps (id, status, from, reason)", `SELECT id, status, from_address, COALESCE(failure_reason,'') FROM sweeps WHERE status NOT IN ('confirmed','failed') OR failure_reason IS NOT NULL ORDER BY created_at`)
	q("sign jobs not done (id, status, reject)", `SELECT id, status, COALESCE(reject_reason,'') FROM sign_jobs WHERE status<>'done' ORDER BY created_at`)
	q("open nonce allocations (address, nonce, owner, status)", `SELECT address, nonce, owner_kind||' '||owner_id, status FROM evm_nonce_allocations WHERE status NOT IN ('confirmed','cancelled') ORDER BY address, nonce`)
	q("cold moves (id, status, amount, reason)", `SELECT id, status, amount::text, COALESCE(failure_reason,'') FROM cold_moves ORDER BY created_at`)
	q("rebalances (id, status, from, to, amount, reason)", `SELECT id, status, partition_id, to_partition_id, amount::text, COALESCE(failure_reason,'') FROM rebalance_moves ORDER BY created_at`)
	q("scan cursor", `SELECT chain, next_height FROM chain_cursors`)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, id := range s.openIDs() {
		if d, err := s.tc.DescribeWorkflowExecution(ctx, id, ""); err == nil {
			fmt.Fprintf(&b, "workflow %s: %s on task queue %q (this system's is %q), %d events, %d pending activities\n", id, d.WorkflowExecutionInfo.Status,
				d.ExecutionConfig.GetTaskQueue().GetName(), s.queue, d.WorkflowExecutionInfo.HistoryLength, len(d.PendingActivities))
			for _, pa := range d.PendingActivities {
				fmt.Fprintf(&b, "   pending activity %s attempt %d last failure %v\n", pa.ActivityType.Name, pa.Attempt, pa.LastFailure.GetMessage())
			}
		}
	}
	if head, err := s.ec.BlockNumber(ctx); err == nil {
		fmt.Fprintf(&b, "chain head %d\n", head)
	}
	tail := func(name string, p *proc) {
		if p == nil {
			return
		}
		lines := strings.Split(strings.TrimSpace(readFile(p.log)), "\n")
		if len(lines) > 12 {
			lines = lines[len(lines)-12:]
		}
		fmt.Fprintf(&b, "-- last log lines of %s (%s)\n%s\n", name, p.log, strings.Join(lines, "\n"))
	}
	tail("worker", s.worker)
	tail("gateway", s.gateway)
	s.t.Log(b.String())
}

func (s *system) openIDs() []string {
	var ids []string
	for _, q := range []string{`SELECT id FROM withdrawals WHERE status NOT IN ('confirmed','failed')`, `SELECT id FROM sweeps WHERE status NOT IN ('confirmed','failed')`, `SELECT id FROM cold_moves WHERE status NOT IN ('confirmed','failed')`, `SELECT id FROM rebalance_moves WHERE status NOT IN ('confirmed','failed')`} {
		rows, err := s.pool.Query(context.Background(), q)
		if err != nil {
			continue
		}
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				ids = append(ids, id)
			}
		}
		rows.Close()
	}
	return ids
}

// teeOptsFor is the simulated enclave side of the stack (nil unless QV_CUSTODY_TEE=sim).
func teeOptsFor(o opts) *mpcstack.TEEOpts {
	if !teeMode() {
		return nil
	}
	if o.tee != nil {
		return o.tee
	}
	return &mpcstack.TEEOpts{}
}
