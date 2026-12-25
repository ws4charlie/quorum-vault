package btce2e

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/gateway/chaincheck"
)

// The zone chain check (VB4, docs/runbooks/btc-zone-chain-check.md) on the real stack: each zone party (the gateway and party B's cosigner) has its own
// regtest node, a compose service that follows the lane's bitcoind over P2P only, and its own config names it. The decider checks every first claim
// against it (VB4b): the whole flow in observe counts checks and no mismatch; the gateway in enforce refuses a mismatch and retries while its node is down.
// The direct checks of VB4a call each party's check with real outpoints for the four outcomes a node gives.

// partyNode is one zone party's own bitcoind.
type partyNode struct {
	svc, url, auth string
	rpc            *btc.RPC
}

// partyPortEnv is the compose variable of a party node's fixed host port (docker-compose.yml).
var partyPortEnv = map[string]string{"bitcoind-gateway": "QV_PARTY_NODE_PORT_GATEWAY", "bitcoind-cosigner-b": "QV_PARTY_NODE_PORT_COSIGNER_B"}

// compose runs docker compose in the lane's project (the environment names it, as for the lane's bitcoind).
func compose(t *testing.T, args ...string) []byte {
	t.Helper()
	return composeEnv(t, nil, args...)
}

// composeCmd is docker compose in the repository root (the lane's project, from the environment) with env added.
func composeCmd(env []string, args ...string) *exec.Cmd {
	cmd := exec.Command("docker", append([]string{"compose", "--profile", "btc"}, args...)...)
	cmd.Dir = filepath.Join("..", "..")
	cmd.Env = append(os.Environ(), env...)
	return cmd
}

func composeEnv(t *testing.T, env []string, args ...string) []byte {
	t.Helper()
	cmd := composeCmd(env, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("docker compose %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return out
}

// startPartyNode creates the compose service svc afresh (a node another test left behind may hold a chain the lane's bitcoind no longer has: a reorg
// test would stall waitSynced), on a free host port of its own that stays across a stop and start, writes its cookie into an auth file of the test
// (0600), and waits until the node has the lane's tip. The service stays up for later tests of the lane; `docker compose down` and make btc-down remove it.
func (s *system) startPartyNode(svc string) partyNode {
	t := s.t
	t.Helper()
	port := strconv.Itoa(freePort(t))
	composeEnv(t, []string{partyPortEnv[svc] + "=" + port}, "up", "-d", "--wait", "--no-deps", "--force-recreate", svc) // never touches the lane's bitcoind
	n := partyNode{svc: svc, url: "http://127.0.0.1:" + port, auth: filepath.Join(s.dir, svc+".auth")}
	s.refreshCookie(&n)
	s.waitSynced(n)
	return n
}

// refreshCookie copies the node's current cookie into its auth file, as a mount of the node's data directory would show it: bitcoind writes a new one
// at every start, and the party's client reads the file again when the node refuses the old one (401).
func (s *system) refreshCookie(n *partyNode) {
	t := s.t
	t.Helper()
	var cookie string
	s.waitFor(30*time.Second, n.svc+" wrote its cookie", func() bool {
		out, err := composeCmd(nil, "exec", "-T", n.svc, "cat", "/home/bitcoin/.bitcoin/regtest/.cookie").Output()
		cookie = strings.TrimSpace(string(out))
		return err == nil && strings.Contains(cookie, ":")
	})
	user, pass, _ := strings.Cut(cookie, ":")
	if err := os.WriteFile(n.auth, []byte(cookie+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	n.rpc = btc.NewRPC(n.url, user, pass)
}

// waitSynced waits until the party's node has the lane bitcoind's best block.
func (s *system) waitSynced(n partyNode) {
	s.t.Helper()
	var want, got string
	s.waitFor(60*time.Second, n.svc+" has the lane's tip", func() bool {
		if s.node.root.Call(s.ctx, &want, "getbestblockhash") != nil {
			return false
		}
		return n.rpc.Call(s.ctx, &got, "getbestblockhash") == nil && got == want
	})
}

// chainCheckFile is the btc_chain_check section of the party whose node this is: mode observe, the anchor at 2 confirmations (the core spends at 2),
// budget 5s (budget + the lane's sign_timeout 20s stays under its 30s lease: gateway.CheckChainCheckLease).
func (n partyNode) chainCheckFile() *chaincheck.File {
	return &chaincheck.File{Mode: "observe", RPCURL: n.url, RPCAuthFile: n.auth, AnchorMinConf: 2, InputMinConf: 1, Timeout: "5s", Budget: "5s"}
}

// zoneParty is one party's observer, built from that party's own config file as the process builds it.
type zoneParty struct {
	name string
	node partyNode
	obs  *chaincheck.Observer
}

func (s *system) zoneParties() []zoneParty {
	s.t.Helper()
	var out []zoneParty
	for _, p := range []struct {
		name, path string
		node       partyNode
	}{{"gateway", s.gwPath, s.gwNode}, {"cosigner-b", s.cosPath, s.cosNode}} {
		cfg, err := gateway.LoadConfig(p.path)
		if err != nil {
			s.t.Fatal(err)
		}
		if cfg.ChainCheck.Mode != chaincheck.ModeObserve || cfg.ChainCheck.RPCURL != p.node.url {
			s.t.Fatalf("%s's config does not name its own node in observe: %s", p.name, cfg.ChainCheck)
		}
		o, err := chaincheck.Open(s.ctx, p.name, cfg.ChainCheck, nil)
		if err != nil {
			s.t.Fatal(err)
		}
		out = append(out, zoneParty{p.name, p.node, o})
	}
	if out[0].node.url == out[1].node.url {
		s.t.Fatal("the two parties share a node")
	}
	return out
}

// jobInputs is the inputs of the withdrawal's broadcast attempt, as its sign jobs pinned them.
func (s *system) jobInputs(withdrawal string) []chaincheck.Input {
	s.t.Helper()
	var raw []byte
	if err := s.pool.QueryRow(s.ctx, `SELECT payload FROM btc_attempts WHERE chain=$1 AND owner_id=$2 AND broadcast_at IS NOT NULL ORDER BY created_at DESC LIMIT 1`,
		s.chain, withdrawal).Scan(&raw); err != nil {
		s.t.Fatal(err)
	}
	p, err := btc.DecodePayload(raw)
	if err != nil {
		s.t.Fatal(err)
	}
	ins, err := chaincheck.InputsOf(p, s.acct, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	return ins
}

func metricsOf(o *chaincheck.Observer) string {
	var b bytes.Buffer
	o.WriteMetrics(&b)
	return b.String()
}

// processMetrics is what a party's PROCESS exports of the chain check: the gateway's textfile sibling (written every 15s) or the cosigner's /metrics.
func (s *system) processMetrics(party string) string {
	if party == "gateway" {
		b, _ := os.ReadFile(strings.TrimSuffix(s.gwMetrics, ".prom") + "-chaincheck.prom")
		return string(b)
	}
	resp, err := http.Get(s.cosMetrics)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// seriesValue is the value of one series in a metrics text, -1 when it is not there.
func seriesValue(text, series string) int64 {
	for _, line := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(line, series+" "); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err == nil {
				return n
			}
		}
	}
	return -1
}

// logHas reports whether one line of a process log has every one of parts.
func logHas(path string, parts ...string) bool {
	b, _ := os.ReadFile(path)
	for _, line := range strings.Split(string(b), "\n") {
		all := true
		for _, p := range parts {
			all = all && strings.Contains(line, p)
		}
		if all {
			return true
		}
	}
	return false
}

// TestWithdrawalZoneChainCheckObserve: the whole flow with both parties in observe, then the direct checks.
//   - The flow (VB4b): a withdrawal is signed and broadcast while each party's decider checks the inputs it claims first against its own node. Each
//     PROCESS's metrics show checks run (ok > 0) and no mismatch.
//   - The direct checks (VB4a-fix0): per party, against that party's own node, with the withdrawal's real outpoints: a good pin is ok, a pin one sat off
//     is value_mismatch, a spent outpoint is missing, and that party's node stopped is chain_unavailable; each result and the party's metric asserted.
func TestWithdrawalZoneChainCheckObserve(t *testing.T) {
	s := withdrawalSystem(t, opts{chainCheck: true, anchorMode: true}, 5_000_000, 20_000_000)
	s.fundHot(5_000_000) // two hot outputs: the withdrawal below spends both, the anchor and one more

	// Both processes loaded their own section and started in observe; their probe reaches their own node.
	logs := map[string]string{"gateway": s.gateway.log, "cosigner-b": filepath.Join(s.mpc.Dir, "cosigner.log")}
	for name, log := range logs {
		s.waitFor(30*time.Second, name+" logs the chain check mode", func() bool { return fileContains(log, "mode=observe") })
		if fileContains(log, "ALERT zone chain check") {
			t.Fatalf("%s's probe cannot reach its own node", name)
		}
	}
	parties := s.zoneParties()
	t.Cleanup(func() { // later tests of the lane find the nodes running (startPartyNode would start them too)
		composeCmd(nil, "start", "bitcoind-gateway", "bitcoind-cosigner-b").Run()
	})

	for _, p := range parties { // each party's node has the funding blocks before the flow claims them (a node behind would see too few confirmations)
		s.waitSynced(p.node)
	}
	dest := s.node.fresh()
	w := s.withdraw("ini", "k1", "c1", dest, 7_000_000)
	if w.Code != 201 {
		t.Fatalf("request: %d %v", w.Code, w.Raw)
	}
	s.waitWd(w.ID, "broadcast", 60*time.Second)
	// The flow ran the check in both processes: checks counted, none a mismatch, the node available.
	for _, p := range parties {
		ok := fmt.Sprintf(`qv_zone_chain_check_total{party=%q,result="ok"}`, p.name)
		s.waitFor(30*time.Second, p.name+"'s process counts its checks", func() bool { return seriesValue(s.processMetrics(p.name), ok) > 0 })
		m := s.processMetrics(p.name)
		for _, r := range chaincheck.Mismatches {
			if v := seriesValue(m, fmt.Sprintf(`qv_zone_chain_check_mismatch_total{party=%q,reason=%q}`, p.name, r)); v != 0 {
				t.Fatalf("%s: %s %d in the flow, want 0:\n%s", p.name, r, v, m)
			}
		}
		if v := seriesValue(m, fmt.Sprintf(`qv_zone_chain_check_total{party=%q,result="chain_unavailable"}`, p.name)); v != 0 {
			t.Fatalf("%s: chain_unavailable %d in the flow:\n%s", p.name, v, m)
		}
		t.Logf("%s: %d checks ok in the flow", p.name, seriesValue(m, ok))
	}
	ins := s.jobInputs(w.ID) // real outpoints with their real pins; the spend is only in the mempool, which the check does not read
	if len(ins) != 2 || !ins[0].Anchor || ins[1].Anchor {
		t.Fatalf("inputs %+v: want the anchor and one more", ins)
	}
	want := func(p zoneParty, got []chaincheck.Result, reasons ...chaincheck.Reason) {
		t.Helper()
		if len(got) != len(reasons) {
			t.Fatalf("%s: %d results, want %d", p.name, len(got), len(reasons))
		}
		for i, r := range got {
			if r.Reason != reasons[i] {
				t.Fatalf("%s: %s: %s, want %s (%v)", p.name, r.Input.Outpoint(), r.Reason, reasons[i], r.Err)
			}
		}
	}

	// 1. good pins: ok (both inputs, the anchor at anchor_min_conf). 2. the anchor's pin one sat off: value_mismatch.
	bad := ins[0]
	bad.ValueSats++
	for _, p := range parties {
		s.waitSynced(p.node)
		want(p, p.obs.Observe(s.ctx, w.ID, ins), chaincheck.ResultOK, chaincheck.ResultOK)
		want(p, p.obs.Observe(s.ctx, w.ID, []chaincheck.Input{bad}), chaincheck.ValueMismatch)
	}
	// 3. missing: once the withdrawal is in a block its inputs are spent, and each party's own node has followed the chain.
	s.settle(w.ID)
	if got := s.received(dest, 1); got != 7_000_000 {
		t.Fatalf("the destination received %d", got)
	}
	for _, p := range parties {
		s.waitSynced(p.node)
		res := p.obs.Observe(s.ctx, w.ID, ins[:1])
		want(p, res, chaincheck.Missing)
		if res[0].Pending { // observe: a mismatch at once (the lag grace is enforce's only)
			t.Fatalf("%s: missing pending in observe: %+v", p.name, res[0])
		}
	}
	// 4. chain_unavailable: stop one party's node at a time. Only that party sees it (each checks its own node, none is shared); its process's probe raises
	// the ALERT line too.
	for i, p := range parties {
		compose(t, "stop", p.node.svc)
		want(p, p.obs.Observe(context.Background(), w.ID, ins[1:]), chaincheck.ChainUnavailable)
		if i == 0 {
			if err := parties[1].obs.Probe(s.ctx); err != nil {
				t.Fatalf("%s's node is unavailable while only %s's is stopped: %v", parties[1].name, p.name, err)
			}
		}
		log := logs[p.name]
		s.waitFor(90*time.Second, p.name+"'s probe reports its stopped node", func() bool { return fileContains(log, "ALERT zone chain check: the party") })
	}

	// The metric of each party: one of each outcome above, and its node unavailable.
	for _, p := range parties {
		m := metricsOf(p.obs)
		for _, line := range []string{
			fmt.Sprintf(`qv_zone_chain_check_total{party=%q,result="ok"} 2`, p.name),
			fmt.Sprintf(`qv_zone_chain_check_total{party=%q,result="value_mismatch"} 1`, p.name),
			fmt.Sprintf(`qv_zone_chain_check_total{party=%q,result="missing"} 1`, p.name),
			fmt.Sprintf(`qv_zone_chain_check_total{party=%q,result="chain_unavailable"} 1`, p.name),
			fmt.Sprintf(`qv_zone_chain_check_total{party=%q,result="script_mismatch"} 0`, p.name),
			fmt.Sprintf(`qv_zone_chain_check_mismatch_total{party=%q,reason="value_mismatch"} 1`, p.name),
			fmt.Sprintf(`qv_zone_chain_check_mismatch_total{party=%q,reason="missing"} 1`, p.name),
			fmt.Sprintf(`qv_zone_chain_check_mismatch_total{party=%q,reason="script_mismatch"} 0`, p.name),
			fmt.Sprintf(`qv_zone_chain_check_mismatch_total{party=%q,reason="too_few_confirmations"} 0`, p.name),
			fmt.Sprintf(`qv_zone_chain_check_unavailable{party=%q} 1`, p.name),
		} {
			if !strings.Contains(m, line+"\n") {
				t.Fatalf("%s: no %q in\n%s", p.name, line, m)
			}
		}
	}
	s.ledgerOK()
}

// TestWithdrawalZoneChainCheckEnforce: the gateway in enforce with lag_grace 60s (its cosigner in observe).
//   - The gateway's node behind: cut off from the network while the hot wallet is funded, it has no such outputs (missing). The withdrawal waits (a
//     retry within lag_grace), nothing is refused or dropped; the node catches up and the same withdrawal is signed and confirmed.
//   - The node behind past lag_grace: the withdrawal is refused with zone_chain_check: missing, nothing is signed, the money is released.
//   - The gateway's node stopped: the next withdrawal is a retry (chain_unavailable), never a refusal, with an ALERT. The node starts again (with a new
//     cookie, which the gateway reads on the 401) and the same withdrawal is signed and confirmed.
func TestWithdrawalZoneChainCheckEnforce(t *testing.T) {
	s := newSystem(t, opts{withdraw: true, chainCheck: true, anchorMode: true, gwChainCheck: "enforce", gwLagGrace: "60s"})
	s.cf.Withdrawal.HotWait = "3m"
	gw := s.gwNode
	s.waitFor(30*time.Second, "the gateway logs mode enforce", func() bool { return fileContains(s.gateway.log, "mode=enforce") })
	offline := func(on bool) {
		t.Helper()
		if err := gw.rpc.Call(s.ctx, nil, "setnetworkactive", !on); err != nil {
			t.Fatal(err)
		}
		if on {
			s.waitFor(30*time.Second, "the gateway's node is offline", func() bool {
				var n int
				return gw.rpc.Call(s.ctx, &n, "getconnectioncount") == nil && n == 0
			})
		} else {
			s.waitSynced(gw)
		}
	}

	// 1. The node behind within lag_grace: a wait, then signed.
	offline(true)
	s.fundHot(5_000_000)
	s.deposit("c1", 20_000_000)
	dest1 := s.node.fresh()
	w1 := s.withdraw("ini", "k1", "c1", dest1, 3_000_000)
	if w1.Code != 201 {
		t.Fatalf("request: %d %v", w1.Code, w1.Raw)
	}
	s.waitFor(60*time.Second, "the gateway retries the job (missing, within lag_grace)", func() bool {
		return logHas(s.gateway.log, `"outcome":"retry"`, "missing until")
	})
	if !logHas(s.gateway.log, "the party's node may be behind (enforce: retried until lag_grace ends)") {
		t.Fatal("no log line for the lagging node")
	}
	offline(false)
	s.waitWd(w1.ID, "broadcast", 120*time.Second)
	s.settle(w1.ID)
	if got := s.received(dest1, 1); got != 3_000_000 {
		t.Fatalf("the destination received %d", got)
	}
	if n := s.count(`SELECT count(*) FROM sign_jobs WHERE status='rejected'`); n != 0 {
		t.Fatalf("%d jobs refused while the node was behind", n)
	}
	if v := seriesValue(s.processMetrics("gateway"), `qv_zone_chain_check_mismatch_total{party="gateway",reason="missing"}`); v != 0 {
		t.Fatalf("a pending missing counted as a mismatch: %v", v)
	}

	// 2. The node behind past lag_grace: refused. The withdrawal needs the new coin (more than w1's change), which the cut-off node does not have.
	offline(true)
	s.fundHot(5_000_000)
	avail := s.available("c1").Int64()
	wf := s.withdraw("ini", "kf", "c1", s.node.fresh(), 4_000_000)
	if wf.Code != 201 {
		t.Fatalf("request: %d %v", wf.Code, wf.Raw)
	}
	got := s.waitWd(wf.ID, "failed", 180*time.Second)
	if !strings.Contains(got.Reason, "zone_chain_check: missing") {
		t.Fatalf("refused for another reason: %q", got.Reason)
	}
	if !logHas(s.gateway.log, "ALERT zone chain check mismatch (enforce: refused)", "missing") {
		t.Fatal("no ALERT line for the refusal")
	}
	s.waitFor(30*time.Second, "the gateway's process counts the mismatch", func() bool {
		return seriesValue(s.processMetrics("gateway"), `qv_zone_chain_check_mismatch_total{party="gateway",reason="missing"}`) >= 1
	})
	if a := s.available("c1").Int64(); a != avail {
		t.Fatalf("customer has %d after the refusal, had %d", a, avail)
	}

	// 3. The node back on the network; then stopped: a retry, not a refusal.
	offline(false)
	compose(t, "stop", gw.svc)
	t.Cleanup(func() { // later tests of the lane find the node running
		composeCmd(nil, "start", gw.svc).Run()
	})
	dest := s.node.fresh()
	w2 := s.withdraw("ini", "k2", "c1", dest, 3_000_000)
	if w2.Code != 201 {
		t.Fatalf("request: %d %v", w2.Code, w2.Raw)
	}
	s.waitFor(60*time.Second, "the gateway retries the job (chain_unavailable)", func() bool {
		return logHas(s.gateway.log, `"outcome":"retry"`, "chain_unavailable")
	})
	if !logHas(s.gateway.log, "ALERT zone chain check: the party's node cannot answer") {
		t.Fatal("no ALERT for the stopped node")
	}
	if st := s.getWd(w2.ID).Status; st == "failed" || st == "broadcast" {
		t.Fatalf("withdrawal %s while the gateway's node is down", st)
	}
	if n := s.count(`SELECT count(*) FROM sign_jobs WHERE status='rejected' AND reject_reason LIKE '%chain_unavailable%'`); n != 0 {
		t.Fatalf("%d jobs refused for chain_unavailable: it is a retry", n)
	}

	// 4. The node starts again (a new cookie); the gateway reads the auth file again on the 401 and the job signs at its next try.
	compose(t, "start", gw.svc)
	s.refreshCookie(&gw)
	s.waitSynced(gw)
	s.waitWd(w2.ID, "broadcast", 120*time.Second)
	s.settle(w2.ID)
	if got := s.received(dest, 1); got != 3_000_000 {
		t.Fatalf("the destination received %d", got)
	}
	s.ledgerOK()
}
