package btce2e

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/gateway/chaincheck"
)

// The zone chain check in mode observe (VB4a, docs/runbooks/btc-zone-chain-check.md) on the real stack: each zone party (the gateway and party B's cosigner)
// has its own regtest node, a compose service that follows the lane's bitcoind over P2P only, and its own config names it. The decider does not call the
// check yet (VB4b), so the test calls each party's observer directly, built from that party's own config file, with real outpoints of a withdrawal.

// partyNode is one zone party's own bitcoind.
type partyNode struct {
	svc, url, auth string
	rpc            *btc.RPC
}

// compose runs docker compose in the lane's project (the environment names it, as for the lane's bitcoind).
func compose(t *testing.T, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("docker", append([]string{"compose", "--profile", "btc"}, args...)...)
	cmd.Dir = filepath.Join("..", "..")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("docker compose %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return out
}

// startPartyNode starts (or finds running) the compose service svc, writes its cookie into an auth file of the test (0600), and waits until the node has
// the lane's tip. The service stays up for later tests of the lane; `docker compose down` and make btc-down remove it.
func (s *system) startPartyNode(svc string) partyNode {
	t := s.t
	t.Helper()
	compose(t, "up", "-d", "--wait", "--no-deps", svc) // never touches the lane's bitcoind
	hostPort := strings.TrimSpace(string(compose(t, "port", svc, "18443")))
	if hostPort == "" || !strings.Contains(hostPort, ":") {
		t.Fatalf("%s: no published RPC port (%q)", svc, hostPort)
	}
	cookie := strings.TrimSpace(string(compose(t, "exec", "-T", svc, "cat", "/home/bitcoin/.bitcoin/regtest/.cookie")))
	user, pass, ok := strings.Cut(cookie, ":")
	if !ok {
		t.Fatalf("%s: no user:password in the cookie", svc)
	}
	auth := filepath.Join(s.dir, svc+".auth")
	if err := os.WriteFile(auth, []byte(cookie+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	n := partyNode{svc: svc, url: "http://" + strings.Replace(hostPort, "0.0.0.0", "127.0.0.1", 1), auth: auth}
	n.rpc = btc.NewRPC(n.url, user, pass)
	s.waitSynced(n)
	return n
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

// chainCheckFile is the btc_chain_check section of the party whose node this is: mode observe, the anchor at 2 confirmations (the core spends at 2).
func (n partyNode) chainCheckFile() *chaincheck.File {
	return &chaincheck.File{Mode: "observe", RPCURL: n.url, RPCAuthFile: n.auth, AnchorMinConf: 2, InputMinConf: 1, Timeout: "5s"}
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
		o, err := chaincheck.Open(p.name, cfg.ChainCheck, nil)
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

// TestWithdrawalZoneChainCheckObserve calls the check directly (VB4a-fix0: no flow calls it before VB4b, so a whole-flow "zero mismatches" would hold with
// zero checks run). Per party, against that party's own node, with real outpoints a withdrawal produced: a good pin is ok, a pin one sat off is
// value_mismatch, a spent outpoint is missing, and that party's node stopped is chain_unavailable; each result is asserted and so is the party's metric.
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
		cmd := exec.Command("docker", "compose", "--profile", "btc", "start", "bitcoind-gateway", "bitcoind-cosigner-b")
		cmd.Dir = filepath.Join("..", "..")
		cmd.Run()
	})

	dest := s.node.fresh()
	w := s.withdraw("ini", "k1", "c1", dest, 7_000_000)
	if w.Code != 201 {
		t.Fatalf("request: %d %v", w.Code, w.Raw)
	}
	s.waitWd(w.ID, "broadcast", 60*time.Second)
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
		want(p, p.obs.Observe(s.ctx, w.ID, ins[:1]), chaincheck.Missing)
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
