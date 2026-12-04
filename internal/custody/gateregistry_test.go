package custody

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/gatecred"
	"github.com/ws4charlie/quorum-vault/internal/partition"
	"github.com/ws4charlie/quorum-vault/internal/pki"
)

// threeShards gives the harness three hot shards with the sweep destination on the last, so that shard 0 (the harness's Gate wallet) and shard 1 can be Gate's and
// Vault keeps shard 2.
func (g *gateEnv) threeShards(t *testing.T) {
	t.Helper()
	cfg := g.s.Cfg
	for len(cfg.HotShards) < 3 {
		cfg.HotShards = append(cfg.HotShards, common.BigToAddress(big.NewInt(int64(0x1000+len(cfg.HotShards)))))
	}
	for _, sym := range cfg.AssetList {
		for i := 1; i < 3; i++ {
			cfg.EVM.HotAddresses[cfg.PartitionKey(sym, i).String()] = cfg.HotShards[i]
		}
	}
	cfg.SinkShard = 2
}

func asClient(ctx context.Context, cert string) context.Context {
	return auth.WithPrincipal(ctx, &auth.Principal{Sub: "agentgate", Service: true, Cert: cert, Roles: []auth.Role{auth.Gate}})
}

func (g *gateEnv) inTx(t *testing.T, f func(tx pgx.Tx) error) {
	t.Helper()
	if err := InTx(context.Background(), g.s.Pool, f); err != nil {
		t.Fatal(err)
	}
}

func clientName(t *testing.T, slug string) string {
	t.Helper()
	n, err := GateClientName(slug)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// sign calls the signing API's service as the client (no TLS: the principal is set directly) and returns the status and refusal code.
func (g *gateEnv) sign(t *testing.T, cert, id string, nonce byte) (int, string) {
	t.Helper()
	var req GateRequest
	if err := json.Unmarshal(g.body(t, g.cred(id, 100, nil), g.typed(t, 100, nonce)), &req); err != nil {
		t.Fatal(err)
	}
	status, b := g.s.GateSign(asClient(context.Background(), cert), req, nil)
	var rf GateRefusal
	_ = json.Unmarshal(b, &rf)
	return status, rf.Code
}

func (g *gateEnv) requests(t *testing.T) int {
	t.Helper()
	var n int
	if err := g.s.Pool.QueryRow(context.Background(), `SELECT count(*) FROM gate_requests`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Guard: a Gate certificate takes only its own wallets. Client A's wallet is refused for client B, for an unregistered client and for a disabled wallet or client; a
// token without the gate role is refused as before. None of these refusals is stored, so they cannot take a credential_id.
func TestGateRegistryBindsClientsToTheirWallets(t *testing.T) {
	g := gateWorld(t)
	g.threeShards(t)
	ctx := context.Background()
	a, b, stranger := clientName(t, "alpha"), clientName(t, "beta"), clientName(t, "stranger")
	part := g.s.Cfg.PartitionKey(x402Asset, 0).String()
	g.inTx(t, func(tx pgx.Tx) error {
		for _, c := range []string{a, b} {
			if _, err := g.s.RegisterGateClient(ctx, tx, c, "test"); err != nil {
				return err
			}
		}
		_, err := g.s.RegisterGateWallet(ctx, tx, GateWalletReg{ID: gateWallet, Name: "alpha-main", Chain: g.s.Cfg.Chain, Partition: part, Client: a}, "test")
		return err
	})
	const id = "0b6c1d52-8a4f-4e17-b3d9-5f2a7c9e2b01"
	// the owner is served (the request is placed: the zone has not answered yet)
	if st, code := g.sign(t, a, id, 1); st != 503 || code != "retry_later" {
		t.Fatalf("the owner: %d %s", st, code)
	}
	before := g.requests(t)
	// another registered client, an unregistered one, and the legacy name (registered by nobody here, and the DB row of the wallet says alpha)
	for name, c := range map[string]string{"another registered client": b, "legacy client": LegacyGateClient} {
		if st, code := g.sign(t, c, "0b6c1d52-8a4f-4e17-b3d9-5f2a7c9e2b02", 2); st != 403 || code != "wallet_not_gate_governed" {
			t.Errorf("%s asking for alpha's wallet: %d %s", name, st, code)
		}
	}
	if st, code := g.sign(t, stranger, "0b6c1d52-8a4f-4e17-b3d9-5f2a7c9e2b03", 3); st != 403 || code != "client_not_authorized" {
		t.Errorf("an unregistered client: %d %s", st, code)
	}
	if n := g.requests(t); n != before {
		t.Errorf("a refused request left %d rows (%d before)", n, before)
	}
	// a disabled wallet is refused, and served again when re-enabled
	g.inTx(t, func(tx pgx.Tx) error { return g.s.SetGateWalletStatus(ctx, tx, gateWallet, "disabled", "test") })
	if st, code := g.sign(t, a, "0b6c1d52-8a4f-4e17-b3d9-5f2a7c9e2b04", 4); st != 403 || code != "wallet_not_gate_governed" {
		t.Errorf("a disabled wallet: %d %s", st, code)
	}
	if g.s.GateShard(0) == false {
		t.Error("a disabled Gate wallet's shard stopped being Gate's")
	}
	g.inTx(t, func(tx pgx.Tx) error { return g.s.SetGateWalletStatus(ctx, tx, gateWallet, "active", "test") })
	if st, code := g.sign(t, a, "0b6c1d52-8a4f-4e17-b3d9-5f2a7c9e2b05", 5); st != 503 || code != "retry_later" {
		t.Errorf("a re-enabled wallet: %d %s", st, code)
	}
	// a disabled client is refused on every wallet
	g.inTx(t, func(tx pgx.Tx) error { return g.s.SetGateClientStatus(ctx, tx, a, "disabled", "test") })
	if st, code := g.sign(t, a, "0b6c1d52-8a4f-4e17-b3d9-5f2a7c9e2b06", 6); st != 403 || code != "client_not_authorized" {
		t.Errorf("a disabled client: %d %s", st, code)
	}
	// the route: a token without the gate role, with the certificate, is refused as before; a certificate name that is no Gate's too
	noRole := gateToken
	noRole.Roles = []string{"operator"}
	if w := g.call("POST", "/v2/gate/signatures", noRole, "agentgate", g.body(t, g.cred("0b6c1d52-8a4f-4e17-b3d9-5f2a7c9e2b07", 100, nil), g.typed(t, 100, 7))); w.Code != 403 {
		t.Errorf("without the gate role: %d %s", w.Code, w.Body)
	}
	if w := g.call("POST", "/v2/gate/signatures", gateToken, "guardian", g.body(t, g.cred("0b6c1d52-8a4f-4e17-b3d9-5f2a7c9e2b08", 100, nil), g.typed(t, 100, 8))); w.Code != 403 {
		t.Errorf("another service's certificate: %d %s", w.Code, w.Body)
	}
}

func TestGateClientAndWalletValidation(t *testing.T) {
	g := gateWorld(t)
	g.threeShards(t)
	ctx := context.Background()
	for _, slug := range []string{"", "Upper", "has space", "under_score", strings.Repeat("a", 33)} {
		if _, err := GateClientName(slug); err == nil {
			t.Errorf("slug %q accepted", slug)
		}
	}
	for _, slug := range []string{"a", "gate-1", strings.Repeat("a", 32)} {
		n, err := GateClientName(slug)
		if err != nil || !IsGateCertName(n) {
			t.Errorf("slug %q: %v", slug, err)
		}
	}
	for _, name := range []string{pki.ID(pki.ZoneSigning, "agentgate-x"), pki.ID(pki.ZoneBusiness, "agentgate-"), pki.ID(pki.ZoneBusiness, "agentgate-UP"), pki.ID(pki.ZoneBusiness, "guardian"), "business/agentgate-x"} {
		if IsGateCertName(name) {
			t.Errorf("%q is taken for a Gate certificate", name)
		}
	}
	if !IsGateCertName(LegacyGateClient) {
		t.Error("the legacy name is no Gate certificate")
	}
	part := g.s.Cfg.PartitionKey(x402Asset, 0).String()
	cl := clientName(t, "v")
	g.inTx(t, func(tx pgx.Tx) error { _, err := g.s.RegisterGateClient(ctx, tx, cl, "test"); return err })
	bad := map[string]GateWalletReg{
		"not a UUID":              {ID: "nope", Name: "w", Chain: g.s.Cfg.Chain, Partition: part, Client: cl},
		"a UUIDv1":                {ID: "5f0c7a1e-3b2d-1c8e-9a6f-1d2e3f4a5b6c", Name: "w", Chain: g.s.Cfg.Chain, Partition: part, Client: cl},
		"upper case":              {ID: strings.ToUpper(gateWallet), Name: "w", Chain: g.s.Cfg.Chain, Partition: part, Client: cl},
		"a bad name":              {ID: gateWallet, Name: "Bad Name", Chain: g.s.Cfg.Chain, Partition: part, Client: cl},
		"not a partition":         {ID: gateWallet, Name: "w", Chain: g.s.Cfg.Chain, Partition: "nope", Client: cl},
		"not a hot partition":     {ID: gateWallet, Name: "w", Chain: g.s.Cfg.Chain, Partition: "qv-us/other/USDC/hot/omnibus/1", Client: cl},
		"another chain":           {ID: gateWallet, Name: "w", Chain: "other-chain", Partition: part, Client: cl},
		"no client name":          {ID: gateWallet, Name: "w", Chain: g.s.Cfg.Chain, Partition: part, Client: "agentgate"},
		"an address not in lower": {ID: gateWallet, Name: "w", Chain: g.s.Cfg.Chain, Partition: part, Client: cl, Address: ptr("0xABCDEF0123456789012345678901234567890123")},
	}
	for name, w := range bad {
		err := InTx(ctx, g.s.Pool, func(tx pgx.Tx) error { _, e := g.s.RegisterGateWallet(ctx, tx, w, "test"); return e })
		if err == nil || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a wallet bound to a client nobody registered is refused by the database
	err := InTx(ctx, g.s.Pool, func(tx pgx.Tx) error {
		_, e := g.s.RegisterGateWallet(ctx, tx, GateWalletReg{ID: gateWallet, Name: "w", Chain: g.s.Cfg.Chain, Partition: part, Client: clientName(t, "unregistered")}, "test")
		return e
	})
	if err == nil {
		t.Error("a wallet of an unregistered client")
	}
	if err := InTx(ctx, g.s.Pool, func(tx pgx.Tx) error {
		_, e := g.s.RegisterGateClient(ctx, tx, "spiffe://quorumvault/business/guardian", "test")
		return e
	}); err == nil {
		t.Error("a non-Gate certificate registered as a Gate client")
	}
}

func ptr(s string) *string { return &s }

// The importer: the config's wallets go into the database once, bound to the legacy client, audited; a second run changes nothing; a row that differs is reported and kept.
func TestGateImportIsIdempotentAndNeverOverwrites(t *testing.T) {
	g := gateWorld(t)
	g.threeShards(t)
	ctx := context.Background()
	rep, err := g.s.ImportGateConfig(ctx, nil)
	if err != nil || len(rep.Registered) != 1 || rep.Registered[0] != gateWallet {
		t.Fatalf("first import: %+v %v", rep, err)
	}
	count := func(typ string) int {
		var n int
		if err := g.s.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE topic = 'qv.audit' AND payload->>'type' = $1`, typ).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count("gate.wallet_registered") != 1 || count("gate.client_registered") != 1 {
		t.Errorf("audit: wallet %d client %d", count("gate.wallet_registered"), count("gate.client_registered"))
	}
	var client, status string
	if err := g.s.Pool.QueryRow(ctx, `SELECT gate_client, status FROM gate_wallets WHERE wallet_id = $1`, gateWallet).Scan(&client, &status); err != nil || client != LegacyGateClient || status != "active" {
		t.Fatalf("row: %q %q %v", client, status, err)
	}
	rep, err = g.s.ImportGateConfig(ctx, nil)
	if err != nil || len(rep.Registered) != 0 || len(rep.Present) != 1 || len(rep.Conflicts) != 0 {
		t.Errorf("second import: %+v %v", rep, err)
	}
	if count("gate.wallet_registered") != 1 || count("gate.client_registered") != 1 {
		t.Error("the second import wrote audit events")
	}
	// an operator disabled it; the config still lists it: the import does not re-enable it
	g.inTx(t, func(tx pgx.Tx) error { return g.s.SetGateWalletStatus(ctx, tx, gateWallet, "disabled", "test") })
	if _, err := g.s.ImportGateConfig(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := g.s.Pool.QueryRow(ctx, `SELECT status FROM gate_wallets WHERE wallet_id = $1`, gateWallet).Scan(&status); err != nil || status != "disabled" {
		t.Errorf("the import changed a disabled wallet: %q %v", status, err)
	}
	// a config entry that differs from the row: reported, the row stands
	other := g.s.Cfg.PartitionKey(x402Asset, 1).String()
	g.s.Cfg.Gate.Wallets[gateWallet] = GateWallet{ID: gateWallet, Partition: other, Asset: x402Asset}
	rep, err = g.s.ImportGateConfig(ctx, nil)
	if err != nil || len(rep.Conflicts) != 1 {
		t.Fatalf("conflict: %+v %v", rep, err)
	}
	var part string
	if err := g.s.Pool.QueryRow(ctx, `SELECT partition FROM gate_wallets WHERE wallet_id = $1`, gateWallet).Scan(&part); err != nil || part == other {
		t.Errorf("the registry row was overwritten: %q %v", part, err)
	}
}

// The database holds the rules: no delete, status moves only between active and disabled, nothing else changes, one address per chain.
func TestGateRegistryRulesInTheDatabase(t *testing.T) {
	g := gateWorld(t)
	g.threeShards(t)
	ctx := context.Background()
	if _, err := g.s.ImportGateConfig(ctx, nil); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`DELETE FROM gate_wallets`, `DELETE FROM gate_clients`, `TRUNCATE gate_wallets`,
		`UPDATE gate_wallets SET gate_client = 'x'`, `UPDATE gate_wallets SET partition = 'x'`, `UPDATE gate_wallets SET name = 'x'`, `UPDATE gate_wallets SET org = 'x'`,
		`UPDATE gate_wallets SET status = 'deleted'`,
		`UPDATE gate_clients SET registered_at = now() - interval '1 day' WHERE registered_at IS NOT NULL`, `UPDATE gate_clients SET org = 'x' WHERE registered_at IS NOT NULL`,
		`INSERT INTO gate_wallets (wallet_id, org, name, chain, partition, gate_client, created_by, status) VALUES ('11111111-1111-4111-8111-111111111111', 'o', 'n', 'c', 'p', '` + LegacyGateClient + `', 'x', 'disabled')`,
	} {
		if _, err := g.s.Pool.Exec(ctx, q); err == nil {
			t.Errorf("accepted: %s", q)
		}
	}
	// the address is set once, and unique per chain
	if _, err := g.s.Pool.Exec(ctx, `UPDATE gate_wallets SET address = '0x`+strings.Repeat("a", 40)+`' WHERE wallet_id = $1`, gateWallet); err != nil {
		t.Fatal(err)
	}
	if _, err := g.s.Pool.Exec(ctx, `UPDATE gate_wallets SET address = '0x`+strings.Repeat("b", 40)+`' WHERE wallet_id = $1`, gateWallet); err == nil {
		t.Error("the address was changed")
	}
	part := g.s.Cfg.PartitionKey(x402Asset, 1).String()
	err := InTx(ctx, g.s.Pool, func(tx pgx.Tx) error {
		_, err := g.s.RegisterGateWallet(ctx, tx, GateWalletReg{ID: "22222222-2222-4222-8222-222222222222", Name: "second", Chain: g.s.Cfg.Chain, Partition: part, Client: LegacyGateClient, Address: ptr("0x" + strings.Repeat("a", 40))}, "test")
		return err
	})
	if err == nil {
		t.Error("a second wallet took the address of the first on the same chain")
	}
}

// ---- V10 fix1: the registry must not put a Gate on a shard Vault uses, and every flow that picks shards asks the registry ----

func (s *Service) registerForTest(t *testing.T, id, name, part string) error {
	t.Helper()
	ctx := context.Background()
	return InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := s.RegisterGateClient(ctx, tx, LegacyGateClient, "test"); err != nil {
			return err
		}
		_, err := s.RegisterGateWallet(ctx, tx, GateWalletReg{ID: id, Name: name, Chain: s.Cfg.Chain, Partition: part, Client: LegacyGateClient}, "test")
		return err
	})
}

func TestRegisterGateWalletRefusesShardsVaultUses(t *testing.T) {
	s, cfg := newGateShardSvc(t)
	p := func(sym string, i int) string { return cfg.PartitionKey(sym, i).String() }
	const idA, idB, idC = "aaaaaaaa-0000-4000-8000-0000000000a1", "aaaaaaaa-0000-4000-8000-0000000000a2", "aaaaaaaa-0000-4000-8000-0000000000a3"
	refused := func(what, id, part, contains string) {
		t.Helper()
		err := s.registerForTest(t, id, "w-"+id[len(id)-2:], part)
		if err == nil || !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), contains) {
			t.Errorf("%s: %v, want ErrInvalid containing %q", what, err, contains)
		}
	}
	sink := cfg.SinkShard
	refused("the sweep destination", idA, p("USDT", sink), "sweep destination")
	// a shard with rebalance targets or cold limits in the config
	for i := 0; i < 2; i++ {
		if i == sink {
			continue
		}
		if len(cfg.RebalanceTargets) == 0 && len(cfg.ColdLimits) == 0 {
			break
		}
		refused("a shard with rebalance targets or cold limits", idB, p("USDT", i), "in the config")
	}
	// an asset without an x402 section (the check buildGate makes for the config's wallets)
	refused("an asset with no x402 section", idC, p("ETH", 1), "x402")
	// leaving Vault one shard when rebalance needs two: clear the shard's own limits, keep the rebalance configured
	other := 1 - sink
	if other < 0 || other > 1 {
		t.Skip("the fixture's sink is not shard 0 or 1")
	}
	for k := range cfg.ColdLimits {
		if kk, err := partition.Parse(k); err == nil && kk.Shard == other {
			delete(cfg.ColdLimits, k)
		}
	}
	kept := map[string]*big.Int{}
	for k, v := range cfg.RebalanceTargets {
		if kk, err := partition.Parse(k); err == nil && kk.Shard == other {
			kept[k] = v
			delete(cfg.RebalanceTargets, k)
		}
	}
	if len(cfg.RebalanceTargets) > 0 {
		refused("fewer shards than rebalance needs", idB, p("USDT", other), "rebalance")
	}
	// with rebalance off the same registration is fine, and the shard is Gate's at once, on this replica
	cfg.RebalanceTargets = map[string]*big.Int{}
	if err := s.registerForTest(t, idB, "w-ok", p("USDT", other)); err != nil {
		t.Fatalf("a shard Vault does not use: %v", err)
	}
	if !s.GateShard(other) {
		t.Error("the new registry wallet's shard is not Gate's")
	}
	_ = kept
}

// Rebalance, cold moves and withdrawals leave a registry-only Gate shard alone (a row the config does not know), and when the registry cannot be read every shard is
// Gate's: the flows wait instead of spending from a shard the zone refuses.
func TestVaultFlowsSkipARegistryOnlyGateShardAndFailClosed(t *testing.T) {
	ctx := context.Background()
	s, cfg := newGateShardSvc(t)
	// shard 1 becomes Gate's in the registry only (inserted directly: what a registry row of another replica or an older validation could leave)
	if _, err := s.Pool.Exec(ctx, `INSERT INTO gate_clients (name, cert_not_before, cert_not_after, last_call_at, org, status, registered_at, registered_by) VALUES ($1, 'epoch', 'epoch', 'epoch', 'default', 'active', now(), 't')`, LegacyGateClient); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool.Exec(ctx, `INSERT INTO gate_wallets (wallet_id, org, name, chain, partition, gate_client, created_by) VALUES ('bbbbbbbb-0000-4000-8000-000000000001', 'default', 'reg-only', $1, $2, $3, 't')`,
		cfg.Chain, cfg.PartitionKey("USDT", 1).String(), LegacyGateClient); err != nil {
		t.Fatal(err)
	}
	s.gateReg.drop()
	if cfg.GateShard(1) || !s.GateShard(1) {
		t.Fatalf("config says %v, registry-aware says %v", cfg.GateShard(1), s.GateShard(1))
	}
	for i, amt := range []int64{450, 900, 100} {
		if err := s.FundHot(ctx, "seed-"+itoa(i), i, big.NewInt(amt)); err != nil {
			t.Fatal(err)
		}
	}
	moves, err := s.PlanRebalances(ctx, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range moves {
		if mustShard(t, cfg, m.PartitionID) == 1 || mustShard(t, cfg, m.ToPartitionID) == 1 {
			t.Errorf("rebalance %s -> %s touches the registry-only Gate shard", m.PartitionID, m.ToPartitionID)
		}
	}
	cm, err := s.PlanColdMoves(ctx, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range cm {
		if mustShard(t, cfg, m.PartitionID) == 1 {
			t.Errorf("cold move %s from the registry-only Gate shard", m.ID)
		}
	}
	// fail closed: the registry cannot be read, so no shard is Vault's
	s.gateReg.drop()
	dead, err := pgxpool.New(ctx, "postgres://nobody@127.0.0.1:1/none?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	real := s.Pool
	s.Pool = dead
	defer func() { s.Pool = real }()
	for i := 0; i < 3; i++ {
		if !s.GateShard(i) {
			t.Errorf("shard %d counts as Vault's while the registry cannot be read", i)
		}
	}
}

// An already-answered request keeps its answer for the client that made it, whatever the registry says now; another client gets nothing from it; a NEW request on a
// disabled wallet is refused.
func TestGateStoredAnswerSurvivesDisablingAndIsPrivateToItsClient(t *testing.T) {
	g := gateWorld(t)
	g.threeShards(t)
	ctx := context.Background()
	if _, err := g.s.ImportGateConfig(ctx, nil); err != nil {
		t.Fatal(err)
	}
	other := clientName(t, "other")
	g.inTx(t, func(tx pgx.Tx) error { _, err := g.s.RegisterGateClient(ctx, tx, other, "test"); return err })
	const id = "0b6c1d52-8a4f-4e17-b3d9-5f2a7c9e3c01"
	b := g.body(t, g.cred(id, 100, nil), g.typed(t, 100, 21))
	_ = g.post(b) // placed
	g.zoneSigns(t, id)
	sig := g.checkSigned(t, g.post(b), id)
	// another client with the same credential_id and body: nothing of the answer, and nothing that tells it the id exists
	var req GateRequest
	if err := json.Unmarshal(b, &req); err != nil {
		t.Fatal(err)
	}
	if st, raw := g.s.GateSign(asClient(ctx, other), req, nil); st != 403 || strings.Contains(string(raw), sig) {
		t.Errorf("another client retrying the credential: %d %s", st, raw)
	}
	// the wallet and then the client are disabled: the owner's retry still gets the stored signature
	g.inTx(t, func(tx pgx.Tx) error { return g.s.SetGateWalletStatus(ctx, tx, gateWallet, "disabled", "test") })
	if s2 := g.checkSigned(t, g.post(b), id); s2 != sig {
		t.Fatalf("a retry after the wallet was disabled: %s != %s", s2, sig)
	}
	g.inTx(t, func(tx pgx.Tx) error { return g.s.SetGateClientStatus(ctx, tx, LegacyGateClient, "disabled", "test") })
	if s2 := g.checkSigned(t, g.post(b), id); s2 != sig {
		t.Fatalf("a retry after the client was disabled: %s != %s", s2, sig)
	}
	// but a new request is refused, and not stored
	before := g.requests(t)
	w := g.post(g.body(t, g.cred("0b6c1d52-8a4f-4e17-b3d9-5f2a7c9e3c02", 100, nil), g.typed(t, 100, 22)))
	if w.Code != 403 || g.requests(t) != before {
		t.Errorf("a new request after disabling: %d %s (rows %d, was %d)", w.Code, w.Body, g.requests(t), before)
	}
}

// One bad config entry does not block the others, and what stays unimported is counted (the console's health shows it; every start logs an ALERT for each).
func TestGateImportOneBadEntryDoesNotBlockTheRest(t *testing.T) {
	g := gateWorld(t)
	g.threeShards(t)
	ctx := context.Background()
	cfg := g.s.Cfg
	cfg.Gate.Wallets["aaaaaaaa-0000-4000-8000-000000000002"] = GateWallet{ID: "aaaaaaaa-0000-4000-8000-000000000002", Partition: cfg.PartitionKey(x402Asset, cfg.SinkShard).String(), Asset: x402Asset} // the sweep sink
	cfg.Gate.Wallets["5f0c7a1e-3b2d-1c8e-9a6f-1d2e3f4a5b6c"] = GateWallet{ID: "5f0c7a1e-3b2d-1c8e-9a6f-1d2e3f4a5b6c", Partition: cfg.PartitionKey(x402Asset, 1).String(), Asset: x402Asset}             // not a UUIDv4
	for round := 0; round < 2; round++ {
		rep, err := g.s.ImportGateConfig(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if round == 0 && (len(rep.Registered) != 1 || rep.Registered[0] != gateWallet) {
			t.Errorf("the good entry was not imported: %+v", rep)
		}
		if len(rep.Conflicts) != 2 || g.s.GateUnimported() != 2 {
			t.Errorf("round %d: conflicts %v, unimported %d", round, rep.Conflicts, g.s.GateUnimported())
		}
	}
	var n int
	if err := g.s.Pool.QueryRow(ctx, `SELECT count(*) FROM gate_wallets`).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d wallets in the registry (%v)", n, err)
	}
	// the refused ones still serve from the config only if the database lacks them (the legacy fallback); the good one is the database's
	if w, ok, _ := g.s.GateWallet(ctx, "5f0c7a1e-3b2d-1c8e-9a6f-1d2e3f4a5b6c"); !ok || w.Client != LegacyGateClient {
		t.Errorf("a config entry that could not be imported does not serve: %+v %v", w, ok)
	}
}

func TestGateRegistryOrgMustMatchTheCore(t *testing.T) {
	g := gateWorld(t)
	g.threeShards(t)
	ctx := context.Background()
	if err := g.s.CheckGateRegistryOrg(ctx); err != nil {
		t.Fatalf("an empty registry: %v", err)
	}
	if _, err := g.s.ImportGateConfig(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := g.s.CheckGateRegistryOrg(ctx); err != nil {
		t.Fatalf("the org the registry was written under: %v", err)
	}
	g.s.ChangeCfg.Org = "another-org" // the console's org changed after the registry was filled
	if err := g.s.CheckGateRegistryOrg(ctx); err == nil || !strings.Contains(err.Error(), "org") {
		t.Fatalf("a registry of another org: %v", err)
	}
}

// Guard: cores of different chains share one database (kind runs one core per chain). Each reads, imports and counts the registry rows of its own chain only: a
// wallet of the other chain is unknown (403 wallet_not_gate_governed, never a 503 for a partition this core does not have), its shard is not this core's Gate
// shard, and a registration that names another chain is refused.
func TestGateRegistryIsScopedToTheCoresChain(t *testing.T) {
	g := gateWorld(t)
	g.threeShards(t)
	ctx := context.Background()
	const otherWallet = "33333333-3333-4333-8333-333333333333"

	// the second core: another chain, its own Gate wallet on its shard 1, the same database
	cfg2 := *g.s.Cfg
	cfg2.Chain = "evm-other"
	cfg2.Gate = &GateConfig{Audience: gateAudience, Skew: 30 * time.Second, Wallets: map[string]GateWallet{
		otherWallet: {ID: otherWallet, Partition: cfg2.PartitionKey(x402Asset, 1).String(), Asset: x402Asset}}}
	s2 := New(g.s.Pool, &cfg2, nil, nil)
	s2.Now = g.s.Now

	// each core imports its own config; neither touches the other's rows
	if _, err := g.s.ImportGateConfig(ctx, nil); err != nil {
		t.Fatal(err)
	}
	rep, err := s2.ImportGateConfig(ctx, nil)
	if err != nil || len(rep.Registered) != 1 || len(rep.Conflicts) != 0 {
		t.Fatalf("second core import: %+v %v", rep, err)
	}
	var chain string
	if err := g.s.Pool.QueryRow(ctx, `SELECT chain FROM gate_wallets WHERE wallet_id = $1`, otherWallet).Scan(&chain); err != nil || chain != "evm-other" {
		t.Fatalf("the other core's wallet is recorded for chain %q (%v)", chain, err)
	}

	// the first core does not see it: not found, and its shard 1 is Vault's
	g.s.gateReg.drop()
	if _, found, err := g.s.GateWallet(ctx, otherWallet); err != nil || found {
		t.Errorf("a wallet of another chain is known here: found=%v err=%v", found, err)
	}
	if g.s.GateShard(1) {
		t.Error("shard 1 of the other chain's wallet counts as Gate's on this chain")
	}
	if !g.s.GateShard(0) {
		t.Error("this chain's own Gate shard 0 is not Gate's")
	}
	// and the second does not see the first's
	if _, found, _ := s2.GateWallet(ctx, gateWallet); found {
		t.Error("the first chain's wallet is known to the second core")
	}
	if s2.GateShard(0) {
		t.Error("shard 0 of the first chain counts as Gate's on the second")
	}

	// a call for the other chain's wallet is a 403, not stored, never retry_later
	var req GateRequest
	if err := json.Unmarshal(g.body(t, g.cred("77777777-7777-4777-8777-777777777777", 100, func(c *gatecred.Credential) { c.WalletID = otherWallet }), g.typed(t, 100, 2)), &req); err != nil {
		t.Fatal(err)
	}
	req.WalletID = otherWallet
	st, b := g.s.GateSign(asClient(ctx, LegacyGateClient), req, nil)
	var rf GateRefusal
	_ = json.Unmarshal(b, &rf)
	if st != 403 || rf.Code != string(gatecred.WalletNotGateGoverned) {
		t.Errorf("another chain's wallet: %d %s", st, b)
	}

	// a registration for another chain is refused
	err = InTx(ctx, g.s.Pool, func(tx pgx.Tx) error {
		_, e := g.s.RegisterGateWallet(ctx, tx, GateWalletReg{ID: "44444444-4444-4444-8444-444444444444", Name: "x", Chain: "evm-other",
			Partition: g.s.Cfg.PartitionKey(x402Asset, 1).String(), Client: LegacyGateClient}, "test")
		return e
	})
	if err == nil || !errors.Is(err, ErrInvalid) {
		t.Errorf("a registration for another chain: %v", err)
	}
}

// Guard (V12): the core's TLS layer admits a per-Gate certificate name only when the Gate registry holds it as an active client: a name no one registered, a disabled client, a
// name that is not a Gate's, and the legacy name (which stays on the static allow-list) are not admitted by the registry; a registered one is, without a config edit.
func TestGateCertPeerAllowedFollowsTheRegistry(t *testing.T) {
	g := gateWorld(t)
	ctx := context.Background()
	reg, ghost := clientName(t, "registered"), clientName(t, "ghost")
	g.inTx(t, func(tx pgx.Tx) error { _, err := g.s.RegisterGateClient(ctx, tx, reg, "test"); return err })
	if !g.s.GateCertPeerAllowed(reg) {
		t.Error("a registered, active Gate client is not admitted")
	}
	if g.s.GateCertPeerAllowed(ghost) {
		t.Error("an unregistered slug is admitted")
	}
	for _, n := range []string{LegacyGateClient, "spiffe://quorumvault/business/guardian", "spiffe://quorumvault/business/admin", "spiffe://quorumvault/signing/agentgate-registered", "spiffe://quorumvault/business/agentgate-Registered", ""} {
		if g.s.GateCertPeerAllowed(n) {
			t.Errorf("%q is admitted", n)
		}
	}
	g.inTx(t, func(tx pgx.Tx) error { return g.s.SetGateClientStatus(ctx, tx, reg, "disabled", "test") })
	if g.s.GateCertPeerAllowed(reg) {
		t.Error("a disabled client is admitted")
	}
	g.inTx(t, func(tx pgx.Tx) error { return g.s.SetGateClientStatus(ctx, tx, reg, "active", "test") })
	if !g.s.GateCertPeerAllowed(reg) {
		t.Error("re-enabling does not admit it again")
	}
}
