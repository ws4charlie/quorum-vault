package custody

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/pki"
)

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
	ctx := context.Background()
	a, b, stranger := clientName(t, "alpha"), clientName(t, "beta"), clientName(t, "stranger")
	part := g.s.Cfg.PartitionKey(x402Asset, 0).String()
	g.inTx(t, func(tx pgx.Tx) error {
		for _, c := range []string{a, b} {
			if _, err := g.s.RegisterGateClient(ctx, tx, c, "test"); err != nil {
				return err
			}
		}
		_, err := g.s.RegisterGateWallet(ctx, tx, GateWalletReg{ID: gateWallet, Name: "alpha-main", Chain: "eip155:1", Partition: part, Client: a}, "test")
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
		"not a UUID":              {ID: "nope", Name: "w", Chain: "c", Partition: part, Client: cl},
		"a UUIDv1":                {ID: "5f0c7a1e-3b2d-1c8e-9a6f-1d2e3f4a5b6c", Name: "w", Chain: "c", Partition: part, Client: cl},
		"upper case":              {ID: strings.ToUpper(gateWallet), Name: "w", Chain: "c", Partition: part, Client: cl},
		"a bad name":              {ID: gateWallet, Name: "Bad Name", Chain: "c", Partition: part, Client: cl},
		"not a partition":         {ID: gateWallet, Name: "w", Chain: "c", Partition: "nope", Client: cl},
		"not a hot partition":     {ID: gateWallet, Name: "w", Chain: "c", Partition: "qv-us/other/USDC/hot/omnibus/1", Client: cl},
		"no client name":          {ID: gateWallet, Name: "w", Chain: "c", Partition: part, Client: "agentgate"},
		"an address not in lower": {ID: gateWallet, Name: "w", Chain: "c", Partition: part, Client: cl, Address: ptr("0xABCDEF0123456789012345678901234567890123")},
	}
	for name, w := range bad {
		err := InTx(ctx, g.s.Pool, func(tx pgx.Tx) error { _, e := g.s.RegisterGateWallet(ctx, tx, w, "test"); return e })
		if err == nil || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a wallet bound to a client nobody registered is refused by the database
	err := InTx(ctx, g.s.Pool, func(tx pgx.Tx) error {
		_, e := g.s.RegisterGateWallet(ctx, tx, GateWalletReg{ID: gateWallet, Name: "w", Chain: "c", Partition: part, Client: clientName(t, "unregistered")}, "test")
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
