package console

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
)

const legacy = "spiffe://quorumvault/business/agentgate"

// Guard: the registry lists are of this Vault's org, paged by key, filtered and read-only (there is no write route).
func TestGateRegistryReads(t *testing.T) {
	g, pool := walletRig(t)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	cl := func(slug string) string { return "spiffe://quorumvault/business/agentgate-" + slug }
	// clients: three of this org (one never called, one disabled), one of another org, one only observed
	exec(`INSERT INTO gate_clients (name, cert_not_before, cert_not_after, last_call_at, org, status, registered_at, registered_by) VALUES ($1, 'epoch', 'epoch', 'epoch', $2, 'active', now(), 'test')`, cl("a"), tOrg)
	exec(`INSERT INTO gate_clients (name, cert_not_before, cert_not_after, last_call_at, org, status, registered_at, registered_by) VALUES ($1, now() - interval '1 day', now() + interval '40 days', now(), $2, 'active', now(), 'test')`, legacy, tOrg)
	exec(`INSERT INTO gate_clients (name, cert_not_before, cert_not_after, last_call_at, org, status, registered_at, registered_by) VALUES ($1, 'epoch', 'epoch', 'epoch', $2, 'disabled', now(), 'test')`, cl("c"), tOrg)
	exec(`INSERT INTO gate_clients (name, cert_not_before, cert_not_after, last_call_at, org, status, registered_at, registered_by) VALUES ($1, 'epoch', 'epoch', 'epoch', 'other-org', 'active', now(), 'test')`, cl("z"))
	exec(`INSERT INTO gate_clients (name, cert_not_before, cert_not_after, last_call_at) VALUES ($1, now(), now() + interval '1 day', now())`, cl("observed"))
	// wallets: five of this org (bound to a and the legacy client), one of the other org
	for i := 1; i <= 5; i++ {
		client := cl("a")
		if i%2 == 0 {
			client = legacy
		}
		exec(`INSERT INTO gate_wallets (wallet_id, org, name, chain, partition, gate_client, created_by, created_at) VALUES ($1, $2, $3, 'eip155:31337', $4, $5, 'test', now() - make_interval(secs => $6))`,
			fmt.Sprintf("00000000-0000-4000-8000-00000000000%d", i), tOrg, fmt.Sprintf("w%d", i), fmt.Sprintf("qv-us/evm-kind/USDC/hot/omnibus/%d", i), client, float64(10-i))
	}
	exec(`INSERT INTO gate_wallets (wallet_id, org, name, chain, partition, gate_client, created_by) VALUES ('00000000-0000-4000-8000-0000000000ff', 'other-org', 'wz', 'c', 'p', $1, 'test')`, cl("z"))
	exec(`UPDATE gate_wallets SET status = 'disabled' WHERE name = 'w3'`)
	tok := g.consoleToken("v", viewer, nil)
	get := func(path string) (int, map[string]json.RawMessage) {
		w := g.get(g.h, path, tok)
		var m map[string]json.RawMessage
		_ = json.Unmarshal(w.Body.Bytes(), &m)
		return w.Code, m
	}
	// clients
	code, m := get("/console/v1/gate-clients")
	var cs []GateClientItem
	json.Unmarshal(m["gate_clients"], &cs)
	if code != 200 || len(cs) != 3 {
		t.Fatalf("clients: %d %d %s", code, len(cs), m["gate_clients"])
	}
	byName := map[string]GateClientItem{}
	for _, c := range cs {
		byName[c.Name] = c
	}
	if c := byName[cl("a")]; c.Slug != "a" || c.Status != "active" || c.CertNotAfter != nil || c.LastCallAt != nil || c.DaysLeft != nil || len(c.WalletIDs) != 3 {
		t.Errorf("a client that never called: %+v", c)
	}
	if c := byName[legacy]; c.Slug != "" || c.CertNotAfter == nil || c.DaysLeft == nil || *c.DaysLeft < 38 || *c.DaysLeft > 40 || c.LastCallAt == nil || len(c.WalletIDs) != 2 {
		t.Errorf("the legacy client: %+v", c)
	}
	if _, ok := byName[cl("z")]; ok {
		t.Error("another org's client is listed")
	}
	if _, ok := byName[cl("observed")]; ok {
		t.Error("an observed, unregistered client is listed")
	}
	if _, m := get("/console/v1/gate-clients?status=disabled"); string(m["gate_clients"]) == "[]" || len(m["gate_clients"]) < 10 {
		t.Errorf("disabled filter: %s", m["gate_clients"])
	}
	// wallets: paged two at a time, newest first, nothing of the other org, no repeats
	var seen []string
	path := "/console/v1/gate-wallets?limit=2"
	for i := 0; i < 5; i++ {
		code, m := get(path)
		if code != 200 {
			t.Fatalf("%d", code)
		}
		var ws []GateWalletItem
		json.Unmarshal(m["gate_wallets"], &ws)
		for _, w := range ws {
			seen = append(seen, w.Name)
		}
		var next *string
		json.Unmarshal(m["next_cursor"], &next)
		if next == nil {
			break
		}
		path = "/console/v1/gate-wallets?limit=2&cursor=" + *next
	}
	if fmt.Sprint(seen) != "[w5 w4 w3 w2 w1]" {
		t.Errorf("paged wallets: %v", seen)
	}
	_, m = get("/console/v1/gate-wallets?status=disabled")
	var dw []GateWalletItem
	json.Unmarshal(m["gate_wallets"], &dw)
	if len(dw) != 1 || dw[0].Name != "w3" || dw[0].Address != nil {
		t.Errorf("disabled wallets: %+v", dw)
	}
	_, m = get("/console/v1/gate-wallets?gate_client=" + legacy)
	json.Unmarshal(m["gate_wallets"], &dw)
	if len(dw) != 2 {
		t.Errorf("wallets of the legacy client: %d", len(dw))
	}
	for _, bad := range []string{"/console/v1/gate-wallets?status=gone", "/console/v1/gate-wallets?x=1", "/console/v1/gate-wallets?limit=0", "/console/v1/gate-clients?status=no", "/console/v1/gate-clients?cursor=zz"} {
		if code, _ := get(bad); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
	// a cursor made for one filter is refused under another
	_, m = get("/console/v1/gate-wallets?limit=1&status=active")
	var next *string
	json.Unmarshal(m["next_cursor"], &next)
	if next == nil {
		t.Fatal("no next cursor")
	}
	if code, _ := get("/console/v1/gate-wallets?limit=1&cursor=" + *next); code != 400 {
		t.Errorf("a cursor under other filters: %d", code)
	}
	// read only
	if w := g.get(g.h, "/console/v1/gate-wallets", ""); w.Code != 401 {
		t.Errorf("no token: %d", w.Code)
	}
}
