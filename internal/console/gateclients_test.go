package console

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
)

// Guard: the health answer lists the Gate clients with the days left, rounded down, negative once the certificate has ended; an empty list (never null)
// before a Gate has called.
func TestHealthListsGateClients(t *testing.T) {
	pool := dbtest.New(t)
	is := authtest.New(tIss, tAud)
	cauth, err := NewAuthenticator(is.Config(), auth.Test)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	a, err := New(Config{Org: tOrg, ApprovalOrigin: tApproval, Limits: Limits{ReadsPerMin: 100000, WritesPerMin: 10}}, Deps{Authn: cauth, Pool: pool, ChainID: chain, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	g := &rig{is: is, api: a, h: a.Handler()}
	get := func() (map[string]json.RawMessage, healthResponse) {
		w := g.get(g.h, "/console/v1/health", g.consoleToken("v", viewer, nil))
		if w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		var raw map[string]json.RawMessage
		var h healthResponse
		_ = json.Unmarshal(w.Body.Bytes(), &raw)
		_ = json.Unmarshal(w.Body.Bytes(), &h)
		return raw, h
	}
	raw, _ := get()
	if string(raw["gate_clients"]) != "[]" {
		t.Fatalf("before a call: %s", raw["gate_clients"])
	}
	for name, na := range map[string]time.Time{
		"spiffe://quorumvault/business/agentgate":  now.Add(30*24*time.Hour + time.Minute),
		"spiffe://quorumvault/business/agentgate2": now.Add(-time.Hour),
	} {
		if _, err := pool.Exec(context.Background(), `INSERT INTO gate_clients (name, cert_not_before, cert_not_after, last_call_at) VALUES ($1, $2, $3, $4)`, name, na.Add(-90*24*time.Hour), na, now.Add(-5*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	// a client silent for 14 days is not listed (it was renamed or retired)
	if _, err := pool.Exec(context.Background(), `INSERT INTO gate_clients (name, cert_not_before, cert_not_after, last_call_at) VALUES ('spiffe://quorumvault/business/old', $1, $2, $3)`,
		now.Add(-90*24*time.Hour), now.Add(24*time.Hour), now.Add(-custody.GateClientMaxIdle-time.Minute)); err != nil {
		t.Fatal(err)
	}
	_, h := get()
	if len(h.GateClients) != 2 {
		t.Fatalf("%+v", h.GateClients)
	}
	if c := h.GateClients[0]; c.Client != "spiffe://quorumvault/business/agentgate" || c.DaysLeft != 30 || !c.LastCallAt.Equal(now.Add(-5*time.Minute)) || !c.CertNotAfter.Equal(now.Add(30*24*time.Hour+time.Minute)) {
		t.Errorf("first: %+v", c)
	}
	if c := h.GateClients[1]; c.DaysLeft != -1 {
		t.Errorf("an ended certificate: %+v", c)
	}
}
