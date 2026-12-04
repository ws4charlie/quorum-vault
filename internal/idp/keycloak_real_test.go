package idp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/pki"
	"github.com/ws4charlie/quorum-vault/internal/pki/pkitest"
)

// These tests run against a REAL Keycloak: the dev realm of deploy/keycloak (`make keycloak-up`, QV_E2E_KEYCLOAK_URL names it; in kind, the lane's Keycloak) with
// its qv-idp-admin client. They skip without it. The logic tests that need no Keycloak (a fake in fake_test.go) always run.

type realKC struct {
	t     *testing.T
	kc    *Keycloak
	base  string
	hc    *http.Client
	creds string
}

func realKeycloak(t *testing.T) *realKC {
	t.Helper()
	base := strings.TrimRight(os.Getenv("QV_E2E_KEYCLOAK_URL"), "/")
	if base == "" {
		t.Skip("QV_E2E_KEYCLOAK_URL is not set: no Keycloak")
	}
	secret := os.Getenv("QV_KEYCLOAK_IDP_ADMIN_SECRET")
	if secret == "" {
		t.Skip("QV_KEYCLOAK_IDP_ADMIN_SECRET is not set (scripts/keycloak-env.sh)")
	}
	_, _, ca := pkitest.Files(pki.ZoneBusiness, "keycloak")
	hc, err := pki.HTTPClientWithCA(ca, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.WriteFile(dir+"/client_id", []byte("qv-idp-admin"), 0o600)
	os.WriteFile(dir+"/client_secret", []byte(secret), 0o600)
	kc, err := NewKeycloak(KeycloakConfig{BaseURL: base, Realm: "quorumvault", CredentialsDir: dir, HTTP: hc})
	if err != nil {
		t.Fatal(err)
	}
	return &realKC{t: t, kc: kc, base: base, hc: hc, creds: dir}
}

func slug(t *testing.T) string {
	b := make([]byte, 4)
	rand.Read(b)
	return "t-" + hex.EncodeToString(b)
}

// token is a client-credentials token of the client.
func (r *realKC) token(clientID string, s Secret) (string, error) {
	resp, err := r.hc.PostForm(r.base+"/realms/quorumvault/protocol/openid-connect/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {s.Reveal()}})
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		Access string `json:"access_token"`
	}
	json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != 200 || out.Access == "" {
		return "", errors.New("no token: HTTP " + http.StatusText(resp.StatusCode))
	}
	return out.Access, nil
}

func claims(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	json.Unmarshal(b, &m)
	return m
}

// Guards (real Keycloak): the client is made, a second run changes nothing, its token carries only gate and the audience, the core's authenticator accepts it as a
// service on the signing API's role, a client with an extra role is refused, and the secret rotates.
func TestKeycloakEnsureGateClientAgainstARealKeycloak(t *testing.T) {
	r := realKeycloak(t)
	ctx := context.Background()
	spec := GateClientSpec{Slug: slug(t), Audience: "qv-core", Owner: "flow-real", DeliveryTag: "k8s_secret:gate-ns/gate-credentials"}
	clientID, _ := spec.ClientID()

	ref, sec, err := r.kc.EnsureGateClient(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if !ref.Created || ref.ClientID != clientID || len(ref.Roles) != 1 || ref.Roles[0] != "gate" || sec.Empty() {
		t.Fatalf("first run: %+v", ref)
	}
	// a second run converges: nothing changed, the same secret, no second client
	ref2, sec2, err := r.kc.EnsureGateClient(ctx, spec)
	if err != nil || ref2.Created || len(ref2.Changed) != 0 || sec2.Reveal() != sec.Reveal() {
		t.Fatalf("second run: %+v %v (secret same: %v)", ref2, err, sec2.Reveal() == sec.Reveal())
	}
	// the marker is on the client, and another delivery target (another flow asking for the secret of a live Gate) is refused
	var rf0 *RefusedError
	thief := spec
	thief.Owner, thief.DeliveryTag = "flow-thief", "sealed:attacker-key"
	if _, _, err := r.kc.EnsureGateClient(ctx, thief); !errors.As(err, &rf0) || !strings.Contains(rf0.Reason, "another delivery target") {
		t.Fatalf("re-delivery to another target: %v", err)
	}
	if list := r.kc.mustList(t, clientID); list != 1 {
		t.Fatalf("%d clients with the id", list)
	}

	// the token: only gate, the audience, a service client
	tok, err := r.token(clientID, sec)
	if err != nil {
		t.Fatal(err)
	}
	c := claims(t, tok)
	roles, _ := json.Marshal(c["roles"])
	if string(roles) != `["gate"]` {
		t.Errorf("roles claim = %s", roles)
	}
	if aud, _ := json.Marshal(c["aud"]); !strings.Contains(string(aud), `"qv-core"`) {
		t.Errorf("aud = %s", aud)
	}
	if c["azp"] != clientID {
		t.Errorf("azp = %v", c["azp"])
	}
	for _, k := range []string{"realm_access", "resource_access"} {
		if _, ok := c[k]; ok {
			t.Errorf("the token has a %s claim: %v", k, c[k])
		}
	}
	// the core's authenticator takes it as a service with the role gate (the signing API's rule; the client certificate is checked separately)
	_, _, ca := pkitest.Files(pki.ZoneBusiness, "keycloak")
	hc, _ := pki.HTTPClientWithCA(ca, 20*time.Second)
	a, err := auth.New(auth.Config{Issuer: r.base + "/realms/quorumvault", Audience: "qv-core", ServiceClients: []string{clientID}, HTTP: hc}, auth.Test, false)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/v2/gate/signatures", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	p, fail := a.Authenticate(req)
	if fail != nil || p == nil || !p.Service || len(p.Roles) != 1 || p.Roles[0] != auth.Gate || p.Client != clientID {
		t.Fatalf("the core's authenticator: %+v %+v", p, fail)
	}
	if f := a.Authorize(p, auth.Rule{Roles: []auth.Role{auth.Gate}}); f != nil {
		t.Errorf("the gate route refuses the token: %+v", f)
	}

	// a client of that id with another role is refused, and changed in nothing
	if err := r.kc.grantRole(t, clientID, "operator"); err != nil {
		t.Fatal(err)
	}
	_, _, err = r.kc.EnsureGateClient(ctx, spec)
	var ref3 *RefusedError
	if !errors.As(err, &ref3) || !strings.Contains(ref3.Reason, "operator") {
		t.Fatalf("an extra role: %v", err)
	}

	// rotation: the old secret stops working, the new one works
	if err := r.kc.revokeRole(t, clientID, "operator"); err != nil {
		t.Fatal(err)
	}
	n, err := r.kc.RotateGateSecret(ctx, clientID)
	if err != nil || n.Reveal() == sec.Reveal() {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := r.token(clientID, sec); err == nil {
		t.Error("the old secret still works")
	}
	if _, err := r.token(clientID, n); err != nil {
		t.Errorf("the new secret: %v", err)
	}
	r.kc.deleteClient(t, clientID)
}

// A client that has a scope or mapper of its own that the adapter did not put there is refused: it could add roles to the token.
func TestKeycloakRefusesAClientWithForeignScopes(t *testing.T) {
	r := realKeycloak(t)
	ctx := context.Background()
	spec := GateClientSpec{Slug: slug(t), Audience: "qv-core", Owner: "flow-real", DeliveryTag: "k8s_secret:gate-ns/gate-credentials"}
	clientID, _ := spec.ClientID()
	if _, _, err := r.kc.EnsureGateClient(ctx, spec); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.kc.deleteClient(t, clientID) })
	r.kc.addDefaultScope(t, clientID, "roles")
	_, _, err := r.kc.EnsureGateClient(ctx, spec)
	var rf *RefusedError
	if !errors.As(err, &rf) || !strings.Contains(rf.Reason, "default scope roles") {
		t.Fatalf("a foreign scope: %v", err)
	}
}

// The adapter's own credential is the narrow client: it cannot create realm roles.
func TestKeycloakAdapterCannotCreateRoles(t *testing.T) {
	r := realKeycloak(t)
	_, _, err := r.kc.do(context.Background(), "create role", http.MethodPost, "/roles", map[string]string{"name": "x-" + slug(t)}, nil)
	if !isStatus(err, 403) {
		t.Fatalf("the adapter's client created a realm role: %v", err)
	}
}

// helpers that use the adapter's own credential for the setup a test needs (the same rights the adapter has)

func (k *Keycloak) mustList(t *testing.T, clientID string) int {
	t.Helper()
	var list []kcClient
	if _, _, err := k.do(context.Background(), "list", http.MethodGet, "/clients?clientId="+url.QueryEscape(clientID), nil, &list); err != nil {
		t.Fatal(err)
	}
	return len(list)
}

func (k *Keycloak) saUser(t *testing.T, clientID string) (string, string) {
	t.Helper()
	c, err := k.findClient(context.Background(), clientID)
	if err != nil || c == nil {
		t.Fatalf("client %s: %v", clientID, err)
	}
	var sa struct {
		ID string `json:"id"`
	}
	if _, _, err := k.do(context.Background(), "sa", http.MethodGet, "/clients/"+c.ID+"/service-account-user", nil, &sa); err != nil {
		t.Fatal(err)
	}
	return c.ID, sa.ID
}

func (k *Keycloak) grantRole(t *testing.T, clientID, role string) error {
	_, uid := k.saUser(t, clientID)
	var r kcRole
	if _, _, err := k.do(context.Background(), "role", http.MethodGet, "/roles/"+role, nil, &r); err != nil {
		return err
	}
	_, _, err := k.do(context.Background(), "grant", http.MethodPost, "/users/"+uid+"/role-mappings/realm", []kcRole{r}, nil)
	return err
}

func (k *Keycloak) revokeRole(t *testing.T, clientID, role string) error {
	_, uid := k.saUser(t, clientID)
	var r kcRole
	if _, _, err := k.do(context.Background(), "role", http.MethodGet, "/roles/"+role, nil, &r); err != nil {
		return err
	}
	_, _, err := k.do(context.Background(), "revoke", http.MethodDelete, "/users/"+uid+"/role-mappings/realm", []kcRole{r}, nil)
	return err
}

func (k *Keycloak) addDefaultScope(t *testing.T, clientID, scope string) {
	t.Helper()
	id, _ := k.saUser(t, clientID)
	var scopes []struct{ ID, Name string }
	if _, _, err := k.do(context.Background(), "scopes", http.MethodGet, "/client-scopes", nil, &scopes); err != nil {
		t.Skipf("the adapter's client cannot list client scopes (%v): the foreign-scope case is covered by the fake", err)
	}
	for _, s := range scopes {
		if s.Name == scope {
			if _, _, err := k.do(context.Background(), "add scope", http.MethodPut, "/clients/"+id+"/default-client-scopes/"+s.ID, nil, nil); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatalf("no scope %s", scope)
}

func (k *Keycloak) deleteClient(t *testing.T, clientID string) {
	t.Helper()
	if c, _ := k.findClient(context.Background(), clientID); c != nil {
		k.do(context.Background(), "delete", http.MethodDelete, "/clients/"+c.ID, nil, nil)
	}
}
