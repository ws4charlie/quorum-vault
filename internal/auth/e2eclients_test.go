package auth_test

import (
	"encoding/json"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
)

// The dev realm's test clients are refused in production, as audience, as service client and as the azp of a token.
func TestProductionRefusesTheDevRealmTestClients(t *testing.T) {
	for _, id := range auth.E2EClients {
		if _, err := auth.New(auth.Config{Issuer: iss, Audience: id}, auth.Production, false); err == nil {
			t.Errorf("production accepted audience %q", id)
		}
		if _, err := auth.New(auth.Config{Issuer: iss, Audience: aud, ServiceClients: []string{"qv-guardian", id}}, auth.Production, false); err == nil {
			t.Errorf("production accepted service client %q", id)
		}
		if _, err := auth.New(auth.Config{Issuer: iss, Audience: aud, ServiceClients: []string{id}, StaticJWKS: authtest.New(iss, aud).JWKS()}, auth.Test, false); err != nil {
			t.Errorf("test environment refused service client %q: %v", id, err)
		}
	}
}

func TestProductionRefusesATokenOfADevRealmTestClient(t *testing.T) {
	is := authtest.New(iss, aud)
	srv := is.Serve()
	defer srv.Close()
	// Production needs an https issuer and refuses static keys: the issuer name is https, the keys come from the test server.
	a, err := auth.New(auth.Config{Issuer: iss, Audience: aud, JWKSURL: srv.URL + "/jwks"}, auth.Production, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, fail := a.Authenticate(bearer(is.Token(authtest.Spec{Sub: "u", Client: "qv-cli"}))); fail != nil {
		t.Fatalf("a token of a real client was refused: %v", fail)
	}
	for _, id := range auth.E2EClients {
		_, fail := a.Authenticate(bearer(is.Token(authtest.Spec{Sub: "u", Client: id})))
		if fail == nil || fail.Status != 401 {
			t.Errorf("production accepted a token with azp %q: %v", id, fail)
		}
		// A real azp does not hide an e2e client_id.
		_, fail = a.Authenticate(bearer(is.Token(authtest.Spec{Sub: "u", Client: "qv-cli", Claims: map[string]any{"client_id": id}})))
		if fail == nil || fail.Status != 401 {
			t.Errorf("production accepted azp qv-cli with client_id %q: %v", id, fail)
		}
		// Case and surrounding space do not matter.
		odd := " " + strings.ToUpper(id) + " "
		_, fail = a.Authenticate(bearer(is.Token(authtest.Spec{Sub: "u", Client: odd})))
		if fail == nil || fail.Status != 401 {
			t.Errorf("production accepted azp %q: %v", odd, fail)
		}
		if _, err := auth.New(auth.Config{Issuer: iss, Audience: odd}, auth.Production, false); err == nil {
			t.Errorf("production accepted audience %q", odd)
		}
		// Without azp the verifier names the client by client_id.
		_, fail = a.Authenticate(bearer(is.Token(authtest.Spec{Sub: "u", Client: id, Claims: map[string]any{"azp": "", "client_id": id}})))
		if fail == nil || fail.Status != 401 {
			t.Errorf("production accepted a token with client_id %q: %v", id, fail)
		}
	}

	dev, err := auth.New(is.Config(), auth.Test, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range auth.E2EClients {
		if _, fail := dev.Authenticate(bearer(is.Token(authtest.Spec{Sub: "u", Client: id}))); fail != nil {
			t.Errorf("the test environment refused azp %q: %v", id, fail)
		}
	}
}

// Every test client of the dev realm must be in auth.E2EClients, so a new one cannot slip past the production check. A test client is one
// named "TEST ONLY", one whose id says e2e, or one with any mapper that sets the acr claim.
func TestE2EClientsMatchesTheDevRealm(t *testing.T) {
	raw := devRealm(t)
	var realm struct {
		Clients []struct {
			ClientID string `json:"clientId"`
			Name     string `json:"name"`
			Mappers  []struct {
				Mapper string            `json:"protocolMapper"`
				Config map[string]string `json:"config"`
			} `json:"protocolMappers"`
		} `json:"clients"`
	}
	if err := json.Unmarshal(raw, &realm); err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, c := range realm.Clients {
		test := strings.HasPrefix(c.Name, "TEST ONLY") || strings.Contains(strings.ToLower(c.ClientID), "e2e")
		for _, m := range c.Mappers {
			test = test || m.Config["claim.name"] == "acr" // any mapper that sets acr, whatever its type
		}
		if test {
			found = append(found, c.ClientID)
		}
	}
	if len(found) == 0 {
		t.Fatal("no test client found in the realm file: the markers changed, update this test")
	}
	have := append([]string(nil), auth.E2EClients...)
	sort.Strings(found)
	sort.Strings(have)
	if strings.Join(found, ",") != strings.Join(have, ",") {
		t.Fatalf("realm test clients %v, auth.E2EClients %v: keep them equal", found, have)
	}
}

// devRealm is the dev realm file (deploy/keycloak), which Keycloak imports in compose and in the kind lane.
func devRealm(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/keycloak/quorumvault-realm.json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The core refuses a person's token without acr=aal3 on every route (Authenticate), so the dev realm must (1) ask for the passkey on every login
// through its browser flow, as a REQUIRED step that no acr_values can skip, and (2) put the acr claim into the tokens of every person client that
// logs in through that flow for the core (audience scope qv-core-audience). Keycloak 26 keeps the level (acr=aal3) only through the conditional
// level-of-authentication subflow, which stays next to the REQUIRED passkey.
func TestDevRealmPersonLoginsNeedAPasskeyAndCarryACR(t *testing.T) {
	var realm struct {
		BrowserFlow string `json:"browserFlow"`
		Flows       []struct {
			Alias string `json:"alias"`
			Execs []struct {
				Authenticator string `json:"authenticator"`
				FlowAlias     string `json:"flowAlias"`
				Requirement   string `json:"requirement"`
			} `json:"authenticationExecutions"`
		} `json:"authenticationFlows"`
		Clients []struct {
			ClientID     string            `json:"clientId"`
			StandardFlow bool              `json:"standardFlowEnabled"`
			Overrides    map[string]string `json:"authenticationFlowBindingOverrides"`
			Scopes       []string          `json:"defaultClientScopes"`
		} `json:"clients"`
	}
	if err := json.Unmarshal(devRealm(t), &realm); err != nil {
		t.Fatal(err)
	}
	flows := map[string]int{}
	for i, f := range realm.Flows {
		flows[f.Alias] = i
	}
	top, ok := flows[realm.BrowserFlow]
	if !ok {
		t.Fatalf("browser flow %q not in the realm", realm.BrowserFlow)
	}
	branches := 0
	for _, e := range realm.Flows[top].Execs {
		if e.Authenticator == "auth-cookie" || e.Requirement == "DISABLED" {
			continue // the SSO cookie of a session that was itself opened with the passkey
		}
		branches++
		sub, ok := flows[e.FlowAlias]
		if !ok {
			t.Fatalf("browser flow step %+v is not a subflow with a passkey step", e)
		}
		passkey := false
		for _, x := range realm.Flows[sub].Execs {
			passkey = passkey || (x.Authenticator == "webauthn-authenticator-passwordless" && x.Requirement == "REQUIRED")
		}
		if !passkey {
			t.Errorf("login branch %q has no REQUIRED webauthn-authenticator-passwordless step: a request could log in without the passkey", e.FlowAlias)
		}
	}
	if branches == 0 {
		t.Fatal("no login branch found in the browser flow")
	}
	persons := 0
	for _, c := range realm.Clients {
		if !c.StandardFlow || c.Overrides["browser"] != "" || !slices.Contains(c.Scopes, "qv-core-audience") {
			continue
		}
		persons++
		if !slices.Contains(c.Scopes, "acr") {
			t.Errorf("client %s logs people in for the core but has no acr scope: its tokens carry no acr and the core refuses them", c.ClientID)
		}
	}
	if persons == 0 {
		t.Fatal("no person client found in the realm file: the markers changed, update this test")
	}
}
