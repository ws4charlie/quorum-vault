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

// The core refuses a person's token without acr=aal3 on every route (Authenticate), so in the dev realm (1) every way to the level aal3 must run
// the passkey, and (2) every person client that logs in through the browser flow for the core (audience scope qv-core-audience) must put the acr
// claim into its tokens. The level is set only by conditional-level-of-authentication executions: each one must sit in a subflow with a REQUIRED
// passkey, the level map must have the one level aal3, and the browser flow may use only the authenticators listed here, so a new step that could
// reach a level is reviewed against this rule. (Keycloak also runs the lowest level on every new login, so a fresh login asks for the passkey
// whatever acr_values says; a lower acr comes only over the SSO cookie, and the core refuses it.)
func TestDevRealmPersonLoginsNeedAPasskeyAndCarryACR(t *testing.T) {
	type exec struct {
		Authenticator string `json:"authenticator"`
		FlowAlias     string `json:"flowAlias"`
		Requirement   string `json:"requirement"`
		Config        string `json:"authenticatorConfig"`
	}
	var realm struct {
		BrowserFlow string            `json:"browserFlow"`
		Attributes  map[string]string `json:"attributes"`
		Flows       []struct {
			Alias string `json:"alias"`
			Execs []exec `json:"authenticationExecutions"`
		} `json:"authenticationFlows"`
		Configs []struct {
			Alias  string            `json:"alias"`
			Config map[string]string `json:"config"`
		} `json:"authenticatorConfig"`
		Clients []struct {
			ClientID     string            `json:"clientId"`
			StandardFlow bool              `json:"standardFlowEnabled"`
			Overrides    map[string]string `json:"authenticationFlowBindingOverrides"`
			Scopes       []string          `json:"defaultClientScopes"`
			Attributes   map[string]string `json:"attributes"`
		} `json:"clients"`
	}
	if err := json.Unmarshal(devRealm(t), &realm); err != nil {
		t.Fatal(err)
	}
	oneLevel := func(where, raw string) {
		var m map[string]int
		if err := json.Unmarshal([]byte(raw), &m); err != nil || len(m) != 1 || m["aal3"] != 3 {
			t.Errorf("%s acr.loa.map is %q, want exactly {\"aal3\": 3}", where, raw)
		}
	}
	oneLevel("realm", realm.Attributes["acr.loa.map"])
	flows := map[string][]exec{}
	for _, f := range realm.Flows {
		flows[f.Alias] = f.Execs
	}
	configs := map[string]map[string]string{}
	for _, c := range realm.Configs {
		configs[c.Alias] = c.Config
	}
	allowed := map[string]bool{"auth-cookie": true, "auth-username-form": true, "webauthn-authenticator-passwordless": true, "conditional-level-of-authentication": true}
	levels := 0
	var walk func(alias string, depth int)
	walk = func(alias string, depth int) {
		execs, ok := flows[alias]
		if !ok || depth > 10 {
			t.Fatalf("flow %q not in the realm (or nested too deep)", alias)
		}
		passkey := false
		for _, e := range execs {
			passkey = passkey || (e.Authenticator == "webauthn-authenticator-passwordless" && e.Requirement == "REQUIRED")
		}
		for _, e := range execs {
			if e.Requirement == "DISABLED" {
				continue
			}
			if e.FlowAlias != "" {
				walk(e.FlowAlias, depth+1)
				continue
			}
			if !allowed[e.Authenticator] {
				t.Errorf("flow %q uses %q: review whether it can reach a level without the passkey, then list it in this test", alias, e.Authenticator)
			}
			if e.Authenticator != "conditional-level-of-authentication" {
				continue
			}
			levels++
			if lvl := configs[e.Config]["loa-condition-level"]; lvl != "3" {
				t.Errorf("flow %q sets level %q (config %q); the realm has only level 3 (aal3)", alias, lvl, e.Config)
			}
			if !passkey {
				t.Errorf("flow %q reaches a level without a REQUIRED webauthn-authenticator-passwordless step: a token could say aal3 without the passkey", alias)
			}
		}
	}
	walk(realm.BrowserFlow, 0)
	if levels == 0 {
		t.Fatal("the browser flow sets no level: no login could reach aal3, update this test with the realm")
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
		if raw, ok := c.Attributes["acr.loa.map"]; ok {
			oneLevel("client "+c.ClientID, raw)
		}
	}
	if persons == 0 {
		t.Fatal("no person client found in the realm file: the markers changed, update this test")
	}
}
