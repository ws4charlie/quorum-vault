// Package idptest has a fake Keycloak admin API for the tests of everything that uses the IdP adapter (idp, consoleflows): enough of the REST surface that the adapter
// calls, with Keycloak's behaviour that matters here (a new service account holds the realm's default roles; a client with a service account gets the
// service_account scope). The adapter's real behaviour is checked against a real Keycloak (idp/keycloak_real_test.go and the kind case).
package idptest

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
)

type client map[string]any

// Fake is a fake Keycloak with one realm.
type Fake struct {
	*httptest.Server
	Realm string

	mu        sync.Mutex
	roles     map[string]bool
	clients   map[string]client // by internal id
	scopeMaps map[string]map[string]bool
	userRoles map[string]map[string]bool // service account user id -> realm role names
	userCl    map[string][]string        // client roles (names) of a user, for the refusal test
	secrets   map[string]string
	Mutations int // POST, PUT and DELETE calls to the admin API (the token endpoint excluded)
	Fail      int // the next Fail admin calls answer 503
	Calls     []string
}

// New starts the fake with the roles gate, operator and the realm defaults, and returns the directory of the adapter's credentials.
func New(t *testing.T) (*Fake, string) {
	t.Helper()
	f := &Fake{Realm: "r", roles: map[string]bool{"gate": true, "operator": true, "default-roles-r": true, "offline_access": true, "uma_authorization": true},
		clients: map[string]client{}, scopeMaps: map[string]map[string]bool{}, userRoles: map[string]map[string]bool{}, userCl: map[string][]string{}, secrets: map[string]string{}}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Close)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "client_id"), []byte("qv-idp-admin"), 0o600)
	os.WriteFile(filepath.Join(dir, "client_secret"), []byte("admin-secret-"+rnd()), 0o600)
	return f, dir
}

func rnd() string { b := make([]byte, 8); rand.Read(b); return hex.EncodeToString(b) }

func js(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if v != nil {
		json.NewEncoder(w).Encode(v)
	}
}

func roleRep(n string) map[string]string { return map[string]string{"id": "role-" + n, "name": n} }

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/token") {
		js(w, 200, map[string]any{"access_token": "tok", "expires_in": 300})
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/admin/realms/"+f.Realm)
	f.Calls = append(f.Calls, r.Method+" "+p)
	if r.Method != "GET" {
		f.Mutations++
	}
	if f.Fail > 0 {
		f.Fail--
		js(w, 503, map[string]string{"errorMessage": "busy"})
		return
	}
	var body json.RawMessage
	if r.Body != nil {
		var b []byte
		b, _ = readAll(r)
		body = b
	}
	seg := strings.Split(strings.Trim(p, "/"), "/")
	switch {
	case r.Method == "GET" && len(seg) == 2 && seg[0] == "roles":
		if !f.roles[seg[1]] {
			js(w, 404, map[string]string{"errorMessage": "Could not find role"})
			return
		}
		js(w, 200, roleRep(seg[1]))
	case seg[0] == "clients" && len(seg) == 1 && r.Method == "GET":
		var out []client
		for _, c := range f.clients {
			if c["clientId"] == r.URL.Query().Get("clientId") {
				out = append(out, client{"id": c["id"], "clientId": c["clientId"]})
			}
		}
		js(w, 200, out)
	case seg[0] == "clients" && len(seg) == 1 && r.Method == "POST":
		var c client
		json.Unmarshal(body, &c)
		for _, e := range f.clients {
			if e["clientId"] == c["clientId"] {
				js(w, 409, map[string]string{"errorMessage": "Client already exists"})
				return
			}
		}
		id := "cid-" + rnd()
		c["id"] = id
		scopes, _ := c["defaultClientScopes"].([]any)
		if c["serviceAccountsEnabled"] == true {
			scopes = append(scopes, "service_account")
		}
		c["defaultClientScopes"] = scopes
		f.clients[id] = c
		f.userRoles["sa-"+id] = map[string]bool{"default-roles-r": true}
		f.secrets[id] = "secret-" + rnd()
		w.Header().Set("Location", "/clients/"+id)
		js(w, 201, nil)
	case seg[0] == "clients" && len(seg) == 2 && r.Method == "GET":
		c, ok := f.clients[seg[1]]
		if !ok {
			js(w, 404, nil)
			return
		}
		js(w, 200, c)
	case seg[0] == "clients" && len(seg) == 2 && r.Method == "PUT":
		var c client
		json.Unmarshal(body, &c)
		f.clients[seg[1]] = c
		js(w, 204, nil)
	case seg[0] == "clients" && len(seg) == 4 && seg[2] == "protocol-mappers":
		c := f.clients[seg[1]]
		var m map[string]any
		json.Unmarshal(body, &m)
		m["id"] = "m-" + rnd()
		ms, _ := c["protocolMappers"].([]any)
		c["protocolMappers"] = append(ms, m)
		js(w, 201, nil)
	case seg[0] == "clients" && len(seg) == 5 && seg[2] == "protocol-mappers" && r.Method == "PUT":
		c := f.clients[seg[1]]
		var m map[string]any
		json.Unmarshal(body, &m)
		ms, _ := c["protocolMappers"].([]any)
		for i := range ms {
			if ms[i].(map[string]any)["id"] == seg[4] {
				ms[i] = m
			}
		}
		js(w, 204, nil)
	case seg[0] == "clients" && len(seg) == 4 && seg[2] == "scope-mappings" && seg[3] == "realm":
		sm := f.scopeMaps[seg[1]]
		if sm == nil {
			sm = map[string]bool{}
			f.scopeMaps[seg[1]] = sm
		}
		switch r.Method {
		case "GET":
			out := []map[string]string{}
			for n := range sm {
				out = append(out, roleRep(n))
			}
			js(w, 200, out)
		default:
			var rs []map[string]string
			json.Unmarshal(body, &rs)
			for _, x := range rs {
				if r.Method == "POST" {
					sm[x["name"]] = true
				} else {
					delete(sm, x["name"])
				}
			}
			js(w, 204, nil)
		}
	case seg[0] == "clients" && len(seg) == 3 && seg[2] == "service-account-user":
		js(w, 200, map[string]string{"id": "sa-" + seg[1]})
	case seg[0] == "clients" && len(seg) == 3 && seg[2] == "client-secret":
		if r.Method == "POST" {
			f.secrets[seg[1]] = "secret-" + rnd()
		}
		js(w, 200, map[string]string{"type": "secret", "value": f.secrets[seg[1]]})
	case seg[0] == "users" && len(seg) == 3 && seg[2] == "role-mappings":
		var rs []map[string]string
		for n := range f.userRoles[seg[1]] {
			rs = append(rs, roleRep(n))
		}
		cm := map[string]any{}
		if len(f.userCl[seg[1]]) > 0 {
			cm["realm-management"] = f.userCl[seg[1]]
		}
		js(w, 200, map[string]any{"realmMappings": rs, "clientMappings": cm})
	case seg[0] == "users" && len(seg) == 4 && seg[2] == "role-mappings" && seg[3] == "realm":
		var rs []map[string]string
		json.Unmarshal(body, &rs)
		for _, x := range rs {
			if r.Method == "POST" {
				f.userRoles[seg[1]][x["name"]] = true
			} else {
				delete(f.userRoles[seg[1]], x["name"])
			}
		}
		js(w, 204, nil)
	case seg[0] == "users" && len(seg) == 5 && seg[4] == "composite":
		set := map[string]bool{}
		for n := range f.userRoles[seg[1]] {
			set[n] = true
			if n == "default-roles-r" {
				set["offline_access"], set["uma_authorization"] = true, true
			}
		}
		var names []string
		for n := range set {
			names = append(names, n)
		}
		sort.Strings(names)
		out := []map[string]string{}
		for _, n := range names {
			out = append(out, roleRep(n))
		}
		js(w, 200, out)
	default:
		js(w, 404, map[string]string{"errorMessage": "no such fake route " + r.Method + " " + p})
	}
}

// ---- inspection and setup for tests ----

// Client returns the stored client with the clientId, or nil.
func (f *Fake) Client(clientID string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.clients {
		if c["clientId"] == clientID {
			return c
		}
	}
	return nil
}

// Count is how many clients have the clientId.
func (f *Fake) Count(clientID string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.clients {
		if c["clientId"] == clientID {
			n++
		}
	}
	return n
}

// Secret is the secret the fake holds for the client.
func (f *Fake) Secret(clientID string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, c := range f.clients {
		if c["clientId"] == clientID {
			return f.secrets[id]
		}
	}
	return ""
}

// GrantRole gives the client's service account a realm role.
func (f *Fake) GrantRole(clientID, role string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, c := range f.clients {
		if c["clientId"] == clientID {
			f.userRoles["sa-"+id][role] = true
		}
	}
}

// GrantClientRole gives the client's service account a client role.
func (f *Fake) GrantClientRole(clientID, role string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, c := range f.clients {
		if c["clientId"] == clientID {
			f.userCl["sa-"+id] = append(f.userCl["sa-"+id], role)
		}
	}
}

// DropRole removes a realm role from the realm (a realm without the role gate).
func (f *Fake) DropRole(role string) { f.mu.Lock(); delete(f.roles, role); f.mu.Unlock() }

// AddScope adds a default client scope to the client.
func (f *Fake) AddScope(clientID, scope string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.clients {
		if c["clientId"] == clientID {
			s, _ := c["defaultClientScopes"].([]any)
			c["defaultClientScopes"] = append(s, scope)
		}
	}
}

// Roles of the client's service account (direct mappings), sorted.
func (f *Fake) Roles(clientID string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for id, c := range f.clients {
		if c["clientId"] == clientID {
			for n := range f.userRoles["sa-"+id] {
				out = append(out, n)
			}
		}
	}
	sort.Strings(out)
	return out
}

// ResetCounters zeroes the mutation counter and the call log.
func (f *Fake) ResetCounters() { f.mu.Lock(); f.Mutations, f.Calls = 0, nil; f.mu.Unlock() }

func readAll(r *http.Request) ([]byte, error) {
	var b []byte
	buf := make([]byte, 4096)
	for {
		n, err := r.Body.Read(buf)
		b = append(b, buf[:n]...)
		if err != nil {
			return b, nil
		}
	}
}
