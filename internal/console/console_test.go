package console

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
	"github.com/ws4charlie/quorum-vault/internal/custody"
)

const (
	tIss      = "https://idp.test/realms/qv"
	tAud      = "qv-core"
	tOrg      = "tenant-1"
	tApproval = "https://approve.example"
)

// deadPool is a pool whose database is nobody: nothing connects until a query runs, and then it is refused at once.
func deadPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	p, err := pgxpool.New(context.Background(), "postgres://nobody@127.0.0.1:1/none?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

type rig struct {
	is   *authtest.Issuer
	api  *API
	h    http.Handler
	core http.Handler // the /v2 handler, with the core's own authenticator
	now  time.Time
}

func newRig(t *testing.T, mut func(*Config)) *rig {
	t.Helper()
	is := authtest.New(tIss, tAud)
	base := is.Config()
	base.RejectAudiences = []string{Audience} // as qv-core sets it
	cauth, err := NewAuthenticator(base, auth.Test)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Org: tOrg, ApprovalOrigin: tApproval, Origins: []string{"https://console.example"}, Limits: DefaultLimits}
	if mut != nil {
		mut(&cfg)
	}
	a, err := New(cfg, Deps{Authn: cauth, Pool: deadPool(t), ChainID: "eip155:1"})
	if err != nil {
		t.Fatal(err)
	}
	coreAuth, err := auth.New(base, auth.Test, false)
	if err != nil {
		t.Fatal(err)
	}
	return &rig{is: is, api: a, h: a.Handler(), core: custody.NewAPI(nil, nil, nil, coreAuth).Handler()}
}

// consoleToken is what the console's IdP client issues: aud is an array with qv-console, org, console roles, no acr.
func (g *rig) consoleToken(sub string, roles []string, mut func(*authtest.Spec)) string {
	s := authtest.Spec{Sub: sub, Roles: roles, Client: "allowra-console", ACR: "-",
		Claims: map[string]any{"aud": []string{"allowra-console", Audience}, "org": tOrg}}
	if mut != nil {
		mut(&s)
	}
	return g.is.Token(s)
}

func (g *rig) get(h http.Handler, path, token string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", path, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

type errBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
	Field   string `json:"field"`
}

func wantError(t *testing.T, w *httptest.ResponseRecorder, status int, code string) errBody {
	t.Helper()
	var b errBody
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatalf("body %q is not JSON: %v", w.Body.String(), err)
	}
	if w.Code != status || b.Error != code || b.Message == "" {
		t.Fatalf("got %d %+v, want %d %s with a message (flat shape)", w.Code, b, status, code)
	}
	return b
}

var viewer = []string{"console-viewer"}

// The console's own token works; its shape is what KC2's client emits (aud array, org, console roles, no passkey level).
func TestConsoleTokenIsAccepted(t *testing.T) {
	g := newRig(t, nil)
	for _, role := range []string{"console-viewer", "console-operator", "console-approver", "console-admin"} {
		w := g.get(g.h, "/console/v1/health", g.consoleToken("u-1", []string{role}, nil))
		if w.Code != 200 {
			t.Errorf("%s: %d %s", role, w.Code, w.Body)
		}
	}
	var h healthResponse
	w := g.get(g.h, "/console/v1/health", g.consoleToken("u-1", viewer, nil))
	if err := json.Unmarshal(w.Body.Bytes(), &h); err != nil || !h.Core.Up || h.Core.DB != "down" || h.Core.AuditChain != nil || h.Chain.ID != "eip155:1" || h.Chain.ReconcileClean != nil {
		t.Fatalf("a dead database is reported as down, the rest null (never a fake value): %+v %v", h, err)
	}
}

// Guard: a console token is refused on /v2 and a /v2 token on /console/v1, by audience, in both directions.
func TestCrossAudienceIsRefusedBothWays(t *testing.T) {
	g := newRig(t, nil)
	ct := g.consoleToken("u-1", []string{"console-admin"}, nil)
	w := g.get(g.core, "/v2/reconcile", ct)
	if w.Code != 401 || !strings.Contains(w.Body.String(), "wrong audience") {
		t.Errorf("console token on /v2: %d %s", w.Code, w.Body)
	}
	v2 := g.is.Token(authtest.Spec{Sub: "u-1", Roles: []string{"operator", "admin"}, Claims: map[string]any{"org": tOrg}})
	wantError(t, g.get(g.h, "/console/v1/health", v2), 401, CodeUnauthorized)
	// the premise: the same token is a good /v2 token (the core's authenticator takes it)
	coreAuth, _ := auth.New(g.is.Config(), auth.Test, false)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+v2)
	if _, fail := coreAuth.Authenticate(r); fail != nil {
		t.Fatalf("the /v2 token is not a good /v2 token: %v", fail)
	}
}

// Guard: an ID token (typ ID) with a good audience is not a bearer for the API.
func TestIDTokenIsRefused(t *testing.T) {
	g := newRig(t, nil)
	id := g.consoleToken("u-1", viewer, func(s *authtest.Spec) { s.Claims["typ"] = "ID" })
	wantError(t, g.get(g.h, "/console/v1/health", id), 401, CodeUnauthorized)
	acc := g.consoleToken("u-1", viewer, func(s *authtest.Spec) { s.Claims["typ"] = "Bearer" })
	if w := g.get(g.h, "/console/v1/health", acc); w.Code != 200 {
		t.Errorf("an access token (typ Bearer): %d %s", w.Code, w.Body)
	}
}

// Guard: one token that names both audiences works on neither surface.
func TestTokenWithBothAudiencesWorksOnNeither(t *testing.T) {
	g := newRig(t, nil)
	both := g.consoleToken("u-1", []string{"console-admin", "operator"}, func(s *authtest.Spec) {
		s.Claims["aud"] = []string{"allowra-console", Audience, tAud}
	})
	wantError(t, g.get(g.h, "/console/v1/health", both), 401, CodeUnauthorized)
	if w := g.get(g.core, "/v2/reconcile", both); w.Code != 401 || !strings.Contains(w.Body.String(), "wrong audience") {
		t.Errorf("both audiences on /v2: %d %s", w.Code, w.Body)
	}
}

// Guard: an org that is missing or another is refused 403 org_mismatch, before the roles are looked at.
func TestOrgMismatch(t *testing.T) {
	g := newRig(t, nil)
	other := g.consoleToken("u-1", viewer, func(s *authtest.Spec) { s.Claims["org"] = "tenant-2" })
	none := g.consoleToken("u-1", viewer, func(s *authtest.Spec) { delete(s.Claims, "org") })
	empty := g.consoleToken("u-1", viewer, func(s *authtest.Spec) { s.Claims["org"] = "" })
	noRoleOther := g.consoleToken("u-1", nil, func(s *authtest.Spec) { s.Claims["org"] = "tenant-2" })
	for name, tok := range map[string]string{"another org": other, "no org": none, "empty org": empty, "wrong org and no role": noRoleOther} {
		w := g.get(g.h, "/console/v1/health", tok)
		wantError(t, w, 403, CodeOrgMismatch)
		if strings.Contains(w.Body.String(), tOrg) {
			t.Errorf("%s: the answer tells the configured org: %s", name, w.Body)
		}
	}
}

// People only, a login level that is not aal3 is fine, and the 12 h session limit holds.
func TestWhoMayCall(t *testing.T) {
	g := newRig(t, nil)
	svc := g.consoleToken("svc", viewer, func(s *authtest.Spec) { s.Service, s.Client = true, "qv-svc" })
	wantError(t, g.get(g.h, "/console/v1/health", svc), 401, CodeUnauthorized) // a client-credentials token has no auth_time
	old := g.consoleToken("u-1", viewer, func(s *authtest.Spec) { s.AuthAge = 13 * time.Hour })
	wantError(t, g.get(g.h, "/console/v1/health", old), 401, CodeUnauthorized)
	low := g.consoleToken("u-1", viewer, func(s *authtest.Spec) { s.ACR = "1" })
	if w := g.get(g.h, "/console/v1/health", low); w.Code != 200 {
		t.Errorf("acr 1: %d %s (the console asks for no passkey level)", w.Code, w.Body)
	}
	wantError(t, g.get(g.h, "/console/v1/health", ""), 401, CodeUnauthorized)
}

// The console's roles are read from the `roles` claim under their own names; a /v2 role carries no console power.
func TestRoles(t *testing.T) {
	g := newRig(t, nil)
	for name, roles := range map[string][]string{"no roles": nil, "v2 roles": {"requester", "approver", "operator", "admin"}, "unknown": {"console-root"}} {
		wantError(t, g.get(g.h, "/console/v1/health", g.consoleToken("u-1", roles, nil)), 403, CodeForbidden)
		_ = name
	}
	// and a console role is nothing on /v2: the core's authenticator does not know the names
	core, _ := auth.New(func() auth.Config { c := g.is.Config(); return c }(), auth.Test, false)
	tok := g.is.Token(authtest.Spec{Sub: "u-1", Roles: []string{"console-admin"}})
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	p, fail := core.Authenticate(r)
	if fail != nil || len(p.Roles) != 0 {
		t.Fatalf("a console role on the /v2 authenticator: %+v %v", p, fail)
	}
}

// Errors are flat, a 401 carries this API's challenge, and a 404 is in the same shape.
func TestErrorShape(t *testing.T) {
	g := newRig(t, nil)
	w := g.get(g.h, "/console/v1/health", "")
	wantError(t, w, 401, CodeUnauthorized)
	if c := w.Header().Get("WWW-Authenticate"); !strings.Contains(c, `realm="qv-console"`) || strings.Contains(c, "qv-core") {
		t.Errorf("challenge: %q", c)
	}
	var raw map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &raw)
	if len(raw) != 2 {
		t.Errorf("a 401 has exactly error and message: %v", raw)
	}
	wantError(t, g.get(g.h, "/console/v1/nothing", g.consoleToken("u-1", viewer, nil)), 404, CodeNotFound)
}

// Guard: a route with no rule does not start.
func TestRouteWithoutRulePanics(t *testing.T) {
	g := newRig(t, nil)
	defer func() {
		if r := recover(); r == nil || !strings.Contains(r.(string), "without an auth rule") {
			t.Fatalf("recover = %v", r)
		}
	}()
	g.api.handle(http.NewServeMux(), "GET /console/v1/unruled", func(http.ResponseWriter, *http.Request) {})
}

// Every route that Handler registers has a rule, and the table has no route Handler lacks.
func TestHandlerRoutesAreTheRuleTable(t *testing.T) {
	g := newRig(t, nil)
	for pattern := range consoleRules {
		method, path, _ := strings.Cut(pattern, " ")
		w := g.get(g.h, path, g.consoleToken("tbl-"+pattern, viewer, nil))
		if method == "GET" && w.Code == 404 {
			t.Errorf("%s: the table lists it, Handler does not serve it", pattern)
		}
	}
}

// ---- paging ----

func TestQueryRefusesUnknownAndRepeatedParameters(t *testing.T) {
	get := func(q string) (map[string]string, *Error) {
		return Query(httptest.NewRequest("GET", "/x?"+q, nil), true, "kind")
	}
	if m, e := get("kind=a&limit=5"); e != nil || m["kind"] != "a" {
		t.Fatal(e, m)
	}
	for q, field := range map[string]string{"colour=red": "colour", "kind=a&kind=b": "kind", "limit=1&limit=2": "limit"} {
		if _, e := get(q); e == nil || e.Status != 400 || e.Field != field || e.Code != CodeInvalidRequest {
			t.Errorf("%s: %+v", q, e)
		}
	}
	if _, e := Query(httptest.NewRequest("GET", "/x?limit=5", nil), false); e == nil {
		t.Error("limit on a route that is not paged was accepted")
	}
}

func TestPageLimits(t *testing.T) {
	cases := map[string]int{"": DefaultLimit, "1": 1, "200": 200}
	for in, want := range cases {
		q := map[string]string{}
		if in != "" {
			q["limit"] = in
		}
		if p, e := ParsePage(q); e != nil || p.Limit != want {
			t.Errorf("limit %q: %+v %v", in, p, e)
		}
	}
	for _, in := range []string{"0", "-1", "201", "x", "1.5", " 5"} {
		if _, e := ParsePage(map[string]string{"limit": in}); e == nil || e.Field != "limit" {
			t.Errorf("limit %q accepted", in)
		}
	}
	if _, e := ParsePage(map[string]string{"cursor": strings.Repeat("a", 2000)}); e == nil || e.Field != "cursor" {
		t.Error("a 2000 byte cursor was accepted")
	}
}

func TestCursorRoundTrip(t *testing.T) {
	type pos struct {
		Seq int64 `json:"seq"`
	}
	c, err := EncodeCursor(pos{Seq: 42})
	if err != nil {
		t.Fatal(err)
	}
	var got pos
	if e := DecodeCursor(c, &got); e != nil || got.Seq != 42 {
		t.Fatal(e, got)
	}
	for _, bad := range []string{"!!!", "e30", "eyJ4IjoxfQ" /* {"x":1}: not pos's field */, ""} {
		if bad == "e30" { // {} decodes: an empty position is the handler's to judge
			continue
		}
		if e := DecodeCursor(bad, &pos{}); e == nil || e.Status != 400 || e.Field != "cursor" {
			t.Errorf("cursor %q accepted", bad)
		}
	}
}

// ---- rate limit ----

func TestRateLimitPerCallerAndClass(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := newLimiter(func() time.Time { return now })
	for i := 0; i < 3; i++ {
		if ok, _ := l.take("a", false, 3); !ok {
			t.Fatalf("read %d refused", i)
		}
	}
	ok, retry := l.take("a", false, 3)
	if ok || retry < 19*time.Second || retry > 21*time.Second {
		t.Fatalf("4th read: ok=%v retry=%v (3 a minute: one token every 20 s)", ok, retry)
	}
	if ok, _ := l.take("b", false, 3); !ok {
		t.Error("another caller shares the bucket")
	}
	if ok, _ := l.take("a", true, 1); !ok {
		t.Error("writes share the read bucket")
	}
	if ok, _ := l.take("a", true, 1); ok {
		t.Error("a second write inside the minute at 1/min")
	}
	now = now.Add(21 * time.Second)
	if ok, _ := l.take("a", false, 3); !ok {
		t.Error("no refill after 21 s")
	}
	if ok, _ := l.take("a", false, 3); ok {
		t.Error("refill was more than one token")
	}
}

func TestRateLimitAnswers429WithRetryAfter(t *testing.T) {
	g := newRig(t, func(c *Config) { c.Limits = Limits{ReadsPerMin: 2, WritesPerMin: 1} })
	tok := g.consoleToken("u-1", viewer, nil)
	for i := 0; i < 2; i++ {
		if w := g.get(g.h, "/console/v1/health", tok); w.Code != 200 {
			t.Fatalf("call %d: %d", i, w.Code)
		}
	}
	w := g.get(g.h, "/console/v1/health", tok)
	wantError(t, w, 429, CodeRateLimited)
	if ra := w.Header().Get("Retry-After"); ra == "" || ra == "0" {
		t.Errorf("Retry-After = %q", ra)
	}
	if w := g.get(g.h, "/console/v1/health", g.consoleToken("u-2", viewer, nil)); w.Code != 200 {
		t.Errorf("another user is limited too: %d", w.Code)
	}
	// a refused token is not counted against anyone, and an unauthenticated flood does not fill the table
	for i := 0; i < 5; i++ {
		wantError(t, g.get(g.h, "/console/v1/health", ""), 401, CodeUnauthorized)
	}
}

func TestNewRefusesWhatItCannotServe(t *testing.T) {
	is := authtest.New(tIss, tAud)
	cauth, _ := NewAuthenticator(is.Config(), auth.Test)
	for _, org := range []string{"", " ", "a b", "-x", strings.Repeat("a", 129)} {
		if _, err := New(Config{Org: org, Limits: DefaultLimits}, Deps{Authn: cauth, Pool: deadPool(t)}); err == nil {
			t.Errorf("org %q accepted", org)
		}
	}
	if _, err := New(Config{Org: tOrg, ApprovalOrigin: tApproval, Limits: DefaultLimits}, Deps{Pool: deadPool(t)}); err == nil {
		t.Error("no authenticator accepted")
	}
	for _, l := range []Limits{{}, {ReadsPerMin: 0, WritesPerMin: 5}, {ReadsPerMin: 5, WritesPerMin: 0}, {ReadsPerMin: -1, WritesPerMin: 5}, {ReadsPerMin: 5, WritesPerMin: -1}} {
		if _, err := New(Config{Org: tOrg, ApprovalOrigin: tApproval, Limits: l}, Deps{Authn: cauth, Pool: deadPool(t)}); err == nil {
			t.Errorf("limits %+v accepted: there is no zero-means-default or off", l)
		}
	}
	if _, err := New(Config{Org: tOrg, ApprovalOrigin: tApproval, Limits: DefaultLimits, ReconcileEvery: -time.Second}, Deps{Authn: cauth, Pool: deadPool(t)}); err == nil {
		t.Error("a negative reconcile interval was accepted")
	}
}
