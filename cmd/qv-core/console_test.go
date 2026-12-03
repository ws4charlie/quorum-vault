package main

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
)

// Guards: a console that is on without its org, with a bad origin, or settings given while it is off, stops the start before TLS, the database or
// anything is opened. The start refuses; it never serves a console that checks no org or a CORS list that was meant to be narrower.
func TestConsoleStartRefusals(t *testing.T) {
	bin := build(t)
	base := []string{"-dev-actor-header=false", "-oidc-issuer", "https://idp.example"}
	for name, c := range map[string]struct {
		args []string
		env  []string
		want string
	}{
		"on, no org":                     {[]string{"-console"}, nil, "-console-org"},
		"on, no approval page origin":    {[]string{"-console", "-console-org", "o1"}, nil, "approval-page-origin"},
		"approval origin with a path":    {[]string{"-console", "-console-org", "o1", "-approval-page-origin", "https://approve.example/x"}, nil, "approval-page-origin"},
		"approval origin wildcard":       {[]string{"-console", "-console-org", "o1", "-approval-page-origin", "https://*.example"}, nil, "approval-page-origin"},
		"approval origin http in prod":   {[]string{"-console", "-console-org", "o1", "-approval-page-origin", "http://localhost:8090"}, nil, "approval-page-origin"},
		"approval origin while off":      {[]string{"-approval-page-origin", "https://approve.example"}, nil, "-console is off"},
		"change ttl below a minute":      {[]string{"-console", "-console-org", "o1", "-change-ttl", "30s"}, nil, "-change-ttl"},
		"on, no org (env)":               {nil, []string{"QV_CONSOLE=1"}, "QV_CONSOLE_ORG"},
		"on, blank org":                  {[]string{"-console", "-console-org", "  "}, nil, "-console-org"},
		"wildcard origin":                {[]string{"-console", "-console-org", "o1", "-console-origins", "*"}, nil, "no wildcard"},
		"wildcard subdomain":             {[]string{"-console", "-console-org", "o1", "-console-origins", "https://*.example.com"}, nil, "no wildcard"},
		"origin with a path":             {[]string{"-console", "-console-org", "o1", "-console-origins", "https://console.example/app"}, nil, "console origin"},
		"http origin in prod":            {[]string{"-console", "-console-org", "o1", "-console-origins", "http://localhost:5173"}, nil, "http is refused in production"},
		"one bad of two":                 {[]string{"-console", "-console-org", "o1", "-console-origins", "https://console.example,https://bad.example/"}, nil, "console origin"},
		"org with a space":               {[]string{"-console", "-console-org", "a b"}, nil, "-console-org"},
		"org starts with dash":           {[]string{"-console", "-console-org", "-x"}, nil, "-console-org"},
		"reads 0":                        {[]string{"-console", "-console-org", "o1", "-console-reads-per-min", "0"}, nil, "-console-reads-per-min"},
		"reads -1 (env)":                 {[]string{"-console", "-console-org", "o1"}, []string{"QV_CONSOLE_READS_PER_MIN=-1"}, "-console-reads-per-min"},
		"writes 0":                       {[]string{"-console", "-console-org", "o1", "-console-writes-per-min", "0"}, nil, "-console-writes-per-min"},
		"writes 0 (env)":                 {[]string{"-console", "-console-org", "o1"}, []string{"QV_CONSOLE_WRITES_PER_MIN=0"}, "-console-writes-per-min"},
		"reads not a number":             {[]string{"-console", "-console-org", "o1"}, []string{"QV_CONSOLE_READS_PER_MIN=abc"}, "QV_CONSOLE_READS_PER_MIN"},
		"writes not a number":            {[]string{"-console", "-console-org", "o1"}, []string{"QV_CONSOLE_WRITES_PER_MIN=1x"}, "QV_CONSOLE_WRITES_PER_MIN"},
		"bad number, console off":        {nil, []string{"QV_CONSOLE_READS_PER_MIN=abc"}, "QV_CONSOLE_READS_PER_MIN"},
		"interval negative":              {[]string{"-console", "-console-org", "o1", "-console-reconcile-interval", "-1m"}, nil, "-console-reconcile-interval"},
		"wallet interval 0":              {[]string{"-console", "-console-org", "o1", "-console-wallet-balances-interval", "0"}, nil, "-console-wallet-balances-interval"},
		"wallet interval not a duration": {nil, []string{"QV_CONSOLE_WALLET_BALANCES_INTERVAL=soon"}, "QV_CONSOLE_WALLET_BALANCES_INTERVAL"},
		"interval not a duration":        {nil, []string{"QV_CONSOLE_RECONCILE_INTERVAL=soon"}, "QV_CONSOLE_RECONCILE_INTERVAL"},
		"/v2 audience is the console's":  {[]string{"-oidc-audience", "qv-console"}, nil, "console's audience"},
		"org while off":                  {[]string{"-console-org", "o1"}, nil, "-console is off"},
		"origins while off":              {[]string{"-console-origins", "https://console.example"}, nil, "-console is off"},
		"origins (env) while off":        {nil, []string{"QV_CONSOLE_ORIGINS=https://console.example"}, "-console is off"},
	} {
		out := start(t, bin, c.env, append(append([]string{}, base...), c.args...)...)
		if !strings.Contains(out, c.want) {
			t.Errorf("%s: want %q in:\n%s", name, c.want, out)
		}
		if strings.Contains(out, "nonexistent.json") {
			t.Errorf("%s: the start got as far as reading the custody config:\n%s", name, out)
		}
	}
}

// Guard: the /v2 verifier refuses a token that also names the console's audience, so no one token works on both APIs. It is built by the same helper
// run uses, so removing RejectAudiences from it fails here.
func TestV2RefusesATokenNamingTheConsoleAudience(t *testing.T) {
	is := authtest.New("https://idp.test/realms/qv", "qv-core")
	cfg := v2AuthConfig("https://idp.test/realms/qv", "qv-core", "", "roles", "aal3", 5*time.Minute, 12*time.Hour, nil)
	cfg.StaticJWKS = is.JWKS()
	a, err := auth.New(cfg, auth.Test, false)
	if err != nil {
		t.Fatal(err)
	}
	try := func(aud any) *auth.Failure {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", "Bearer "+is.Token(authtest.Spec{Sub: "u", Roles: []string{"operator"}, Claims: map[string]any{"aud": aud}}))
		_, f := a.Authenticate(r)
		return f
	}
	if f := try([]string{"qv-core"}); f != nil {
		t.Fatalf("a plain /v2 token: %v", f)
	}
	if f := try([]string{"qv-core", "qv-console"}); f == nil {
		t.Fatal("a token naming both qv-core and qv-console was accepted on /v2")
	}
}
