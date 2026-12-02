package main

import (
	"strings"
	"testing"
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
		"on, no org":              {[]string{"-console"}, nil, "-console-org"},
		"on, no org (env)":        {nil, []string{"QV_CONSOLE=1"}, "QV_CONSOLE_ORG"},
		"on, blank org":           {[]string{"-console", "-console-org", "  "}, nil, "-console-org"},
		"wildcard origin":         {[]string{"-console", "-console-org", "o1", "-console-origins", "*"}, nil, "no wildcard"},
		"wildcard subdomain":      {[]string{"-console", "-console-org", "o1", "-console-origins", "https://*.example.com"}, nil, "no wildcard"},
		"origin with a path":      {[]string{"-console", "-console-org", "o1", "-console-origins", "https://console.example/app"}, nil, "console origin"},
		"http origin in prod":     {[]string{"-console", "-console-org", "o1", "-console-origins", "http://localhost:5173"}, nil, "http is refused in production"},
		"one bad of two":          {[]string{"-console", "-console-org", "o1", "-console-origins", "https://console.example,https://bad.example/"}, nil, "console origin"},
		"org while off":           {[]string{"-console-org", "o1"}, nil, "-console is off"},
		"origins while off":       {[]string{"-console-origins", "https://console.example"}, nil, "-console is off"},
		"origins (env) while off": {nil, []string{"QV_CONSOLE_ORIGINS=https://console.example"}, "-console is off"},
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
