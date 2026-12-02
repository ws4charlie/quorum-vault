package console

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
)

// Guard: a bad origin stops the start (qv-core runs ParseOrigins before it serves anything).
func TestBadOriginsAreRefused(t *testing.T) {
	for _, bad := range []string{
		"*", "https://*.example.com", "https://console.example/", "https://console.example/app", "https://console.example?x=1", "https://user@console.example",
		"console.example", "ftp://console.example", "https://CONSOLE.example", "https://console.example:443", "null", "https://good.example,*",
	} {
		if _, err := ParseOrigins(bad, true); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := ParseOrigins("http://localhost:5173", false); err == nil {
		t.Error("http loopback accepted in production")
	}
	if _, err := ParseOrigins("http://console.example", true); err == nil {
		t.Error("http on a real host accepted")
	}
	got, err := ParseOrigins(" https://console.example , http://localhost:5173,https://console.example", true)
	if err != nil || len(got) != 2 || got[0] != "https://console.example" || got[1] != "http://localhost:5173" {
		t.Errorf("%v %v", got, err)
	}
	if got, err := ParseOrigins("", false); err != nil || len(got) != 0 {
		t.Errorf("empty list: %v %v", got, err)
	}
}

func preflight(h http.Handler, origin, method, headers string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("OPTIONS", "/console/v1/health", nil)
	r.Header.Set("Origin", origin)
	r.Header.Set("Access-Control-Request-Method", method)
	if headers != "" {
		r.Header.Set("Access-Control-Request-Headers", headers)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestCORS(t *testing.T) {
	g := newRig(t, nil)
	const ok = "https://console.example"
	for _, m := range []string{"POST, DELETE", "GET, POST", "GE", "ET", "GET,POST", "get", " GET", "DELETE, GET"} { // matched exactly, never as a substring of the list
		if w := preflight(g.h, ok, m, ""); w.Code != 403 || w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("request method %q: %d %v", m, w.Code, w.Header())
		}
	}
	w := preflight(g.h, ok, "GET", "authorization, content-type, idempotency-key")
	if w.Code != 204 || w.Header().Get("Access-Control-Allow-Origin") != ok || w.Header().Get("Access-Control-Allow-Methods") != "GET, POST, DELETE" ||
		w.Header().Get("Access-Control-Allow-Headers") != "Authorization, Content-Type, Idempotency-Key" {
		t.Fatalf("preflight: %d %v", w.Code, w.Header())
	}
	for _, m := range []string{"POST", "DELETE"} {
		if w := preflight(g.h, ok, m, "Authorization"); w.Code != 204 {
			t.Errorf("%s: %d", m, w.Code)
		}
	}
	for name, w := range map[string]*httptest.ResponseRecorder{
		"other origin":   preflight(g.h, "https://evil.example", "GET", ""),
		"PUT":            preflight(g.h, ok, "PUT", ""),
		"PATCH":          preflight(g.h, ok, "PATCH", ""),
		"other header":   preflight(g.h, ok, "GET", "Authorization, X-Secret"),
		"prefix origin":  preflight(g.h, ok+".evil.example", "GET", ""),
		"suffix origin":  preflight(g.h, "https://x"+strings.TrimPrefix(ok, "https://"), "GET", ""),
		"http for https": preflight(g.h, "http://console.example", "GET", ""),
	} {
		if w.Code != 403 || w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: %d %v", name, w.Code, w.Header())
		}
	}
	// a real request: the exact origin is echoed, never credentials, always Vary: Origin; a stranger gets no header
	tok := g.consoleToken("u-1", viewer, nil)
	w = g.get(g.h, "/console/v1/health", tok, "Origin", ok)
	if w.Header().Get("Access-Control-Allow-Origin") != ok || w.Header().Get("Access-Control-Allow-Credentials") != "" || !strings.Contains(w.Header().Get("Vary"), "Origin") ||
		!strings.Contains(w.Header().Get("Access-Control-Expose-Headers"), "Retry-After") {
		t.Errorf("request: %v", w.Header())
	}
	w = g.get(g.h, "/console/v1/health", tok, "Origin", "https://evil.example")
	if w.Code != 200 || w.Header().Get("Access-Control-Allow-Origin") != "" || !strings.Contains(w.Header().Get("Vary"), "Origin") {
		t.Errorf("stranger: %d %v", w.Code, w.Header())
	}
	// errors carry the header too, or the console could not read a 401 or 429
	w = g.get(g.h, "/console/v1/health", "", "Origin", ok)
	if w.Code != 401 || w.Header().Get("Access-Control-Allow-Origin") != ok {
		t.Errorf("401: %d %v", w.Code, w.Header())
	}
	// no origin: no CORS header, still Vary
	if w := g.get(g.h, "/console/v1/health", tok); w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("an ACAO without an Origin")
	}
}

// With no origin configured, no browser is let in.
func TestNoOriginsNoCORS(t *testing.T) {
	g := newRig(t, func(c *Config) { c.Origins = nil })
	if w := preflight(g.h, "https://console.example", "GET", ""); w.Code != 403 {
		t.Errorf("preflight: %d", w.Code)
	}
	w := g.get(g.h, "/console/v1/health", g.is.Token(authtest.Spec{Sub: "x"}), "Origin", "https://console.example")
	if w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("ACAO with no origin configured")
	}
}
