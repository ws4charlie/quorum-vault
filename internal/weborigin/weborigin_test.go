package weborigin

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestCheck: an approver origin is accepted only in the exact form a browser writes into clientDataJSON (lowercase, ASCII/punycode,
// no default or empty port, no path), and http only on an exact loopback host outside production. On 0b9b109 the gateway used
// strings.HasPrefix(o, "http://localhost"); the first version of this fix still accepted the non-canonical forms, which never match.
func TestCheck(t *testing.T) {
	cases := []struct {
		origin    string
		dev, prod bool   // accepted with dev/test, accepted in production
		canonical string // when refused for form only: the canonical form the error must name
	}{
		{"https://a.example", true, true, ""},
		{"https://a.example:8443", true, true, ""},
		{"https://xn--bcher-kva.example", true, true, ""},
		{"https://[2001:db8::1]", true, true, ""},
		{"http://localhost:8080", true, false, ""},
		{"http://localhost", true, false, ""},
		{"http://127.0.0.1:8080", true, false, ""},
		{"http://[::1]:8080", true, false, ""},

		{"http://localhost.evil.example", false, false, ""},
		{"http://localhost.evil.example:8080", false, false, ""},
		{"http://localhostevil.example", false, false, ""},
		{"http://a.example", false, false, ""},
		{"ftp://a.example", false, false, ""},
		{"a.example", false, false, ""},
		{"https://", false, false, ""},
		{"https://a.example/path", false, false, "https://a.example"},
		{"https://a.example/", false, false, "https://a.example"},
		{"http://localhost/", false, false, "http://localhost"},
		{"https://a.example?x=1", false, false, "https://a.example"},
		{"https://a.example#f", false, false, "https://a.example"},
		{"https://user@a.example", false, false, "https://a.example"},

		{"HTTPS://a.example", false, false, "https://a.example"},
		{"https://A.Example", false, false, "https://a.example"},
		{"http://LOCALHOST:8080", false, false, "http://localhost:8080"},
		{"https://a.example.", false, false, "https://a.example"},
		{"https://a.example:443", false, false, "https://a.example"},
		{"http://localhost:80", false, false, "http://localhost"},
		{"https://a.example:", false, false, "https://a.example"},
		{"https://a.example:0443", false, false, "https://a.example"},
		{"https://a.example:99999", false, false, ""},
		{"http://[0:0:0:0:0:0:0:1]:8080", false, false, "http://[::1]:8080"},
		{"https://[2001:DB8::1]", false, false, "https://[2001:db8::1]"},
		{"https://a%2eexample", false, false, ""},
		{"http://local%68ost:8080", false, false, ""},
		{"https://bücher.example", false, false, "punycode"},
	}
	for _, c := range cases {
		for _, dev := range []bool{true, false} {
			want := c.prod
			if dev {
				want = c.dev
			}
			err := Check(c.origin, dev)
			if got := err == nil; got != want {
				t.Errorf("dev=%v origin %q: accepted=%v, want %v (err %v)", dev, c.origin, got, want, err)
				continue
			}
			if err == nil {
				continue
			}
			if !strings.Contains(err.Error(), "origin") {
				t.Errorf("origin %q: error does not name the origin rule: %v", c.origin, err)
			}
			if c.canonical != "" && !strings.Contains(err.Error(), c.canonical) {
				t.Errorf("origin %q: error does not name the canonical form %q: %v", c.origin, c.canonical, err)
			}
		}
	}
}

// Guard: the return URL's origin must equal an allowed origin. The tricks that a prefix, suffix or loose parser lets through are refused. The cases are in
// internal/weborigin/testdata/return-cases.json, and the page's own check (web/approval/return.js) runs the same file (cmd/qv-approval-web).
func TestCheckReturn(t *testing.T) {
	b, err := os.ReadFile("testdata/return-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Allowed []string `json:"allowed"`
		OK      []string `json:"ok"`
		Bad     []string `json:"bad"`
	}
	if err := json.Unmarshal(b, &c); err != nil || len(c.OK) == 0 || len(c.Bad) == 0 {
		t.Fatalf("cases: %v", err)
	}
	for _, u := range c.OK {
		if err := CheckReturn(u, c.Allowed, true); err != nil {
			t.Errorf("%q refused: %v", u, err)
		}
	}
	for _, u := range c.Bad {
		if err := CheckReturn(u, c.Allowed, true); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
	if err := CheckReturn("https://console.example.com/"+strings.Repeat("a", 2100), c.Allowed, true); err == nil {
		t.Error("a URL of 2100 characters accepted")
	}
	// production: http is refused even on loopback, whatever the list says
	if err := CheckReturn("http://localhost:5173/cb", c.Allowed, false); err == nil {
		t.Error("http accepted in production")
	}
	if err := CheckReturn("https://console.example.com/", nil, false); err == nil {
		t.Error("accepted with no allowed origin")
	}
}
