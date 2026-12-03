package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Guard: the page's own return check (web/approval/return.js) and its intent reader run the cases of the core's rule (internal/weborigin/testdata/return-cases.json)
// and the golden vector of internal/change. The page is JavaScript, so node runs them. A machine without node skips; CI (CI is set) must have it.
func TestReturnCheckAndChangeReaderInJavaScript(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("node is not installed: the page's return check cannot be tested")
		}
		t.Skip("node is not installed")
	}
	out, err := exec.Command(node, "--test", "testdata/return.test.mjs").CombinedOutput()
	if err != nil {
		t.Fatalf("node --test failed: %v\n%s", err, out)
	}
}

// The return origins reach the page through /config.json, always as an array, and the policy does not widen (the page navigates away with location.assign and a link,
// neither of which needs a CSP source).
func TestReturnOriginsInConfigAndPolicyUnchanged(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(dir+"/index.html", []byte("<!doctype html>"), 0o600)
	ro, err := parseReturnOrigins("https://console.example.com, https://console.example.com,http://localhost:5173", true)
	if err != nil || len(ro) != 2 {
		t.Fatalf("%v %v", ro, err)
	}
	cfg := pageConfig{Issuer: "https://idp.example", ClientID: "qv-approval", API: "https://core.example", ReturnOrigins: ro}
	w := httptest.NewRecorder()
	Handler(dir, cfg).ServeHTTP(w, httptest.NewRequest("GET", "/config.json", nil))
	var got pageConfig
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got.ReturnOrigins) != 2 || got.ReturnOrigins[0] != "https://console.example.com" {
		t.Errorf("config.json: %s", w.Body)
	}
	if csp := w.Header().Get("Content-Security-Policy"); strings.Contains(csp, "console.example.com") || !strings.Contains(csp, "form-action 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("CSP %q", csp)
	}
	none, _ := parseReturnOrigins("", false)
	if b, _ := json.Marshal(pageConfig{ReturnOrigins: none}); !strings.Contains(string(b), `"return_origins":[]`) {
		t.Errorf("an empty list is not an array: %s", b)
	}
}

// Guard: a bad return origin stops the start; production refuses http even on loopback.
func TestReturnOriginsRefusals(t *testing.T) {
	for list, prod := range map[string]bool{
		"https://console.example.com/app":    false,
		"https://console.example.com/":       false,
		"https://*.example.com":              false,
		"*":                                  false,
		"console.example.com":                false,
		"https://console.example.com@evil.x": false,
		"https://console.example.com,https://bad.example/x": false,
		"http://console.example.com":                        false,
		"HTTPS://Console.example.com":                       false,
		"https://console.example.com:443":                   false,
		"http://localhost:5173":                             true,
	} {
		if _, err := parseReturnOrigins(list, !prod); err == nil {
			t.Errorf("%q accepted (loopback http allowed: %v)", list, !prod)
		}
	}
	if err := run([]string{"-issuer", "https://idp.example", "-api", "https://core.example", "-dir", t.TempDir(), "-return-origins", "https://a.example/x"}); err == nil || !strings.Contains(err.Error(), "-return-origins") {
		t.Errorf("run: %v", err)
	}
}
