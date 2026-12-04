package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/idp"
)

// Guard: Gate's side round-trips: keygen, the Vault seals to the public key, open gives the secret back; another key fails; the key is never overwritten.
func TestKeygenAndOpenRoundTrip(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	if err := run([]string{"keygen", "-out", key}); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(key); st.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v", st.Mode())
	}
	if err := run([]string{"keygen", "-out", key}); err == nil {
		t.Error("keygen overwrote a key")
	}
	raw, _ := os.ReadFile(key)
	_ = raw
	// the public half is what keygen prints; reconstruct it from the file to seal as the Vault does
	pubB64 := readPub(t, key)
	pub, err := idp.ParsePublicKey(pubB64)
	if err != nil {
		t.Fatal(err)
	}
	blob, _ := idp.Seal(pub, "agentgate-acme", idp.NewSecret("the-secret"))
	in, out := filepath.Join(dir, "blob"), filepath.Join(dir, "secret")
	os.WriteFile(in, []byte(blob+"\n"), 0o600)
	if err := run([]string{"open", "-key", key, "-in", in, "-out", out}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(out); strings.TrimSpace(string(b)) != "the-secret" {
		t.Errorf("secret %q", b)
	}
	other := filepath.Join(dir, "other")
	run([]string{"keygen", "-out", other})
	if err := run([]string{"open", "-key", other, "-in", in, "-out", filepath.Join(dir, "x")}); err == nil {
		t.Error("the wrong key opened it")
	}
}

func readPub(t *testing.T, keyFile string) string {
	t.Helper()
	b, _ := os.ReadFile(keyFile)
	raw, err := base64DecodeStd(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != 64 {
		t.Fatal("bad key file")
	}
	return base64Std(raw[32:])
}

func base64DecodeStd(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
func base64Std(b []byte) string                { return base64.StdEncoding.EncodeToString(b) }
