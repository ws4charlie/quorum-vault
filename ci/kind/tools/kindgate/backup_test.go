package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
)

// fakeKeep makes a keep dir's content in the shape gate.sh leaves it (the share envelopes are real, the PVE bytes are not: only mpc-party reads those).
func fakeKeep(t *testing.T) backupContent {
	t.Helper()
	k, _ := crypto.GenerateKey()
	root := hex.EncodeToString(crypto.CompressPubkey(&k.PublicKey))
	addr := crypto.PubkeyToAddress(k.PublicKey).Hex()
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p8, _ := x509.MarshalPKCS8PrivateKey(rk)
	pk, _ := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	js := func(v any) []byte { b, _ := json.Marshal(v); return b }
	c := backupContent{Cluster: "x", Chain: "base-stand-in", Keyset: "hot-main-1", Address: addr, Files: map[string][]byte{
		"chain": []byte("base-stand-in\n"), "wallet_id": []byte("id\n"),
		"hot-main-1.json":  js(map[string]string{"keyset": "hot-main-1", "public_key": root, "address": addr}),
		"recovery.public":  js(map[string]any{"v": 1, "kind": "qv-recovery-public", "pve_ek": []byte("ek"), "rsa_public_pkix": pk, "fingerprint": "ff"}),
		"recovery.private": js(map[string]any{"v": 1, "kind": "qv-recovery-private", "pve_ek": []byte("ek"), "pve_dk": []byte("SECRETDK"), "rsa_private_pkcs8": p8}),
	}}
	for _, r := range []string{"a", "b", "c"} {
		R := strings.ToUpper(r)
		h := []byte(fmt.Sprintf("qv-backup-v1|hot-main-1|1|%s|ecdsa|%s|ff|ecdsa-2of3", R, root))
		ak, iv := make([]byte, 32), make([]byte, 12)
		_, _ = rand.Read(ak)
		blk, _ := aes.NewCipher(ak)
		g, _ := cipher.NewGCM(blk)
		w, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &rk.PublicKey, ak, h)
		if err != nil {
			t.Fatal(err)
		}
		c.Files["hot-main-1-"+r+".backup"] = js(map[string]any{"v": 1, "keyset_id": "hot-main-1", "generation": 1, "role": R, "alg": "ecdsa", "scheme": "ecdsa-2of3", "root_public_key": root,
			"recovery_key_fingerprint": "ff", "pve": []byte("pve"), "stripped": map[string]any{"wrapped_key": w, "iv": iv, "ct": g.Seal(nil, iv, []byte("public"), h)}})
	}
	return c
}

func TestBackupRoundTripAndRefusals(t *testing.T) {
	c := fakeKeep(t)
	if err := c.check(); err != nil {
		t.Fatal(err)
	}
	pass := []byte("correct horse battery")
	if _, err := sealBackup(c, []byte("short")); err == nil {
		t.Error("a short passphrase was accepted")
	}
	raw, err := sealBackup(c, pass)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{c.Address, "SECRETDK", "hot-main-1", "recovery"} {
		if strings.Contains(string(raw), s) {
			t.Errorf("the file shows %q", s)
		}
	}
	got, err := openBackup(raw, pass)
	if err != nil || got.check() != nil || got.Address != c.Address {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := openBackup(raw, []byte("correct horse batterz")); err == nil {
		t.Error("a wrong passphrase opened the file")
	}
	var e backupEnvelope
	_ = json.Unmarshal(raw, &e)
	e.CT[len(e.CT)/2] ^= 1
	b, _ := json.Marshal(e)
	if _, err := openBackup(b, pass); err == nil {
		t.Error("a damaged file opened")
	}

	other := fakeKeep(t)
	for what, mut := range map[string]func(*backupContent){
		"a share of another key":       func(c *backupContent) { c.Files["hot-main-1-b.backup"] = other.Files["hot-main-1-b.backup"] },
		"two parties swapped":          func(c *backupContent) { c.Files["hot-main-1-b.backup"] = c.Files["hot-main-1-a.backup"] },
		"another recovery private key": func(c *backupContent) { c.Files["recovery.private"] = other.Files["recovery.private"] },
		"another recovery pair": func(c *backupContent) {
			c.Files["recovery.private"], c.Files["recovery.public"] = other.Files["recovery.private"], other.Files["recovery.public"]
		},
		"another address": func(c *backupContent) { c.Address = other.Address },
		"a missing share": func(c *backupContent) { delete(c.Files, "hot-main-1-c.backup") },
		"another chain":   func(c *backupContent) { c.Chain = "base" },
	} {
		m := c
		m.Files = map[string][]byte{}
		for k, v := range c.Files {
			m.Files[k] = v
		}
		mut(&m)
		if m.check() == nil {
			t.Errorf("%s passes the check", what)
		}
	}
}

func TestWriteNewNeverOverwrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "b")
	if err := writeNew(p, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if writeNew(p, []byte("two")) == nil {
		t.Error("overwrote")
	}
	b, _ := os.ReadFile(p)
	st, _ := os.Stat(p)
	if string(b) != "one" || st.Mode().Perm() != 0o600 {
		t.Errorf("%q %v", b, st.Mode())
	}
}
