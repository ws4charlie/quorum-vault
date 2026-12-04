package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/webauthn"
	"github.com/ws4charlie/quorum-vault/internal/webauthn/webauthntest"
)

// SIMULATED: a software authenticator stands in for the page or `qv-approve`.
const (
	rp     = "approve.example.com"
	origin = "https://approve.example.com"
)

func stdout(t *testing.T, f func() error) string {
	t.Helper()
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	err := f()
	w.Close()
	os.Stdout = old
	b, _ := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPasskeyOperatorSignsAnApproverChangeThroughTheTools(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	apub, _, _ := ed25519.GenerateKey(rand.Reader)
	pk := webauthntest.New(t, webauthn.ES256, rp, origin)
	// the enrolment entry the page or qv-approve gives, turned into the operators.keys fragment
	entry := gateway.ApproverFile{Scheme: "webauthn", PublicKey: pk.PublicKeyHex(), Alg: pk.Alg, CredentialID: pk.CredentialIDString(), RPID: rp, Origins: []string{origin}}
	ej, _ := json.Marshal(entry)
	ef := filepath.Join(dir, "entry.json")
	os.WriteFile(ef, ej, 0o600)
	frag := stdout(t, func() error { return operatorEntry([]string{"-name", "alice-pk", "-identity", "alice", "-entry", ef}) })
	var keys map[string]gateway.OperatorFile
	if err := json.Unmarshal([]byte(frag), &keys); err != nil || keys["alice-pk"].Scheme != "webauthn" || keys["alice-pk"].Identity != "alice" {
		t.Fatalf("fragment %s %v", frag, err)
	}
	if err := operatorEntry([]string{"-name", "x", "-identity", "i", "-entry", ef + ".missing"}); err == nil {
		t.Error("a missing entry file")
	}
	ed := gateway.ApproverFile{PublicKey: hex.EncodeToString(apub)}
	edj, _ := json.Marshal(ed)
	edf := filepath.Join(dir, "ed.json")
	os.WriteFile(edf, edj, 0o600)
	if err := operatorEntry([]string{"-name", "x", "-identity", "i", "-entry", edf}); err == nil {
		t.Error("an Ed25519 entry became a passkey operator")
	}
	// the zone's view of the operators: one Ed25519 and this passkey
	keys["bob-ed"] = gateway.OperatorFile{PublicKey: hex.EncodeToString(pub)}
	oc, err := (&gateway.OperatorsFile{Keys: keys, MinOperators: 2}).Build(nil)
	if err != nil {
		t.Fatal(err)
	}
	// a change signed by the Ed25519 operator, written to a file
	c := gateway.SignApproverChange(priv, "bob-ed", gateway.ApproverChange{Action: gateway.ActionRevoke, Name: "carol", Seq: 1, SignedAt: 1700000000})
	cj, _ := json.Marshal(c)
	cf := filepath.Join(dir, "change.json")
	os.WriteFile(cf, cj, 0o600)
	// the challenge the passkey must answer
	got := strings.TrimSpace(stdout(t, func() error { return challenge([]string{"-kind", "approver", "-file", cf}) }))
	want := sha256.Sum256(gateway.ApproverChangeMessage(c))
	if got != hex.EncodeToString(want[:]) {
		t.Fatalf("challenge %s, want %x", got, want)
	}
	// the passkey answers it; attach puts the answer in the file
	a := pk.Assert(want[:], webauthntest.Options{})
	aj, _ := json.Marshal(a)
	af := filepath.Join(dir, "assertion.json")
	os.WriteFile(af, aj, 0o600)
	out := filepath.Join(dir, "signed.json")
	if err := attach([]string{"-kind", "approver", "-file", cf, "-operator", "alice-pk", "-assertion", af, "-out", out}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	var signed gateway.ApproverChange
	if err := json.Unmarshal(b, &signed); err != nil || len(signed.Signatures) != 2 {
		t.Fatalf("%s %v", b, err)
	}
	if names, err := oc.Verify(gateway.ApproverChangeMessage(signed), signed.Signatures, gateway.VerifyOptions{}); err != nil || len(names) != 2 {
		t.Errorf("the zone's check of the file: %v %v", names, err)
	}
	if err := attach([]string{"-kind", "nope", "-file", cf, "-operator", "alice-pk", "-assertion", af}); err == nil {
		t.Error("an unknown kind")
	}
}

func TestOperatorRetireNumbersMustAgree(t *testing.T) {
	same := []guardNumbers{{"gateway", 4, 2, 7}, {"cosigner-b", 4, 2, 7}, {"cosigner-c", 4, 2, 7}}
	r, err := agreedNumbers(same)
	if err != nil || r.Approvers != 4 || r.Keysets != 2 || r.Gate != 7 {
		t.Fatalf("%+v %v", r, err)
	}
	for log, rows := range map[string][]guardNumbers{
		"approvers": {{"gateway", 4, 2, 7}, {"cosigner-b", 3, 2, 7}},
		"keysets":   {{"gateway", 4, 2, 7}, {"cosigner-b", 4, 2, 7}, {"cosigner-c", 4, 1, 7}},
		"gate":      {{"gateway", 4, 2, 7}, {"cosigner-b", 4, 2, 8}},
	} {
		_, err := agreedNumbers(rows)
		if err == nil || !strings.Contains(err.Error(), log+" log") {
			t.Errorf("%s: %v", log, err)
		}
	}
	if _, err := agreedNumbers([]guardNumbers{{"gateway", 4, 2, 7}, {"cosigner-b", 3, 2, 7}}); err == nil || !strings.Contains(err.Error(), "cosigner-b") {
		t.Errorf("the lagging database is not named: %v", err)
	}
}
