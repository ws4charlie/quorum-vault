package change

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func verdictKey(t *testing.T, kid string) (VerdictKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return VerdictKey{Kid: kid, Key: pub}, priv
}

func sampleVerdict() Verdict {
	return Verdict{Org: "org-1", ChangeID: "11111111-2222-3333-4444-555555555555", ChangeHash: bytes.Repeat([]byte{7}, 32), OK: true,
		Operators: []string{"bob", "alice"}, VerifiedAt: time.Unix(1_800_000_000, 0)}
}

// VW1-fix2a: a verdict verifies under its kid; a missing signature, an unknown kid, a forged signature, and a change to any one signed field are refused.
func TestVerdictVerifyAndRefusals(t *testing.T) {
	k, priv := verdictKey(t, "zone-1")
	keys := []VerdictKey{k}
	v := sampleVerdict()
	sig := v.Sign(priv)
	if err := VerifyVerdict(keys, "zone-1", sig, v); err != nil {
		t.Fatalf("valid: %v", err)
	}
	// the operators are sorted before signing: the order they come in does not matter
	w := v
	w.Operators = []string{"alice", "bob"}
	if err := VerifyVerdict(keys, "zone-1", sig, w); err != nil {
		t.Fatalf("operators in another order: %v", err)
	}
	if err := VerifyVerdict(keys, "zone-1", nil, v); !errors.Is(err, ErrVerdictMissing) {
		t.Errorf("missing signature: %v", err)
	}
	if err := VerifyVerdict(keys, "", sig, v); !errors.Is(err, ErrVerdictMissing) {
		t.Errorf("missing kid: %v", err)
	}
	if err := VerifyVerdict(keys, "zone-9", sig, v); !errors.Is(err, ErrVerdictUnknownKid) {
		t.Errorf("unknown kid: %v", err)
	}
	_, other := verdictKey(t, "x")
	if err := VerifyVerdict(keys, "zone-1", v.Sign(other), v); !errors.Is(err, ErrVerdictForged) {
		t.Errorf("signed by another key: %v", err)
	}
	if err := VerifyVerdict(keys, "zone-1", sig[:63], v); !errors.Is(err, ErrVerdictForged) {
		t.Errorf("short signature: %v", err)
	}
	// the same fields under another prefix: a signature over other bytes does not verify
	alt := append([]byte("qv-writeoff-verdict-v2"), v.Bytes()[len(VerdictPrefix):]...)
	if err := VerifyVerdict(keys, "zone-1", ed25519.Sign(priv, alt), v); !errors.Is(err, ErrVerdictForged) {
		t.Errorf("wrong prefix: %v", err)
	}
	for name, change := range map[string]func(*Verdict){
		"org":         func(v *Verdict) { v.Org = "org-2" },
		"change_id":   func(v *Verdict) { v.ChangeID = "11111111-2222-3333-4444-555555555556" },
		"change_hash": func(v *Verdict) { v.ChangeHash = bytes.Repeat([]byte{8}, 32) },
		"ok":          func(v *Verdict) { v.OK = false },
		"operators":   func(v *Verdict) { v.Operators = []string{"alice", "mallory"} },
		"operator_count": func(v *Verdict) {
			v.Operators = []string{"alice", "bob", "carol"}
		},
		"verified_at": func(v *Verdict) { v.VerifiedAt = v.VerifiedAt.Add(time.Second) },
	} {
		w := sampleVerdict()
		change(&w)
		if err := VerifyVerdict(keys, "zone-1", sig, w); !errors.Is(err, ErrVerdictForged) {
			t.Errorf("field %s changed: %v", name, err)
		}
	}
}

// The length prefixes keep field boundaries: moving bytes from one field to the next changes the signed bytes.
func TestVerdictBytesAreUnambiguous(t *testing.T) {
	a, b := sampleVerdict(), sampleVerdict()
	a.Operators, b.Operators = []string{"ab", "c"}, []string{"a", "bc"}
	if bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("operators ab,c and a,bc sign the same bytes")
	}
	a, b = sampleVerdict(), sampleVerdict()
	a.Org, a.ChangeID = "org-1x", "y"
	b.Org, b.ChangeID = "org-1", "xy"
	if bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("org and change id boundaries are ambiguous")
	}
	if !strings.HasPrefix(string(a.Bytes()), VerdictPrefix) {
		t.Fatal("no prefix")
	}
}

// Rotation: while both kids are configured, a verdict made under the old one still verifies, and one under the new one too.
func TestVerdictRotation(t *testing.T) {
	old, oldPriv := verdictKey(t, "zone-1")
	nw, newPriv := verdictKey(t, "zone-2")
	v := sampleVerdict()
	both := []VerdictKey{nw, old}
	if err := VerifyVerdict(both, "zone-1", v.Sign(oldPriv), v); err != nil {
		t.Errorf("old kid during the rotation: %v", err)
	}
	if err := VerifyVerdict(both, "zone-2", v.Sign(newPriv), v); err != nil {
		t.Errorf("new kid: %v", err)
	}
	if err := VerifyVerdict(both, "zone-2", v.Sign(oldPriv), v); !errors.Is(err, ErrVerdictForged) {
		t.Errorf("old key under the new kid: %v", err)
	}
	if err := VerifyVerdict([]VerdictKey{nw}, "zone-1", v.Sign(oldPriv), v); !errors.Is(err, ErrVerdictUnknownKid) {
		t.Errorf("old kid after it was removed: %v", err)
	}
}

func TestVerdictKeyFilesAndFingerprint(t *testing.T) {
	seed := bytes.Repeat([]byte{1}, 32)
	priv, err := ParseVerdictPrivateKey([]byte(hex.EncodeToString(seed) + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	got, err := ParseVerdictPublicKey(hex.EncodeToString(pub))
	if err != nil || !got.Equal(pub) {
		t.Fatalf("public key: %v", err)
	}
	for _, bad := range []string{"", "zz", hex.EncodeToString(seed[:31])} {
		if _, err := ParseVerdictPrivateKey([]byte(bad)); err == nil {
			t.Errorf("private key %q accepted", bad)
		}
		if _, err := ParseVerdictPublicKey(bad); err == nil {
			t.Errorf("public key %q accepted", bad)
		}
	}
	fp := VerdictKey{Kid: "a", Key: pub}.Fingerprint()
	if !strings.HasPrefix(fp, "SHA256:") || len(fp) != len("SHA256:")+32 || fp != (VerdictKey{Kid: "b", Key: pub}).Fingerprint() {
		t.Errorf("fingerprint %q", fp)
	}
	k2, _ := verdictKey(t, "a")
	if k2.Fingerprint() == fp {
		t.Error("two keys, one fingerprint")
	}
	for _, kid := range []string{"", "a b", strings.Repeat("k", 65), "é"} {
		if ValidKid(kid) == nil {
			t.Errorf("kid %q accepted", kid)
		}
	}
	if ValidKid("zone-verdict.2026_12") != nil {
		t.Error("a normal kid refused")
	}
}
