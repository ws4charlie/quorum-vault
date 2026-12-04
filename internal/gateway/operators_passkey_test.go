package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/webauthn"
	"github.com/ws4charlie/quorum-vault/internal/webauthn/webauthntest"
)

// SIMULATED: the passkeys are software authenticators (webauthntest). Passkey OPERATORS (D1): an operator signs with an Ed25519 key or a WebAuthn
// assertion whose challenge is the SHA-256 of the exact message; one check (OperatorConfig.Verify) serves every operator-signed change in the gateway
// and in every cosigner.

func passkeyFile(a *webauthntest.Authenticator, identity string) OperatorFile {
	return OperatorFile{Scheme: "webauthn", Identity: identity, PublicKey: a.PublicKeyHex(), Alg: a.Alg, CredentialID: a.CredentialIDString(), RPID: waRP, Origins: []string{waOrigin}}
}

func edFile(pub ed25519.PublicKey, identity string) OperatorFile {
	return OperatorFile{PublicKey: hex.EncodeToString(pub), Identity: identity}
}

func newEd(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func edSig(priv ed25519.PrivateKey, name string, msg []byte) OperatorSignature {
	return OperatorSignature{Operator: name, Signature: hex.EncodeToString(ed25519.Sign(priv, msg))}
}

func pkSig(a *webauthntest.Authenticator, name string, msg []byte, o webauthntest.Options) OperatorSignature {
	ch := sha256.Sum256(msg)
	return OperatorSignature{Operator: name, WebAuthn: (*webauthn.Assertion)(a.Assert(ch[:], o))}
}

type opRig struct {
	oc          *OperatorConfig
	ed          ed25519.PrivateKey
	es, eddsa   *webauthntest.Authenticator
	approverKey map[string]string
}

// newOpRig: one Ed25519 operator "ed-op" (identity "eve"), an ES256 passkey "es-op" (identity "alice") and an EdDSA passkey "ed25519-pk" (identity "bob"); min 2.
func newOpRig(t *testing.T) *opRig {
	t.Helper()
	pub, priv := newEd(t)
	es := webauthntest.New(t, webauthn.ES256, waRP, waOrigin)
	ep := webauthntest.New(t, webauthn.EdDSA, waRP, waOrigin)
	f := &OperatorsFile{Keys: map[string]OperatorFile{"ed-op": edFile(pub, "eve"), "es-op": passkeyFile(es, "alice"), "ed25519-pk": passkeyFile(ep, "bob")}, MinOperators: 2}
	oc, err := f.build(map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	return &opRig{oc: oc, ed: priv, es: es, eddsa: ep}
}

var opMsg = []byte("qv-gate-setting-v1\n{\"version\":1}")

func TestPasskeyOperatorAssertionCounts(t *testing.T) {
	r := newOpRig(t)
	good := webauthntest.Options{}
	for name, c := range map[string]struct {
		sigs []OperatorSignature
		ok   bool
	}{
		"passkey + ed25519 (a mixed set)":      {[]OperatorSignature{edSig(r.ed, "ed-op", opMsg), pkSig(r.es, "es-op", opMsg, good)}, true},
		"two passkeys (ES256 and EdDSA)":       {[]OperatorSignature{pkSig(r.es, "es-op", opMsg, good), pkSig(r.eddsa, "ed25519-pk", opMsg, good)}, true},
		"a passkey alone is one":               {[]OperatorSignature{pkSig(r.es, "es-op", opMsg, good)}, false},
		"wrong challenge (another message)":    {[]OperatorSignature{edSig(r.ed, "ed-op", opMsg), pkSig(r.es, "es-op", []byte("another message"), good)}, false},
		"wrong rp id":                          {[]OperatorSignature{edSig(r.ed, "ed-op", opMsg), pkSig(r.es, "es-op", opMsg, webauthntest.Options{RPID: "evil.example.com"})}, false},
		"wrong origin":                         {[]OperatorSignature{edSig(r.ed, "ed-op", opMsg), pkSig(r.es, "es-op", opMsg, webauthntest.Options{Origin: "https://evil.example.com"})}, false},
		"no user verification":                 {[]OperatorSignature{edSig(r.ed, "ed-op", opMsg), pkSig(r.es, "es-op", opMsg, webauthntest.Options{NoUV: true})}, false},
		"no user presence":                     {[]OperatorSignature{edSig(r.ed, "ed-op", opMsg), pkSig(r.es, "es-op", opMsg, webauthntest.Options{NoUP: true})}, false},
		"cross-origin":                         {[]OperatorSignature{edSig(r.ed, "ed-op", opMsg), pkSig(r.es, "es-op", opMsg, webauthntest.Options{CrossOrigin: true})}, false},
		"an unknown credential":                {[]OperatorSignature{edSig(r.ed, "ed-op", opMsg), unknownCred(pkSig(r.es, "es-op", opMsg, good))}, false},
		"another operator's credential":        {[]OperatorSignature{edSig(r.ed, "ed-op", opMsg), pkSig(r.eddsa, "es-op", opMsg, good)}, false},
		"an unknown operator name":             {[]OperatorSignature{edSig(r.ed, "ed-op", opMsg), pkSig(r.es, "nobody", opMsg, good)}, false},
		"an ed25519 signature for a passkey":   {[]OperatorSignature{edSig(r.ed, "ed-op", opMsg), edSig(r.ed, "es-op", opMsg)}, false},
		"an assertion for an ed25519 operator": {[]OperatorSignature{pkSig(r.es, "ed-op", opMsg, good), pkSig(r.eddsa, "ed25519-pk", opMsg, good)}, false},
		"both proofs on one entry":             {[]OperatorSignature{edSig(r.ed, "ed-op", opMsg), both(pkSig(r.es, "es-op", opMsg, good), edSig(r.ed, "es-op", opMsg))}, false},
		"the same assertion twice counts once": {[]OperatorSignature{pkSig(r.es, "es-op", opMsg, good), pkSig(r.es, "es-op", opMsg, good)}, false},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := r.oc.Verify(opMsg, c.sigs, VerifyOptions{})
			if (err == nil) != c.ok {
				t.Errorf("err = %v (%v), want ok=%v", err, got, c.ok)
			}
		})
	}
}

func unknownCred(s OperatorSignature) OperatorSignature {
	s.WebAuthn.CredentialID = []byte("not-enrolled")
	return s
}

func both(a, b OperatorSignature) OperatorSignature { a.Signature = b.Signature; return a }

// Guard: operators count by identity. Two credentials of one person are one operator (the config refuses to list them, so a hand-built set is the test).
func TestOperatorsCountByIdentity(t *testing.T) {
	r := newOpRig(t)
	second := webauthntest.New(t, webauthn.ES256, waRP, waOrigin)
	k := &webauthn.Key{Alg: second.Alg, CredentialID: second.CredentialID, RPID: waRP, Origins: []string{waOrigin}, ES256: webauthntest.ES256Key(second)}
	r.oc.Passkeys["es-op-2"] = k
	r.oc.Identity["es-op-2"] = "alice" // the same person as es-op
	got, err := r.oc.Verify(opMsg, []OperatorSignature{pkSig(r.es, "es-op", opMsg, webauthntest.Options{}), pkSig(second, "es-op-2", opMsg, webauthntest.Options{})}, VerifyOptions{})
	if err == nil {
		t.Fatalf("two credentials of one identity counted twice: %v", got)
	}
	if _, err := r.oc.Verify(opMsg, []OperatorSignature{pkSig(r.es, "es-op", opMsg, webauthntest.Options{}), pkSig(second, "es-op-2", opMsg, webauthntest.Options{}), edSig(r.ed, "ed-op", opMsg)}, VerifyOptions{}); err != nil {
		t.Errorf("one person (two credentials) and another: %v", err)
	}
}

// Guard: requester exclusion. A signer whose identity is the requester does not count, and offering such a signature is an error even when enough others signed.
func TestRequesterExclusion(t *testing.T) {
	r := newOpRig(t)
	sigs := []OperatorSignature{edSig(r.ed, "ed-op", opMsg), pkSig(r.es, "es-op", opMsg, webauthntest.Options{}), pkSig(r.eddsa, "ed25519-pk", opMsg, webauthntest.Options{})}
	if got, err := r.oc.Verify(opMsg, sigs, VerifyOptions{}); err != nil || len(got) != 3 {
		t.Fatalf("without a requester: %v %v", got, err)
	}
	for _, requester := range []string{"alice", "eve", "bob"} {
		_, err := r.oc.Verify(opMsg, sigs, VerifyOptions{RequestedBy: requester})
		if err == nil || !strings.Contains(err.Error(), "requester") {
			t.Errorf("requester %s signed their own request: %v", requester, err)
		}
	}
	// the requester's signature left out: the other two count
	if got, err := r.oc.Verify(opMsg, sigs[:2], VerifyOptions{RequestedBy: "bob"}); err != nil || len(got) != 2 {
		t.Errorf("two others: %v %v", got, err)
	}
	// someone who is no operator: nothing changes
	if _, err := r.oc.Verify(opMsg, sigs, VerifyOptions{RequestedBy: "carol"}); err != nil {
		t.Errorf("another requester: %v", err)
	}
	// an invalid signature of the requester's operator is no signature: it is not refused for being the requester's
	bad := append([]OperatorSignature{}, sigs[:2]...)
	bad = append(bad, pkSig(r.eddsa, "ed25519-pk", []byte("other"), webauthntest.Options{}))
	if _, err := r.oc.Verify(opMsg, bad, VerifyOptions{RequestedBy: "bob"}); err != nil {
		t.Errorf("a bad signature of the requester made the request fail: %v", err)
	}
}

func TestOperatorConfigRules(t *testing.T) {
	pub, _ := newEd(t)
	pub2, _ := newEd(t)
	es := webauthntest.New(t, webauthn.ES256, waRP, waOrigin)
	es2 := webauthntest.New(t, webauthn.ES256, waRP, waOrigin)
	build := func(approvers map[string]string, min int, ops map[string]OperatorFile) error {
		_, err := (&OperatorsFile{Keys: ops, MinOperators: min}).build(approvers)
		return err
	}
	ok := map[string]OperatorFile{"a": edFile(pub, ""), "b": passkeyFile(es, "bob")}
	if err := build(nil, 2, ok); err != nil {
		t.Fatalf("a mixed set: %v", err)
	}
	noID := passkeyFile(es, "")
	cases := map[string]struct {
		approvers map[string]string
		ops       map[string]OperatorFile
		want      string
	}{
		"a passkey without identity":      {nil, map[string]OperatorFile{"a": edFile(pub, ""), "b": noID}, "identity"},
		"two entries of one identity":     {nil, map[string]OperatorFile{"a": edFile(pub, "bob"), "b": passkeyFile(es, "bob")}, "identity"},
		"an entry named like an identity": {nil, map[string]OperatorFile{"bob": edFile(pub, ""), "b": passkeyFile(es, "bob")}, "share the identity"},
		"one credential twice":            {nil, map[string]OperatorFile{"a": passkeyFile(es, "x"), "b": passkeyFile(es, "y")}, "share"},
		"an approver's passkey":           {map[string]string{"webauthn:" + string(es.CredentialID): "approver-1"}, map[string]OperatorFile{"a": edFile(pub, ""), "b": passkeyFile(es, "bob")}, "approver"},
		"an approver's ed25519 key":       {map[string]string{pubKeyID(webauthn.EdDSA, pub): "approver-1"}, map[string]OperatorFile{"a": edFile(pub, ""), "b": passkeyFile(es, "bob")}, "approver"},
		"an unknown scheme":               {nil, map[string]OperatorFile{"a": {Scheme: "rsa", PublicKey: "00"}, "b": passkeyFile(es, "bob")}, "scheme"},
		"a passkey with a bad origin": {nil, map[string]OperatorFile{"a": edFile(pub, ""), "b": func() OperatorFile {
			f := passkeyFile(es, "bob")
			f.Origins = []string{"https://x.example.com/path"}
			return f
		}()}, "origin"},
		"a passkey without rp_id": {nil, map[string]OperatorFile{"a": edFile(pub, ""), "b": func() OperatorFile { f := passkeyFile(es, "bob"); f.RPID = ""; return f }()}, "rp_id"},
	}
	for name, c := range cases {
		if err := build(c.approvers, 2, c.ops); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error naming %q", name, err, c.want)
		}
	}
	// min_operators counts passkeys too: three operators, min 3 and 4
	three := map[string]OperatorFile{"a": edFile(pub, ""), "b": passkeyFile(es, "bob"), "c": passkeyFile(es2, "carol")}
	if err := build(nil, 3, three); err != nil {
		t.Errorf("min 3 of 3: %v", err)
	}
	if err := build(nil, 4, three); err == nil {
		t.Error("min 4 of 3 accepted")
	}
	// an Ed25519-only section is what it was: no identity needed
	if err := build(nil, 2, map[string]OperatorFile{"a": edFile(pub, ""), "b": edFile(pub2, "")}); err != nil {
		t.Errorf("an Ed25519-only set: %v", err)
	}
	// and it parses from today's JSON
	var f OperatorsFile
	if err := json.Unmarshal([]byte(`{"keys":{"op1":{"public_key":"`+hex.EncodeToString(pub)+`"},"op2":{"public_key":"`+hex.EncodeToString(pub2)+`"}},"min_operators":2}`), &f); err != nil {
		t.Fatal(err)
	}
	if oc, err := f.build(nil); err != nil || len(oc.Keys) != 2 || len(oc.Passkeys) != 0 {
		t.Errorf("today's operators section: %v", err)
	}
}

// The gateway's guard and a cosigner's guard take the same decision on the same change: one table, both guards, passkey and Ed25519 operators mixed.
// The accepted change is in the audit trail of both with the scheme and identity of each signer.
func TestPasskeyOperatorsGateSettingGatewayAndCosigner(t *testing.T) {
	z := newGateZone(t, 84532)
	ctx := context.Background()
	pk := webauthntest.New(t, webauthn.ES256, waRP, waOrigin)
	other := webauthntest.New(t, webauthn.ES256, waRP, waOrigin) // an authenticator that was never enrolled
	pub, priv := newEd(t)
	f := &OperatorsFile{Keys: map[string]OperatorFile{"op-ed": edFile(pub, "eve"), "op-pk": passkeyFile(pk, "alice")}, MinOperators: 2}
	oc, err := f.build(nil)
	if err != nil {
		t.Fatal(err)
	}
	z.cfg.Operators = oc
	c := GateChange{Version: 1, SignedAt: z.clock().Unix(), Setting: z.settingFile()}
	msg := GateChangeMessage(c)
	with := func(extra OperatorSignature) GateChange {
		x := c
		x.Signatures = []OperatorSignature{edSig(priv, "op-ed", msg), extra}
		return x
	}
	refused := map[string]GateChange{
		"wrong challenge":           with(pkSig(pk, "op-pk", []byte("other message"), webauthntest.Options{})),
		"wrong origin":              with(pkSig(pk, "op-pk", msg, webauthntest.Options{Origin: "https://evil.example.com"})),
		"wrong rp id":               with(pkSig(pk, "op-pk", msg, webauthntest.Options{RPID: "evil.example.com"})),
		"no UV":                     with(pkSig(pk, "op-pk", msg, webauthntest.Options{NoUV: true})),
		"unknown credential":        with(pkSig(other, "op-pk", msg, webauthntest.Options{})),
		"only the ed25519 operator": func() GateChange { x := c; x.Signatures = []OperatorSignature{edSig(priv, "op-ed", msg)}; return x }(),
	}
	for name, ch := range refused {
		for gname, g := range map[string]*Guard{"gateway": z.guard, "cosigner": z.cosGuard} {
			if err := g.ApplyGateChange(ctx, z.cfg, ch, z.clock(), "test"); err == nil {
				t.Errorf("%s: the %s applied it", name, gname)
			}
		}
	}
	good := with(pkSig(pk, "op-pk", msg, webauthntest.Options{}))
	for gname, g := range map[string]*Guard{"gateway": z.guard, "cosigner": z.cosGuard} {
		if err := g.ApplyGateChange(ctx, z.cfg, good, z.clock(), "test"); err != nil {
			t.Fatalf("the %s refused a mixed set: %v", gname, err)
		}
		// the stored record verifies again at every read (the effective setting is version 1)
		if s, err := g.EffectiveGate(ctx, z.cfg); err != nil || s.Version != 1 || s.Ignored != 0 {
			t.Errorf("%s: effective %+v %v", gname, s, err)
		}
	}
	for gname, p := range map[string]string{"gateway": "guard", "cosigner": "cos"} {
		var payload []byte
		pool := z.guardDB
		if p == "cos" {
			pool = z.cosDB
		}
		if err := pool.QueryRow(ctx, `SELECT payload FROM audit_log WHERE type = $1`, EventGateSettingChanged).Scan(&payload); err != nil {
			t.Fatal(err)
		}
		var ev struct {
			Signers []OperatorSigner `json:"signers"`
		}
		if err := json.Unmarshal(payload, &ev); err != nil || len(ev.Signers) != 2 {
			t.Fatalf("%s audit: %s %v", gname, payload, err)
		}
		got := map[string]OperatorSigner{}
		for _, s := range ev.Signers {
			got[s.Name] = s
		}
		if got["op-pk"] != (OperatorSigner{Name: "op-pk", Identity: "alice", Scheme: "webauthn"}) || got["op-ed"] != (OperatorSigner{Name: "op-ed", Identity: "eve", Scheme: "ed25519"}) {
			t.Errorf("%s audit signers: %+v", gname, got)
		}
	}
	// a replay of the same assertion for another version is not valid: the version is in the signed message
	next := c
	next.Version = 2
	next.Signatures = good.Signatures
	if err := z.guard.ApplyGateChange(ctx, z.cfg, next, z.clock(), "test"); err == nil {
		t.Error("the signatures of version 1 applied version 2")
	}
}

// Guard: an operator's passkey or key is never an approver's, at the config and when an enrolment is applied.
func TestEnrolmentOfAnOperatorsCredentialAsApproverIsRefused(t *testing.T) {
	pk := webauthntest.New(t, webauthn.ES256, waRP, waOrigin)
	pub, _ := newEd(t)
	pub2, _ := newEd(t)
	f := &OperatorsFile{Keys: map[string]OperatorFile{"op-ed": edFile(pub, ""), "op-pk": passkeyFile(pk, "alice")}, MinOperators: 2}
	oc, err := f.build(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Operators: oc, Approvers: map[string]Approver{}}
	enrol := func(name string, a ApproverFile) error {
		return cfg.StaticApprovers().apply(cfg, ApproverChange{Action: ActionEnrol, Name: name, Approver: &a, Seq: 1, SignedAt: 1}, true)
	}
	if err := enrol("p", ApproverFile{Enabled: true, Scheme: "webauthn", PublicKey: pk.PublicKeyHex(), Alg: pk.Alg, CredentialID: pk.CredentialIDString(), RPID: waRP, Origins: []string{waOrigin}}); err == nil || !strings.Contains(err.Error(), "operator") {
		t.Errorf("an operator's passkey enrolled as an approver: %v", err)
	}
	if err := enrol("e", ApproverFile{Enabled: true, PublicKey: hex.EncodeToString(pub)}); err == nil || !strings.Contains(err.Error(), "operator") {
		t.Errorf("an operator's Ed25519 key enrolled as an approver: %v", err)
	}
	if err := enrol("fresh", ApproverFile{Enabled: true, PublicKey: hex.EncodeToString(pub2)}); err != nil {
		t.Errorf("an unrelated approver: %v", err)
	}
}

// ---- fix1: one key is one operator (P2-1) ----

// Probes of the review. Each one was accepted before: a key is identified by its public key, not by the credential id written next to it.
func TestOneKeyIsOneOperatorAndNeverTwoRoles(t *testing.T) {
	pk := webauthntest.New(t, webauthn.ES256, waRP, waOrigin)
	pkEd := webauthntest.New(t, webauthn.EdDSA, waRP, waOrigin)
	other := webauthntest.New(t, webauthn.ES256, waRP, waOrigin)
	build := func(approvers map[string]string, ops map[string]OperatorFile) error {
		_, err := (&OperatorsFile{Keys: ops, MinOperators: 2}).build(approvers)
		return err
	}
	// (a) the same ES256 key under two credential ids: one assertion would count twice
	again := passkeyFile(pk, "carol")
	again.CredentialID = other.CredentialIDString()
	if err := build(nil, map[string]OperatorFile{"a": passkeyFile(pk, "alice"), "b": again}); err == nil || !strings.Contains(err.Error(), "share") {
		t.Errorf("one ES256 key under two credential ids: %v", err)
	}
	// (b) an Ed25519 operator and an EdDSA passkey operator with the same key
	edKey, _ := newEd(t)
	edPass := passkeyFile(pkEd, "bob")
	edPass.PublicKey = hex.EncodeToString(edKey)
	if err := build(nil, map[string]OperatorFile{"a": edFile(edKey, ""), "b": edPass}); err == nil || !strings.Contains(err.Error(), "share") {
		t.Errorf("an Ed25519 operator and an EdDSA passkey operator with one key: %v", err)
	}
	// (c) an approver passkey with an operator's public key (another credential id) is refused when the config is read, and when it is enrolled
	cfgApprover := ApproverFile{Enabled: true, Scheme: "webauthn", PublicKey: pk.PublicKeyHex(), Alg: pk.Alg, CredentialID: other.CredentialIDString(), RPID: waRP, Origins: []string{waOrigin}}
	ap, _, err := cfgApprover.build("approver-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := build(map[string]string{approverIDs(ap)[0]: "approver-1", approverIDs(ap)[1]: "approver-1"}, map[string]OperatorFile{"a": passkeyFile(pk, "alice"), "b": edFile(edKey, "")}); err == nil || !strings.Contains(err.Error(), "approver") {
		t.Errorf("config: an approver with an operator's public key: %v", err)
	}
	oc, err := (&OperatorsFile{Keys: map[string]OperatorFile{"a": passkeyFile(pk, "alice"), "b": edFile(edKey, "")}, MinOperators: 2}).build(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Operators: oc, Approvers: map[string]Approver{}}
	enrol := func(name string, a ApproverFile) error {
		return cfg.StaticApprovers().apply(cfg, ApproverChange{Action: ActionEnrol, Name: name, Approver: &a, Seq: 1, SignedAt: 1}, true)
	}
	if err := enrol("x", cfgApprover); err == nil || !strings.Contains(err.Error(), "operator") {
		t.Errorf("enrolment: an approver passkey with an operator's public key: %v", err)
	}
	asEd := ApproverFile{Enabled: true, PublicKey: hex.EncodeToString(edKey)}
	if err := enrol("y", asEd); err == nil || !strings.Contains(err.Error(), "operator") {
		t.Errorf("enrolment: an Ed25519 approver with an operator's key: %v", err)
	}
	passAsApprover := ApproverFile{Enabled: true, Scheme: "webauthn", PublicKey: hex.EncodeToString(edKey), Alg: webauthn.EdDSA, CredentialID: pkEd.CredentialIDString(), RPID: waRP, Origins: []string{waOrigin}}
	if err := enrol("z", passAsApprover); err == nil || !strings.Contains(err.Error(), "operator") {
		t.Errorf("enrolment: an EdDSA passkey approver with an Ed25519 operator's key: %v", err)
	}
	// (d) approver against approver: one key as an Ed25519 approver and as an EdDSA passkey approver
	set := cfg.StaticApprovers()
	apub, _ := newEd(t)
	first := ApproverFile{Enabled: true, PublicKey: hex.EncodeToString(apub)}
	if err := set.apply(cfg, ApproverChange{Action: ActionEnrol, Name: "p", Approver: &first, Seq: 1, SignedAt: 1}, true); err != nil {
		t.Fatal(err)
	}
	// apply works on a copy: enrol the first into a set, then the second against it
	set2 := cfg.StaticApprovers()
	first1, _, _ := first.build("p")
	set2.Approvers["p"] = first1
	for _, id := range approverIDs(first1) {
		set2.keys[id] = "p"
	}
	second := ApproverFile{Enabled: true, Scheme: "webauthn", PublicKey: hex.EncodeToString(apub), Alg: webauthn.EdDSA, CredentialID: pkEd.CredentialIDString(), RPID: waRP, Origins: []string{waOrigin}}
	if err := set2.apply(cfg, ApproverChange{Action: ActionEnrol, Name: "q", Approver: &second, Seq: 2, SignedAt: 1}, true); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Errorf("one key as an Ed25519 approver and an EdDSA passkey approver: %v", err)
	}
	// and a verification: one assertion cannot count for two operator names of one key (hand-built set, as the pre-fix probe did)
	if _, err := oc.Verify(opMsg, []OperatorSignature{pkSig(pk, "a", opMsg, webauthntest.Options{})}, VerifyOptions{}); err == nil {
		t.Error("one operator met the minimum of two")
	}
}

// ---- fix1: removing an operator must not drop history (P2-2) ----

func retiredConfig(r *regRig, retire string, bound RetiredAfter) *OperatorConfig {
	oc := &OperatorConfig{Keys: map[string]ed25519.PublicKey{}, Retired: map[string]RetiredAfter{}, Min: 2, MaxAge: 10 * time.Minute}
	for n, priv := range r.ops {
		oc.Keys[n] = priv.Public().(ed25519.PublicKey)
	}
	if retire != "" {
		oc.Retired[retire] = bound
	}
	return oc
}

// Guard: an operator who signed records and is later retired (never deleted): those records stay in force, and the operator can sign nothing new.
func TestRetiredOperatorKeepsHistoryAndSignsNothingNew(t *testing.T) {
	r := newRegRig(t)
	now := r.clock()
	// erin is enrolled (seq 1) and revoked (seq 2), both signed by op1 and op2
	ap := r.enrolEntry("erin")
	if err := r.apply(r.guard, r.change(ActionEnrol, "erin", ap, 1, now, "op1", "op2")); err != nil {
		t.Fatal(err)
	}
	if err := r.apply(r.guard, r.change(ActionRevoke, "erin", nil, 2, now, "op1", "op2")); err != nil {
		t.Fatal(err)
	}
	if s := r.set(r.guard); !s.Revoked["erin"] || s.Seq != 2 {
		t.Fatalf("before: %+v", s)
	}
	// op1 leaves. Deleting it from the config makes both records fall below quorum: the revoke would be undone (erin back)
	deleted := &OperatorConfig{Keys: map[string]ed25519.PublicKey{"op2": r.ops["op2"].Public().(ed25519.PublicKey), "op3": r.ops["op3"].Public().(ed25519.PublicKey)}, Min: 2, MaxAge: 10 * time.Minute}
	r.cfg.Operators = deleted
	if s := r.set(r.guard); s.Revoked["erin"] || s.Ignored != 2 {
		t.Fatalf("a deleted operator should drop the history (the problem retirement solves): %+v", s)
	}
	// retired at sequence 2: its signatures still count for records up to 2
	r.cfg.Operators = retiredConfig(r, "op1", RetiredAfter{Approvers: 2})
	s := r.set(r.guard)
	if !s.Revoked["erin"] || s.Seq != 2 || s.Ignored != 0 {
		t.Fatalf("after retiring: %+v", s)
	}
	// it cannot sign anything new: op1+op2 over seq 3 is one valid signature; op2+op3 is fine
	ap2 := r.enrolEntry("frank")
	if err := r.apply(r.guard, r.change(ActionEnrol, "frank", ap2, 3, now, "op1", "op2")); err == nil {
		t.Error("a change signed by a retired operator and one active operator was applied")
	}
	if err := r.apply(r.guard, r.change(ActionEnrol, "frank", ap2, 3, now, "op2", "op3")); err != nil {
		t.Errorf("two active operators: %v", err)
	}
	// the number of operators that can sign counts the active ones only
	if oc := r.cfg.Operators; oc.count() != 2 {
		t.Errorf("active operators %d, want 2", oc.count())
	}
}

func TestRetiredBounds(t *testing.T) {
	r := newOpRig(t)
	oc := r.oc
	oc.Retired = map[string]RetiredAfter{"ed-op": {Approvers: 5, Keysets: 0, Gate: 7}}
	sigs := []OperatorSignature{edSig(r.ed, "ed-op", opMsg), pkSig(r.es, "es-op", opMsg, webauthntest.Options{})}
	for name, c := range map[string]struct {
		o  VerifyOptions
		ok bool
	}{
		"approver change at the bound":    {VerifyOptions{Stream: StreamApprovers, Seq: 5}, true},
		"approver change past the bound":  {VerifyOptions{Stream: StreamApprovers, Seq: 6}, false},
		"gate version at the bound":       {VerifyOptions{Stream: StreamGate, Seq: 7}, true},
		"gate version past the bound":     {VerifyOptions{Stream: StreamGate, Seq: 8}, false},
		"keyset record: bound 0 is none":  {VerifyOptions{Stream: StreamKeysets, Seq: 1}, false},
		"no stream: a retired one is out": {VerifyOptions{}, false},
		"another stream name":             {VerifyOptions{Stream: "other", Seq: 1}, false},
	} {
		if _, err := oc.Verify(opMsg, sigs, c.o); (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok=%v", name, err, c.ok)
		}
	}
	// config rules: at least one active operator; min counts the active ones; a retired entry keeps its key and identity unique
	pub, _ := newEd(t)
	pub2, _ := newEd(t)
	pub3, _ := newEd(t)
	ret := edFile(pub, "")
	ret.RetiredAfter = &RetiredAfter{Approvers: 1}
	if _, err := (&OperatorsFile{Keys: map[string]OperatorFile{"a": ret}}).build(nil); err == nil {
		t.Error("every operator retired")
	}
	if _, err := (&OperatorsFile{Keys: map[string]OperatorFile{"a": ret, "b": edFile(pub2, ""), "c": edFile(pub3, "")}, MinOperators: 3}).build(nil); err == nil {
		t.Error("min 3 with two active operators")
	}
	if oc, err := (&OperatorsFile{Keys: map[string]OperatorFile{"a": ret, "b": edFile(pub2, ""), "c": edFile(pub3, "")}, MinOperators: 2}).build(nil); err != nil || oc.Min != 2 || len(oc.Retired) != 1 {
		t.Errorf("a retired operator in a set of three: %v", err)
	}
	reuse := edFile(pub, "")
	if _, err := (&OperatorsFile{Keys: map[string]OperatorFile{"a": ret, "b": reuse, "c": edFile(pub2, "")}, MinOperators: 2}).build(nil); err == nil {
		t.Error("a retired operator's key reused by another entry")
	}
	neg := edFile(pub, "")
	neg.RetiredAfter = &RetiredAfter{Gate: -1}
	if _, err := (&OperatorsFile{Keys: map[string]OperatorFile{"a": neg, "b": edFile(pub2, ""), "c": edFile(pub3, "")}}).build(nil); err == nil {
		t.Error("a negative bound")
	}
}

// ---- fix1: identities (P2-3) ----

func TestIdentityRules(t *testing.T) {
	pub, _ := newEd(t)
	pub2, _ := newEd(t)
	build := func(a, b string) error {
		_, err := (&OperatorsFile{Keys: map[string]OperatorFile{"a": edFile(pub, a), "b": edFile(pub2, b)}, MinOperators: 2}).build(nil)
		return err
	}
	if err := build("alice", "bob"); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string][2]string{
		"not NFC (decomposed)":     {"Zoë", "bob"},
		"leading space":            {" alice", "bob"},
		"trailing space":           {"alice ", "bob"},
		"a control character":      {"ali\x00ce", "bob"},
		"only case differs":        {"Alice", "alice"},
		"too long":                 {strings.Repeat("a", 257), "bob"},
		"case differs from a name": {"A", "b"}, // identity "A" and the other operator's implicit identity "b" do not clash...
	} {
		err := build(c[0], c[1])
		if name == "case differs from a name" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// an implicit identity (the operator's name) collides with another operator's explicit identity by case too
	if _, err := (&OperatorsFile{Keys: map[string]OperatorFile{"Bob": edFile(pub, ""), "b": edFile(pub2, "bob")}, MinOperators: 2}).build(nil); err == nil {
		t.Error("operator named Bob and identity bob")
	}
	// approver identities: the same form rules
	if _, _, err := (ApproverFile{PublicKey: hex.EncodeToString(pub), Enabled: true, Identity: "Zoë"}).build("x"); err == nil {
		t.Error("a non-NFC approver identity")
	}
	// requested_by: a non-NFC value is refused; case does not get around the exclusion
	r := newOpRig(t)
	sigs := []OperatorSignature{edSig(r.ed, "ed-op", opMsg), pkSig(r.es, "es-op", opMsg, webauthntest.Options{})}
	if _, err := r.oc.Verify(opMsg, sigs, VerifyOptions{RequestedBy: "Zoë"}); err == nil || !strings.Contains(err.Error(), "requested_by") {
		t.Errorf("a non-NFC requested_by: %v", err)
	}
	if _, err := r.oc.Verify(opMsg, sigs, VerifyOptions{RequestedBy: "ALICE"}); err == nil || !strings.Contains(err.Error(), "requester") {
		t.Errorf("requested_by in another case: %v", err)
	}
}

// Rotation: a retired entry and its replacement may share the person's identity; two entries that can sign may not; case-only differences never.
func TestRotationSharesTheIdentityOfARetiredEntry(t *testing.T) {
	old := webauthntest.New(t, webauthn.ES256, waRP, waOrigin)
	repl := webauthntest.New(t, webauthn.ES256, waRP, waOrigin)
	pub, _ := newEd(t)
	retired := passkeyFile(old, "alice")
	retired.RetiredAfter = &RetiredAfter{Approvers: 3, Gate: 2}
	ok := map[string]OperatorFile{"a-old": retired, "a-new": passkeyFile(repl, "alice"), "b": edFile(pub, "bob")}
	oc, err := (&OperatorsFile{Keys: ok, MinOperators: 2}).build(nil)
	if err != nil {
		t.Fatalf("rotation: %v", err)
	}
	// the old and the new credential of one person count once for an old record
	msg := []byte("old record")
	got, err := oc.Verify(msg, []OperatorSignature{pkSig(old, "a-old", msg, webauthntest.Options{}), pkSig(repl, "a-new", msg, webauthntest.Options{})}, VerifyOptions{Stream: StreamApprovers, Seq: 3})
	if err == nil {
		t.Errorf("one person with the old and the new credential counted twice: %v", got)
	}
	both := map[string]OperatorFile{"a-old": passkeyFile(old, "alice"), "a-new": passkeyFile(repl, "alice"), "b": edFile(pub, "bob")}
	if _, err := (&OperatorsFile{Keys: both, MinOperators: 2}).build(nil); err == nil {
		t.Error("two entries that can sign share an identity")
	}
	caseOnly := map[string]OperatorFile{"a-old": retired, "a-new": passkeyFile(repl, "Alice"), "b": edFile(pub, "bob")}
	if _, err := (&OperatorsFile{Keys: caseOnly, MinOperators: 2}).build(nil); err == nil {
		t.Error("identities that differ only in case")
	}
}

// An operator with no identity uses its name as one: the name gets the same checks.
func TestImplicitIdentityIsValidated(t *testing.T) {
	pub, _ := newEd(t)
	pub2, _ := newEd(t)
	for name, n := range map[string]string{"NFD name": "Zoe\u0308", "space": " a", "control": "a\x01", "too long": strings.Repeat("n", 257)} {
		if _, err := (&OperatorsFile{Keys: map[string]OperatorFile{n: edFile(pub, ""), "b": edFile(pub2, "")}, MinOperators: 2}).build(nil); err == nil || !strings.Contains(err.Error(), "identity") {
			t.Errorf("%s as an operator name without identity: %v", name, err)
		}
	}
	// with an explicit identity the name is free
	if _, err := (&OperatorsFile{Keys: map[string]OperatorFile{"Zoe\u0308": edFile(pub, "zoe"), "b": edFile(pub2, "")}, MinOperators: 2}).build(nil); err != nil {
		t.Errorf("an unusual name with an explicit identity: %v", err)
	}
}

// Once anyone is retired the minimum is explicit: the default must not shrink to 1 of 1.
func TestRetiringNeedsAnExplicitMinimum(t *testing.T) {
	pub, _ := newEd(t)
	pub2, _ := newEd(t)
	pub3, _ := newEd(t)
	ret := edFile(pub, "")
	ret.RetiredAfter = &RetiredAfter{Approvers: 1}
	keys := map[string]OperatorFile{"a": ret, "b": edFile(pub2, ""), "c": edFile(pub3, "")}
	if _, err := (&OperatorsFile{Keys: keys}).build(nil); err == nil || !strings.Contains(err.Error(), "min_operators") {
		t.Errorf("a retired operator and no min_operators: %v", err)
	}
	if _, err := (&OperatorsFile{Keys: map[string]OperatorFile{"a": ret, "b": edFile(pub2, "")}}).build(nil); err == nil {
		t.Error("retiring down to one active operator with the default minimum")
	}
	if oc, err := (&OperatorsFile{Keys: keys, MinOperators: 2}).build(nil); err != nil || oc.Min != 2 {
		t.Errorf("explicit: %v", err)
	}
}
