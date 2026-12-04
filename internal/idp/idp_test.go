package idp

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/idp/idptest"
)

func newKC(t *testing.T) (*Keycloak, *idptest.Fake) {
	t.Helper()
	f, dir := idptest.New(t)
	kc, err := NewKeycloak(KeycloakConfig{BaseURL: f.URL, Realm: f.Realm, CredentialsDir: dir, AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	return kc, f
}

var spec = GateClientSpec{Slug: "acme", Audience: "qv-core", Owner: "flow-1", DeliveryTag: "k8s_secret:gate-ns/gate-credentials"}

// The client id follows the V10 slug rule exactly: the same slugs custody.GateClientName takes make a client id, the same ones it refuses are refused.
func TestSlugRuleIsTheV10Rule(t *testing.T) {
	for _, s := range []string{"a", "acme", "acme-2", "0", "a-b-c", strings.Repeat("a", 32), strings.Repeat("a", 33), "", "Acme", "a_b", "a.b", "a b", "é", "a/b", "-"} {
		_, ours := GateClientSpec{Slug: s, Audience: "x"}.ClientID()
		_, theirs := custody.GateClientName(s)
		if (ours == nil) != (theirs == nil) {
			t.Errorf("slug %q: idp %v, custody %v", s, ours, theirs)
		}
	}
	if id, _ := (GateClientSpec{Slug: "acme"}).ClientID(); id != "agentgate-acme" {
		t.Errorf("client id %q", id)
	}
}

// Guard: the client is made with client credentials only, the one role gate, the audience mapper and the roles mapper; a second run changes nothing.
func TestEnsureCreatesThenConvergesAndChangesNothing(t *testing.T) {
	kc, f := newKC(t)
	ctx := context.Background()
	ref, sec, err := kc.EnsureGateClient(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if !ref.Created || ref.ClientID != "agentgate-acme" || sec.Empty() || len(ref.Roles) != 1 || ref.Roles[0] != "gate" {
		t.Fatalf("first run: %+v", ref)
	}
	c := f.Client("agentgate-acme")
	if c["standardFlowEnabled"] != false || c["directAccessGrantsEnabled"] != false || c["implicitFlowEnabled"] != false || c["serviceAccountsEnabled"] != true || c["publicClient"] != false || c["fullScopeAllowed"] != false {
		t.Errorf("the client is not client-credentials only: %v", c)
	}
	if got := f.Roles("agentgate-acme"); strings.Join(got, ",") != "gate" {
		t.Errorf("the service account's roles: %v (the default roles must be stripped)", got)
	}
	ms, _ := json.Marshal(c["protocolMappers"])
	for _, want := range []string{`"claim.name":"roles"`, `"included.custom.audience":"qv-core"`} {
		if !strings.Contains(string(ms), want) {
			t.Errorf("mappers lack %s: %s", want, ms)
		}
	}
	f.ResetCounters()
	ref2, sec2, err := kc.EnsureGateClient(ctx, spec)
	if err != nil || ref2.Created || len(ref2.Changed) != 0 || sec2.Reveal() != sec.Reveal() {
		t.Fatalf("second run: %+v %v", ref2, err)
	}
	if f.Mutations != 0 || f.Count("agentgate-acme") != 1 {
		t.Errorf("the second run made %d changes (%v) and there are %d clients", f.Mutations, f.Calls, f.Count("agentgate-acme"))
	}
}

// Guard: a client of that id whose service account holds another role (or a client role) is refused with the reason, and nothing is changed.
func TestEnsureRefusesAClientWithOtherRoles(t *testing.T) {
	kc, f := newKC(t)
	ctx := context.Background()
	if _, _, err := kc.EnsureGateClient(ctx, spec); err != nil {
		t.Fatal(err)
	}
	f.GrantRole("agentgate-acme", "operator")
	f.ResetCounters()
	_, _, err := kc.EnsureGateClient(ctx, spec)
	var rf *RefusedError
	if !errors.As(err, &rf) || !strings.Contains(rf.Reason, "operator") || !strings.Contains(rf.Reason, "gate") {
		t.Fatalf("extra role: %v", err)
	}
	if f.Mutations != 0 {
		t.Errorf("a refused client was changed: %v", f.Calls)
	}
	f2kc, f2 := newKC(t)
	if _, _, err := f2kc.EnsureGateClient(ctx, spec); err != nil {
		t.Fatal(err)
	}
	f2.GrantClientRole("agentgate-acme", "manage-clients")
	if _, _, err := f2kc.EnsureGateClient(ctx, spec); !errors.As(err, &rf) || !strings.Contains(rf.Reason, "client roles") {
		t.Fatalf("client role: %v", err)
	}
}

// Guard: an existing client with a scope the adapter did not put there is refused (it could put roles into the token); the realm without the role gate is refused.
func TestEnsureRefusesForeignScopesAndAMissingRole(t *testing.T) {
	kc, f := newKC(t)
	ctx := context.Background()
	if _, _, err := kc.EnsureGateClient(ctx, spec); err != nil {
		t.Fatal(err)
	}
	f.AddScope("agentgate-acme", "roles")
	var rf *RefusedError
	if _, _, err := kc.EnsureGateClient(ctx, spec); !errors.As(err, &rf) || !strings.Contains(rf.Reason, "default scope roles") {
		t.Fatalf("foreign scope: %v", err)
	}
	kc2, f2 := newKC(t)
	f2.DropRole("gate")
	if _, _, err := kc2.EnsureGateClient(ctx, spec); !errors.As(err, &rf) || !strings.Contains(rf.Reason, "no role") {
		t.Fatalf("no role gate: %v", err)
	}
}

// Guard: a looser client (a client that was made by hand with the direct-grant flow on) is tightened, never the other way; a transient failure is ErrTransient.
func TestEnsureTightensAndTransientIsTransient(t *testing.T) {
	kc, f := newKC(t)
	ctx := context.Background()
	if _, _, err := kc.EnsureGateClient(ctx, spec); err != nil {
		t.Fatal(err)
	}
	f.Client("agentgate-acme")["directAccessGrantsEnabled"] = true
	f.Client("agentgate-acme")["fullScopeAllowed"] = true
	ref, _, err := kc.EnsureGateClient(ctx, spec)
	if err != nil || len(ref.Changed) == 0 {
		t.Fatalf("tighten: %+v %v", ref, err)
	}
	if c := f.Client("agentgate-acme"); c["directAccessGrantsEnabled"] != false || c["fullScopeAllowed"] != false {
		t.Errorf("not tightened: %v", c)
	}
	f.Fail = 1
	if _, _, err := kc.EnsureGateClient(ctx, spec); !errors.Is(err, ErrTransient) {
		t.Errorf("a 503: %v", err)
	}
	down := httptest.NewServer(http.NotFoundHandler())
	url := down.URL
	down.Close()
	kc2, _ := NewKeycloak(KeycloakConfig{BaseURL: url, Realm: "r", CredentialsDir: kc.cfg.CredentialsDir, AllowHTTP: true})
	if _, _, err := kc2.EnsureGateClient(ctx, spec); !errors.Is(err, ErrTransient) {
		t.Errorf("unreachable: %v", err)
	}
}

// Guard: rotation gives a new secret for a client the adapter made, and only for such a client.
func TestRotate(t *testing.T) {
	kc, f := newKC(t)
	ctx := context.Background()
	_, sec, _ := kc.EnsureGateClient(ctx, spec)
	n, err := kc.RotateGateSecret(ctx, "agentgate-acme")
	if err != nil || n.Reveal() == sec.Reveal() || n.Reveal() != f.Secret("agentgate-acme") {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := kc.RotateGateSecret(ctx, "agentgate"); !errors.Is(err, ErrInvalid) { // Gate's legacy client is not ours to rotate
		t.Errorf("legacy client: %v", err)
	}
	if _, err := kc.RotateGateSecret(ctx, "agentgate-nobody"); err == nil {
		t.Error("rotating a client that does not exist")
	}
}

// Guard: a Secret never shows its value through fmt, JSON, text or slog.
func TestSecretIsRedactedEverywhere(t *testing.T) {
	s := NewSecret("hunter2-very-secret")
	var buf strings.Builder
	l := slog.New(slog.NewJSONHandler(&buf, nil))
	l.Info("x", "secret", s, "wrapped", struct{ S Secret }{s})
	j, _ := json.Marshal(map[string]any{"s": s, "p": &s})
	txt, _ := s.MarshalText()
	all := fmt.Sprintf("%v %+v %#v %s %q %d", s, s, s, s, s, s) + buf.String() + string(j) + string(txt) + fmt.Sprint(struct{ S Secret }{s}) + fmt.Sprintf("%v", &s)
	if strings.Contains(all, "hunter2") {
		t.Errorf("the secret is visible: %s", all)
	}
	if s.Reveal() != "hunter2-very-secret" {
		t.Error("Reveal")
	}
	_ = os.Stdout
}

// Guard: sealed delivery round-trips; the wrong key fails; two seals differ; a damaged or foreign blob fails the same way.
func TestSealRoundTrip(t *testing.T) {
	k, _ := GenerateSealKey()
	other, _ := GenerateSealKey()
	blob, err := Seal(k.Public, "agentgate-acme", NewSecret("s3cret-value"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(blob, "s3cret") || !strings.HasPrefix(blob, SealedPrefix) {
		t.Fatalf("blob %q", blob)
	}
	id, sec, err := OpenSealed(k, blob)
	if err != nil || id != "agentgate-acme" || sec.Reveal() != "s3cret-value" {
		t.Fatalf("open: %q %v", id, err)
	}
	if _, _, err := OpenSealed(other, blob); err == nil {
		t.Error("the wrong key opened it")
	}
	b2, _ := Seal(k.Public, "agentgate-acme", NewSecret("s3cret-value"))
	if b2 == blob {
		t.Error("two seals of one secret are equal: no randomness")
	}
	for name, bad := range map[string]string{"damaged": blob[:len(blob)-4] + "AAAA", "no prefix": strings.TrimPrefix(blob, SealedPrefix), "empty": "", "other version": "qv-sealed-v2:" + strings.TrimPrefix(blob, SealedPrefix)} {
		if _, _, err := OpenSealed(k, bad); err == nil {
			t.Errorf("%s opened", name)
		}
	}
	if _, err := ParsePublicKey("short"); err == nil {
		t.Error("a short key parsed")
	}
	var zero [32]byte
	if _, err := ParsePublicKey(strings.Repeat("A", 43) + "="); err == nil || zero != [32]byte{} {
		t.Error("an all-zero key parsed")
	}
}

// V11 fix1 (P2-3): a client the adapter did not make (no marker) is never adopted, and a client it made is handed out again only to the same delivery target.
func TestEnsureAdoptsOnlyItsOwnClientsAndOnlyForTheSameTarget(t *testing.T) {
	ctx := context.Background()
	kc, f := newKC(t)
	ref, sec, err := kc.EnsureGateClient(ctx, spec)
	if err != nil || !ref.Created {
		t.Fatal(err)
	}
	c := f.Client("agentgate-acme")
	attrs, _ := c["attributes"].(map[string]any)
	if attrs["qv.managed"] != "true" || attrs["qv.flow"] != "flow-1" || attrs["qv.delivery"] != spec.DeliveryTag {
		t.Fatalf("the marker: %v", attrs)
	}
	// the same target (even from another flow): allowed, the same secret
	again := spec
	again.Owner = "flow-2"
	if _, sec2, err := kc.EnsureGateClient(ctx, again); err != nil || sec2.Reveal() != sec.Reveal() {
		t.Fatalf("the same target from another flow: %v", err)
	}
	// another target (another sealing key, or another Secret): refused, and nothing changed
	f.ResetCounters()
	other := spec
	other.Owner, other.DeliveryTag = "flow-3", "sealed:deadbeef"
	var rf *RefusedError
	if _, _, err := kc.EnsureGateClient(ctx, other); !errors.As(err, &rf) || !strings.Contains(rf.Reason, "another delivery target") {
		t.Fatalf("another target: %v", err)
	}
	if f.Mutations != 0 {
		t.Errorf("a refused re-delivery changed the client: %v", f.Calls)
	}
	// an unmarked client (made by hand, or by gate.sh) is never adopted
	delete(c["attributes"].(map[string]any), "qv.managed")
	if _, _, err := kc.EnsureGateClient(ctx, spec); !errors.As(err, &rf) || !strings.Contains(rf.Reason, "not made by this adapter") {
		t.Fatalf("an unmarked client: %v", err)
	}
	if _, err := kc.RotateGateSecret(ctx, "agentgate-acme"); !errors.As(err, &rf) {
		t.Errorf("rotating an unmarked client: %v", err)
	}
	// a client with authorization services or redirect URIs is refused too
	kc2, f2 := newKC(t)
	kc2.EnsureGateClient(ctx, spec)
	f2.Client("agentgate-acme")["redirectUris"] = []any{"https://evil.example/*"}
	if _, _, err := kc2.EnsureGateClient(ctx, spec); !errors.As(err, &rf) || !strings.Contains(rf.Reason, "redirect URIs") {
		t.Errorf("redirect URIs: %v", err)
	}
	f2.Client("agentgate-acme")["redirectUris"] = nil
	f2.Client("agentgate-acme")["authorizationServicesEnabled"] = true
	if _, _, err := kc2.EnsureGateClient(ctx, spec); !errors.As(err, &rf) || !strings.Contains(rf.Reason, "authorization services") {
		t.Errorf("authorization services: %v", err)
	}
	if _, _, err := kc.EnsureGateClient(ctx, GateClientSpec{Slug: "x", Audience: "qv-core"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a spec without an owner and a tag: %v", err)
	}
}

// V11 fix1: http is refused for Keycloak unless dev or test.
func TestKeycloakNeedsHTTPSOutsideDevAndTest(t *testing.T) {
	dir := t.TempDir()
	if _, err := NewKeycloak(KeycloakConfig{BaseURL: "http://keycloak:8080", Realm: "r", CredentialsDir: dir}); err == nil {
		t.Error("http accepted without AllowHTTP")
	}
	if _, err := NewKeycloak(KeycloakConfig{BaseURL: "https://keycloak:8443", Realm: "r", CredentialsDir: dir}); err != nil {
		t.Errorf("https refused: %v", err)
	}
	if _, err := NewKeycloak(KeycloakConfig{BaseURL: "http://keycloak:8080", Realm: "r", CredentialsDir: dir, AllowHTTP: true}); err != nil {
		t.Errorf("http refused in dev: %v", err)
	}
}

// V11 fix1: a low-order X25519 point is not a sealing key (every shared secret would be one of a few values).
func TestSealKeyRefusesLowOrderPoints(t *testing.T) {
	// the small-order points of Curve25519 (RFC 7748 / libsodium's blocklist), little-endian hex
	for _, h := range []string{
		"0000000000000000000000000000000000000000000000000000000000000000", // 0, order 4
		"0100000000000000000000000000000000000000000000000000000000000000", // 1, order 1
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", // order 8
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157", // order 8
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p-18
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p-19, order 4
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p-18 (order 8 twist)
	} {
		raw, _ := hex.DecodeString(h)
		if _, err := ParsePublicKey(base64.StdEncoding.EncodeToString(raw)); err == nil {
			t.Errorf("low-order point %s accepted", h)
		}
	}
	k, _ := GenerateSealKey()
	if _, err := ParsePublicKey(base64.StdEncoding.EncodeToString(k.Public[:])); err != nil {
		t.Errorf("a real key refused: %v", err)
	}
}
