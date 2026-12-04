package ceremony

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/mpc-party/api/admin"
	pb "github.com/ws4charlie/quorum-vault/mpc-party/api/mpcparty/v1"
)

var t0 = time.Unix(1_800_000_000, 0).UTC()

type admins struct {
	keys []ed25519.PrivateKey
}

func newAdmins(t *testing.T, n int) admins {
	t.Helper()
	var a admins
	for i := 0; i < n; i++ {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		a.keys = append(a.keys, k)
	}
	return a
}

func (a admins) policy(threshold int, domain string) admin.Policy {
	var keys [][]byte
	for _, k := range a.keys {
		keys = append(keys, k.Public().(ed25519.PublicKey))
	}
	return admin.Policy{Keys: keys, Threshold: threshold, MaxValidity: time.Hour, Skew: 5 * time.Minute, Domain: domain}
}

func payload(t *testing.T) Payload {
	t.Helper()
	p, err := NewPayload("ks-abc123", "ecdsa-2of3", "", "prod", t0, 30*time.Minute, func(b []byte) error { _, err := rand.Read(b); return err })
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// the approvals JSON of a change: one entry per signature, as the core stores them
func approvals(p Payload, signers ...ed25519.PrivateKey) []byte {
	msg, _ := Message(p)
	var list []map[string]any
	for _, k := range signers {
		list = append(list, map[string]any{"actor": ActorPrefix + hex.EncodeToString(k.Public().(ed25519.PublicKey)), "scheme": SchemeParty, "signature": ed25519.Sign(k, msg), "at": t0})
	}
	b, _ := json.Marshal(list)
	return b
}

func canonicalOf(t *testing.T, p Payload) []byte {
	t.Helper()
	raw, _ := json.Marshal(p)
	c, err := change.Canonical(change.Header{ID: "11111111-1111-4111-8111-111111111111", Org: "org", Kind: ChangeKind, RequestedBy: "carol", CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}, raw)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Guard: the bytes the admins sign are the bytes `qv-party-admin request` and `sign` produce: RequestOf with the times and nonce of a request made by the admin package gives the same
// message, and a signature made over the admin package's own request verifies for the rebuilt one.
func TestRequestOfIsTheV2RequestTheAdminToolSigns(t *testing.T) {
	a := newAdmins(t, 1)
	orig, err := admin.NewRequest(admin.OpDKG, "ks-abc123", "prod", pb.Scheme_SCHEME_ECDSA_2OF3, pb.Curve_CURVE_UNSPECIFIED, t0, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	p := Payload{KeysetID: "ks-abc123", Scheme: "ecdsa-2of3", Domain: "prod", IssuedUnix: orig.IssuedUnix, ExpiresUnix: orig.ExpiresUnix, Nonce: orig.Nonce}
	rebuilt, err := RequestOf(p)
	if err != nil {
		t.Fatal(err)
	}
	m1, _ := orig.Message()
	m2, _ := rebuilt.Message()
	if !bytes.Equal(m1, m2) || orig.BodyHash != rebuilt.BodyHash || string(orig.Body) != string(rebuilt.Body) {
		t.Fatal("the rebuilt request is not the request the admin tool makes")
	}
	if err := orig.Sign(a.keys[0]); err != nil {
		t.Fatal(err)
	}
	rebuilt.Signatures = orig.Signatures
	if _, err := admin.ParseRequest(rebuilt.JSON()); err != nil {
		t.Fatalf("a signature of the admin tool does not verify for the rebuilt request: %v", err)
	}
	for _, sc := range []struct{ scheme, curve string }{{"ed25519-2of3", ""}, {"hd", "secp256k1"}, {"hd", "ed25519"}} {
		q := p
		q.Scheme, q.Curve = sc.scheme, sc.curve
		if _, err := RequestOf(q); err != nil {
			t.Errorf("%v: %v", sc, err)
		}
	}
}

func TestPayloadValidation(t *testing.T) {
	good := payload(t)
	for name, mut := range map[string]func(*Payload){
		"keyset id with a space": func(p *Payload) { p.KeysetID = "a b" },
		"an empty keyset id":     func(p *Payload) { p.KeysetID = "" },
		"unknown scheme":         func(p *Payload) { p.Scheme = "rsa" },
		"hd without a curve":     func(p *Payload) { p.Scheme, p.Curve = "hd", "" },
		"a curve with 2of3":      func(p *Payload) { p.Curve = "secp256k1" },
		"a window of seconds":    func(p *Payload) { p.ExpiresUnix = p.IssuedUnix + 5 },
		"a window of days":       func(p *Payload) { p.ExpiresUnix = p.IssuedUnix + 3*86400 },
		"a bad nonce":            func(p *Payload) { p.Nonce = "zz" },
	} {
		p := good
		mut(&p)
		if p.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if good.Validate() != nil {
		t.Error("the good payload is refused")
	}
	raw, _ := json.Marshal(good)
	if _, err := ParsePayload(append(raw[:len(raw)-1], []byte(`,"extra":1}`)...)); err == nil {
		t.Error("an unknown field accepted")
	}
	if id := MintKeysetID("flow-1"); id != MintKeysetID("flow-1") || id == MintKeysetID("flow-2") || !reKeyset.MatchString(id) {
		t.Errorf("minted ids: %s", id)
	}
}

// Guard (the runner's refusals): fewer than M signatures, an unknown admin key, a duplicate key counted once, a payload altered after signing (keyset, scheme, domain, window), an
// expired request and a request valid for longer than the parties accept are each refused; M distinct configured admins inside the window are accepted.
func TestAuthorizedRequestRefusals(t *testing.T) {
	a := newAdmins(t, 3)
	outsider := newAdmins(t, 1).keys[0]
	pol := a.policy(2, "prod")
	p := payload(t)
	now := t0.Add(5 * time.Minute)
	if _, _, err := AuthorizedRequest(canonicalOf(t, p), approvals(p, a.keys[0], a.keys[1]), pol, now); err != nil {
		t.Fatalf("M distinct admins: %v", err)
	}
	cases := map[string]struct {
		canonical, approvals []byte
		pol                  admin.Policy
		now                  time.Time
		want                 string
	}{
		"fewer than M":                   {canonicalOf(t, p), approvals(p, a.keys[0]), pol, now, "1 valid signature(s), 2 needed"},
		"no signature":                   {canonicalOf(t, p), []byte("[]"), pol, now, "0 valid signature(s), 2 needed"},
		"an unknown admin key":           {canonicalOf(t, p), approvals(p, a.keys[0], outsider), pol, now, "not a configured admin key"},
		"a duplicate counted once":       {canonicalOf(t, p), approvals(p, a.keys[0], a.keys[0]), pol, now, "1 valid signature(s), 2 needed"},
		"expired":                        {canonicalOf(t, p), approvals(p, a.keys[0], a.keys[1]), pol, t0.Add(31 * time.Minute), "expired"},
		"another domain":                 {canonicalOf(t, p), approvals(p, a.keys[0], a.keys[1]), a.policy(2, "staging"), now, "domain"},
		"longer than the parties accept": {canonicalOf(t, p), approvals(p, a.keys[0], a.keys[1]), func() admin.Policy { q := pol; q.MaxValidity = 10 * time.Minute; return q }(), now, "the parties accept at most"},
	}
	// a payload altered after signing: the core changes the keyset, the scheme, the domain or the window of the change; the signatures were made over the original
	signed := approvals(p, a.keys[0], a.keys[1])
	for name, mut := range map[string]func(*Payload){
		"the keyset altered": func(q *Payload) { q.KeysetID = "ks-evil" },
		"the scheme altered": func(q *Payload) { q.Scheme = "ed25519-2of3" },
		"the domain altered": func(q *Payload) { q.Domain = "other" },
		"the window altered": func(q *Payload) { q.ExpiresUnix += 600 },
		"the nonce altered":  func(q *Payload) { q.Nonce = strings.Repeat("0", 32) },
	} {
		q := p
		mut(&q)
		want := "does not verify"
		if name == "the domain altered" {
			want = "domain" // a reason that holds for good, whoever signed
		}
		cases[name] = struct {
			canonical, approvals []byte
			pol                  admin.Policy
			now                  time.Time
			want                 string
		}{canonicalOf(t, q), signed, pol, now, want}
	}
	// what may still become valid is a WaitError; what holds for good is a plain refusal
	waits := map[string]bool{"fewer than M": true, "no signature": true, "an unknown admin key": true, "a duplicate counted once": true,
		"the keyset altered": true, "the scheme altered": true, "the nonce altered": true, "the window altered": true}
	for name, c := range cases {
		_, _, err := AuthorizedRequest(c.canonical, c.approvals, c.pol, c.now)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v (want containing %q)", name, err, c.want)
			continue
		}
		var we *WaitError
		if isWait := errors.As(err, &we); isWait != waits[name] {
			t.Errorf("%s: wait=%v, want %v (%v)", name, isWait, waits[name], err)
		}
	}
	// not this kind of change
	raw, _ := json.Marshal(map[string]string{"note": "x"})
	other, _ := change.Canonical(change.Header{ID: "11111111-1111-4111-8111-111111111111", Org: "org", Kind: "noop", RequestedBy: "c", CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}, raw)
	if _, _, err := AuthorizedRequest(other, signed, pol, now); err == nil {
		t.Error("a change of another kind is accepted")
	}
	if _, _, err := AuthorizedRequest([]byte("garbage"), signed, pol, now); err == nil {
		t.Error("garbage accepted")
	}
}
