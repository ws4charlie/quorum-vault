// Package ceremony is how the console drives a DKG without a signing key in the business zone or in the console (V13a).
//
// A change of kind dkg_authorization carries the parameters of the request that `qv-party-admin request -op dkg` writes today: keyset id, scheme, curve, the admin domain,
// the time window and the nonce. The party admins sign EXACTLY the bytes they sign today (Request.Message: the v2 admin authorization message, internal to mpc-party/api/admin);
// nothing new is signed and nothing in the change canonical is signed by them. They upload their signatures through the core, which only stores them (it is untrusted: it
// checks shape, a configured key and duplicates for the people's sake, and its count of M is information). The ceremony RUNNER, a signing-zone service with a caller certificate and
// no signing key, pulls the approved change through a narrow view, rebuilds the request file from the canonical bytes and the signatures, verifies it itself with the code of
// `qv-party-admin verify` against the admin set it is told, has `qv-party-admin dkg -live` check it again against what every party reports and run it on party A, and records
// the outcome (the public key and addresses, or a refusal) through one marker function. The parties decide last: they accept a file once, from M admin keys, inside its window.
package ceremony

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/mpc-party/api/admin"
	pb "github.com/ws4charlie/quorum-vault/mpc-party/api/mpcparty/v1"
)

// ChangeKind is the kind of change that authorizes one DKG.
const ChangeKind = "dkg_authorization"

// ActorPrefix starts the actor of a party admin's signature in a change's approvals: the actor is the admin's public key, not a person.
const ActorPrefix = "party-admin:"

// SchemeParty is the scheme label of such an approval in the change's approvals.
const SchemeParty = "party-ed25519"

// Window bounds: the request's validity (expires minus issued). The parties cap it with admin_max_validity_seconds (default 1 hour); a request above the cap is refused by the
// parties and by every check here, so the console's window must not exceed it (the core's configured maximum).
const (
	MinWindow = time.Minute
	MaxWindow = 24 * time.Hour
)

var (
	reKeyset = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	reHex32  = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// Payload is the payload of a dkg_authorization change. Its fields are the request's; the bytes the admins sign come from them (RequestOf).
type Payload struct {
	KeysetID    string `json:"keyset_id"`
	Scheme      string `json:"scheme"`          // ecdsa-2of3 | ed25519-2of3 | hd
	Curve       string `json:"curve,omitempty"` // hd only: secp256k1 | ed25519
	Domain      string `json:"domain"`          // the parties' admin_domain
	IssuedUnix  int64  `json:"issued_unix"`
	ExpiresUnix int64  `json:"expires_unix"`
	Nonce       string `json:"nonce"` // 16 bytes, hex
}

// Enums turns the names into the parties' enums (the same mapping as qv-party-admin's dkgFlags).
func (p Payload) Enums() (pb.Scheme, pb.Curve, error) {
	switch p.Scheme {
	case "hd":
		switch p.Curve {
		case "secp256k1":
			return pb.Scheme_SCHEME_UNSPECIFIED, pb.Curve_CURVE_SECP256K1, nil
		case "ed25519":
			return pb.Scheme_SCHEME_UNSPECIFIED, pb.Curve_CURVE_ED25519, nil
		}
		return 0, 0, errors.New("curve: secp256k1 or ed25519 for the scheme hd")
	case "ecdsa-2of3":
		if p.Curve != "" {
			return 0, 0, errors.New("curve is for the scheme hd only")
		}
		return pb.Scheme_SCHEME_ECDSA_2OF3, pb.Curve_CURVE_UNSPECIFIED, nil
	case "ed25519-2of3":
		if p.Curve != "" {
			return 0, 0, errors.New("curve is for the scheme hd only")
		}
		return pb.Scheme_SCHEME_ED25519_2OF3, pb.Curve_CURVE_UNSPECIFIED, nil
	}
	return 0, 0, errors.New("scheme: hd, ecdsa-2of3 or ed25519-2of3")
}

// Validate checks a payload (what the core refuses when a change is created and the runner refuses again).
func (p Payload) Validate() error {
	if !reKeyset.MatchString(p.KeysetID) {
		return errors.New("keyset_id: letters, digits, . _ - up to 64")
	}
	if _, _, err := p.Enums(); err != nil {
		return err
	}
	if len(p.Domain) > 64 || strings.ContainsAny(p.Domain, "\x00\n") {
		return errors.New("domain: at most 64 characters")
	}
	if w := time.Duration(p.ExpiresUnix-p.IssuedUnix) * time.Second; w < MinWindow || w > MaxWindow {
		return fmt.Errorf("the request window must be from %s to %s", MinWindow, MaxWindow)
	}
	if !reHex32.MatchString(p.Nonce) {
		return errors.New("nonce: 16 bytes of lower-case hex")
	}
	return nil
}

// ParsePayload reads a payload strictly.
func ParsePayload(raw []byte) (Payload, error) {
	var p Payload
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("payload: %v", err)
	}
	return p, p.Validate()
}

var registerOnce sync.Once

// RegisterChangeKinds registers the kind (the core, the worker and the runner call it at start).
func RegisterChangeKinds() {
	registerOnce.Do(func() {
		change.Register(change.Kind{Name: ChangeKind,
			Validate: func(raw []byte) error { _, err := ParsePayload(raw); return err },
			Summarize: func(raw []byte) change.Summary {
				p, err := ParsePayload(raw)
				if err != nil {
					return change.Summary{Text: "Authorize a new key (DKG)", Fields: map[string]string{}}
				}
				return change.Summary{Text: fmt.Sprintf("Authorize a new key (DKG): keyset %s, scheme %s, valid until %s", p.KeysetID, p.Scheme, time.Unix(p.ExpiresUnix, 0).UTC().Format(time.RFC3339)),
					Fields: map[string]string{"keyset_id": p.KeysetID, "scheme": p.Scheme, "curve": p.Curve, "domain": p.Domain, "expires": time.Unix(p.ExpiresUnix, 0).UTC().Format(time.RFC3339)}}
			}})
	})
}

// NewPayload makes the payload of a request for keyset, valid for window from now, with a random nonce (rnd gives 16 bytes).
func NewPayload(keyset, scheme, curve, domain string, now time.Time, window time.Duration, rnd func([]byte) error) (Payload, error) {
	var n [16]byte
	if err := rnd(n[:]); err != nil {
		return Payload{}, err
	}
	p := Payload{KeysetID: keyset, Scheme: scheme, Curve: curve, Domain: domain, IssuedUnix: now.Unix(), ExpiresUnix: now.Add(window).Unix(), Nonce: hex.EncodeToString(n[:])}
	return p, p.Validate()
}

// MintKeysetID is the keyset id of a flow: "ks-" and 12 hex characters of the SHA-256 of the flow's id (the same flow always gets the same id; the database refuses a
// second change with a keyset id that exists, so an id is never reused).
func MintKeysetID(flowID string) string {
	h := sha256.Sum256([]byte("qv-dkg-keyset\n" + flowID))
	return "ks-" + hex.EncodeToString(h[:6])
}

// RequestOf rebuilds the v2 request file the admins signed, without signatures. It is NewRequest of mpc-party/api/admin with the times and the nonce of the payload,
// so the bytes (Message) are the ones `qv-party-admin sign` signs.
func RequestOf(p Payload) (admin.Request, error) {
	if err := p.Validate(); err != nil {
		return admin.Request{}, err
	}
	sch, cur, _ := p.Enums()
	body, err := admin.BodyOf(admin.OpDKG, p.KeysetID, sch, cur)
	if err != nil {
		return admin.Request{}, err
	}
	hash, err := admin.BodyHash(admin.OpDKG, body)
	if err != nil {
		return admin.Request{}, err
	}
	raw, err := protojson.MarshalOptions{EmitUnpopulated: true}.Marshal(body)
	if err != nil {
		return admin.Request{}, err
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return admin.Request{}, err
	}
	return admin.Request{Version: admin.Version2, Op: admin.OpDKG, Keyset: p.KeysetID, Domain: p.Domain, Body: compact.Bytes(), BodyHash: hex.EncodeToString(hash[:]),
		IssuedUnix: p.IssuedUnix, ExpiresUnix: p.ExpiresUnix, Nonce: p.Nonce}, nil
}

// Message is what every admin signs for the payload.
func Message(p Payload) ([]byte, error) {
	r, err := RequestOf(p)
	if err != nil {
		return nil, err
	}
	return r.Message()
}

// Signature is one admin's signature as the core stores it.
type Signature struct {
	PublicKey []byte // 32 bytes
	Signature []byte // 64 bytes
}

// SignaturesOf reads the party-admin approvals out of a change's approvals JSON (other approvals are ignored). A key appears once: the first signature of a key counts. It is
// for COUNTING (the core, the flow); the runner uses allSignaturesOf, which does not let a bad first signature hide a good second one.
func SignaturesOf(approvals []byte) []Signature {
	seen := map[string]bool{}
	var out []Signature
	for _, s := range allSignaturesOf(approvals) {
		k := hex.EncodeToString(s.PublicKey)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, s)
	}
	return out
}

// allSignaturesOf is every well-formed party-admin entry of the approvals, in order, a key as often as it appears (the exact same entry once).
func allSignaturesOf(approvals []byte) []Signature {
	var list []struct {
		Actor     string `json:"actor"`
		Scheme    string `json:"scheme"`
		Signature []byte `json:"signature"`
	}
	if json.Unmarshal(approvals, &list) != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []Signature
	for _, a := range list {
		pub, ok := strings.CutPrefix(a.Actor, ActorPrefix)
		if !ok || a.Scheme != SchemeParty {
			continue
		}
		k, err := hex.DecodeString(pub)
		if err != nil || len(k) != ed25519.PublicKeySize || len(a.Signature) != ed25519.SignatureSize {
			continue
		}
		id := pub + hex.EncodeToString(a.Signature)
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, Signature{PublicKey: k, Signature: a.Signature})
	}
	return out
}

// WaitError is a request that cannot be run YET and may become runnable: too few valid signatures, or not yet valid. The runner leaves the change unmarked (one ALERT) and looks
// again; it marks a change refused only for a reason that holds for good (expired, another domain, a window the parties refuse, a payload the kind refuses).
type WaitError struct{ Reason string }

func (e *WaitError) Error() string { return e.Reason }

// AuthorizedRequest is the request file with its signatures, checked by the runner. It refuses, in this order: a canonical that is not a dkg_authorization change; a payload the
// kind refuses; a request whose signatures do not verify for the message rebuilt from the payload (a payload altered after signing, or a bad signature); a key that is not in
// the admin set; fewer than the threshold of distinct keys; an expired request or one valid for longer than the parties accept. `policy` is the admin set the runner is told
// (the parties' own admin_keys, admin_threshold, admin_domain and admin_max_validity_seconds); the same check `qv-party-admin verify` makes.
func AuthorizedRequest(canonical, approvals []byte, policy admin.Policy, now time.Time) (Payload, admin.Request, error) {
	f, err := change.Parse(canonical)
	if err != nil {
		return Payload{}, admin.Request{}, fmt.Errorf("the change is not a statement of this version: %v", err)
	}
	if f.Kind != ChangeKind {
		return Payload{}, admin.Request{}, fmt.Errorf("the change is of kind %q, not %s", f.Kind, ChangeKind)
	}
	p, err := ParsePayload(f.Payload)
	if err != nil {
		return Payload{}, admin.Request{}, err
	}
	r, err := RequestOf(p)
	if err != nil {
		return p, r, err
	}
	// what holds for good, whoever signed: the window and the domain
	issued, expires := time.Unix(p.IssuedUnix, 0), time.Unix(p.ExpiresUnix, 0)
	switch {
	case now.After(expires):
		return p, r, fmt.Errorf("expired at %s (%s ago)", expires.UTC().Format(time.RFC3339), now.Sub(expires).Round(time.Second))
	case p.Domain != policy.Domain:
		return p, r, fmt.Errorf("domain %q: the parties are configured for %q", p.Domain, policy.Domain)
	case policy.MaxValidity > 0 && expires.Sub(issued) > policy.MaxValidity:
		return p, r, fmt.Errorf("valid for %s, the parties accept at most %s", expires.Sub(issued), policy.MaxValidity)
	case issued.After(now.Add(policy.Skew)):
		return p, r, &WaitError{Reason: fmt.Sprintf("the request is issued in the future (%s ahead; the parties tolerate %s)", issued.Sub(now).Round(time.Second), policy.Skew)}
	}
	// the signatures, one by one: one that is not by a configured key or does not verify over the rebuilt request is dropped, never the reason to refuse the change
	msg, err := r.Message()
	if err != nil {
		return p, r, err
	}
	known := map[string]bool{}
	for _, k := range policy.Keys {
		known[string(k)] = true
	}
	valid := map[string]bool{}
	var dropped []string
	for _, sg := range allSignaturesOf(approvals) {
		key := hex.EncodeToString(sg.PublicKey)
		switch {
		case !known[string(sg.PublicKey)]:
			dropped = append(dropped, key[:8]+": not a configured admin key")
		case !ed25519.Verify(sg.PublicKey, msg, sg.Signature):
			dropped = append(dropped, key[:8]+": does not verify for the request of this change (the payload was altered after signing, or the signature is wrong)")
		case valid[key]:
		default:
			valid[key] = true
			r.Signatures = append(r.Signatures, admin.FileSignature{PublicKey: key, Signature: hex.EncodeToString(sg.Signature)})
		}
	}
	need := max(policy.Threshold, 1)
	if len(valid) < need {
		reason := fmt.Sprintf("%d valid signature(s), %d needed (admin_threshold)", len(valid), need)
		if len(dropped) > 0 {
			reason += "; dropped: " + strings.Join(dropped, "; ")
		}
		return p, r, &WaitError{Reason: reason}
	}
	// the file as a reader would parse it, and the policy check the parties make
	if _, err := admin.ParseRequest(r.JSON()); err != nil {
		return p, r, fmt.Errorf("the request file does not parse: %v", err)
	}
	if err := r.Check(policy, now); err != nil {
		return p, r, err
	}
	return p, r, nil
}
