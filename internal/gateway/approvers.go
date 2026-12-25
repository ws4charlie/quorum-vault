package gateway

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"golang.org/x/text/unicode/norm"

	"github.com/ws4charlie/quorum-vault/internal/audit"
	"github.com/ws4charlie/quorum-vault/internal/domain"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
	"github.com/ws4charlie/quorum-vault/internal/webauthn"
)

// The approvers of the zone are the people whose signatures release money. They come from two places: the static config file (the bootstrap set)
// and a signed change log in each guard database (this file). The effective set, which every decision uses, is the bootstrap set with the
// verified log applied in order.
//
// Who may change the set: OPERATORS, a key set of its own in the config's "operators" section, never the approvers: an approver cannot enrol,
// enable, disable or revoke anyone, itself included (an operator key may not equal an approver key). A change needs min_operators distinct
// operators (default 2) over (action, name, the full approver entry for an enrolment, seq, signing time); the sequence number must be higher than
// the current one, the signing time within max_change_age of now when applied. It is stored append-only in the guard database of the gateway and of
// every cosigner, with an audit event naming the operators, in one transaction. Every read verifies the signatures again against the config, so a
// row written by anyone else (SQL access to the guard database) is ignored, counted, and raises an ALERT.
//
// Bootstrap approvers: a signed revoke, disable or enable may also name an approver of the config file. The reason is a compromised bootstrap key:
// removing it must not need a restart or a config edit that an attacker with file access could undo. The other direction is closed: the config
// file alone can add approvers, since it is the root of trust, but a signed revoke outlives it (a revoked name stays revoked; the config entry is
// ignored while the revoke is in the log).
//
// A change applies to the next decision of the gateway and of every cosigner: each reads its own log at every decision, so no restart is needed. A
// job is judged by the set in force when it is decided, including a job queued before the change (a revoked approver's signature stops counting
// at once).
//
// When the gateway and a cosigner are on different sequence numbers each judges by its own verified log. A job whose approvals name an approver this
// zone does not know yet, or has disabled in a way the other side may not share (not revoked), is not refused finally: the decision is a retry
// (ErrApproverLag) until the job's own not_after, with an ALERT, like a mismatch of the fee-cap sequence. A revoked approver's signature is a
// refusal.

// Actions of an approver change.
const (
	ActionEnrol   = "enrol"
	ActionDisable = "disable"
	ActionEnable  = "enable"
	ActionRevoke  = "revoke"
)

// EventApproverChanged is the audit event of an applied change.
const EventApproverChanged = "approver.changed"

// ApproverLagNote ends the reason of a decision that waits because this zone's approver list may be behind the other side's.
const ApproverLagNote = "an approval names an approver this zone does not count yet: apply the same signed approver changes to the gateway and every cosigner (docs/runbooks/approvers.md)"

// ErrApproverLag marks a decision that is a retry, not a refusal: see the comment above.
var ErrApproverLag = errors.New("approver list may be behind")

// OperatorsFile is the operators section: the key set that signs approver changes.
type OperatorsFile struct {
	// Keys maps operator name to its Ed25519 public key (hex).
	Keys map[string]OperatorFile `json:"keys"`
	// MinOperators: distinct operators a change needs. Default 2 (1 when only one operator is configured); at least 2 when several are.
	MinOperators int `json:"min_operators,omitempty"`
	// MaxChangeAge: how far from now the signing time of a change may be when it is applied (default "10m").
	MaxChangeAge string `json:"max_change_age,omitempty"`
}

// OperatorFile is one operator: an Ed25519 key (the default) or a passkey. A passkey operator (scheme "webauthn") takes the same fields as a webauthn
// approver (alg, credential_id, rp_id, origins; public_key is hex) and needs an identity. An operator signs a message with an Ed25519 signature, or with
// a WebAuthn assertion whose challenge is the SHA-256 of the exact message bytes.
type OperatorFile struct {
	PublicKey string `json:"public_key"` // Ed25519: 64 hex chars; webauthn: see ApproverFile
	// Scheme is "ed25519" (default) or "webauthn".
	Scheme string `json:"scheme,omitempty"`
	// Identity is the person behind the key, in the same space as a change request's requested_by (the identity provider's "sub"). Required for a
	// passkey; optional for an Ed25519 key, where it is used to keep a requester from approving their own request. No two operators share one, and the
	// minimum counts distinct identities.
	Identity string `json:"identity,omitempty"`
	// RetiredAfter retires the operator (never delete one from the config: the logs are checked against the config at every read, so a removed operator
	// would drop the changes it signed below quorum). A retired operator's signature counts only for records of the three logs at or below these numbers,
	// which are the last sequence number or version of each log at the time of retiring (`qv-approvers operator-retire` prints them); a bound of 0, or a
	// missing one, means none. It never counts for a newer record.
	RetiredAfter *RetiredAfter `json:"retired_after,omitempty"`
	Alg          string        `json:"alg,omitempty"`
	CredentialID string        `json:"credential_id,omitempty"`
	RPID         string        `json:"rp_id,omitempty"`
	Origins      []string      `json:"origins,omitempty"`
}

// RetiredAfter is how far back a retired operator's signature still counts, per log.
type RetiredAfter struct {
	Approvers int64 `json:"approvers"` // the approver changes' sequence number
	Keysets   int64 `json:"keysets"`   // the keyset records' sequence number
	Gate      int64 `json:"gate"`      // the Gate setting's version
	Shards    int64 `json:"shards"`    // the shard records' version (V14a)
	// Writeoff bounds the btc_writeoff approvals (VW2) by TIME, as write-offs have no sequence: a retired operator's approval counts only for a write-off
	// whose change was created at or before this unix time (seconds). 0: none.
	Writeoff int64 `json:"writeoff,omitempty"`
	// Parked bounds the parked_release approvals (PC1) by TIME, as Writeoff does.
	Parked int64 `json:"parked,omitempty"`
}

// The logs an operator signature is judged for (VerifyOptions.Stream).
const (
	StreamApprovers = "approvers"
	StreamKeysets   = "keysets"
	StreamGate      = "gate"
	StreamShards    = "shards"   // the shard_activation records (V14a)
	StreamWriteoff  = "writeoff" // the btc_writeoff approvals (VW2); Seq is the change's created_at in unix seconds
	StreamParked    = "parked"   // the parked_release approvals (PC1); Seq as StreamWriteoff
)

func (r RetiredAfter) bound(stream string) int64 {
	switch stream {
	case StreamApprovers:
		return r.Approvers
	case StreamKeysets:
		return r.Keysets
	case StreamGate:
		return r.Gate
	case StreamShards:
		return r.Shards
	case StreamWriteoff:
		return r.Writeoff
	case StreamParked:
		return r.Parked
	}
	return 0
}

// pubKeyID identifies a public key by what it is, not by how it was written down: Ed25519 keys and EdDSA passkeys are one namespace (the same 32 bytes),
// an ES256 key is its uncompressed point (X||Y). The same key under two names, two credential ids or two schemes is one identifier, so one key cannot
// count as two operators, as an operator and an approver, or as two approvers.
func pubKeyID(alg string, raw []byte) string {
	if alg == webauthn.ES256 {
		return "pk:es256:" + hex.EncodeToString(raw)
	}
	return "pk:ed25519:" + hex.EncodeToString(raw)
}

// passkeyIDs are the identifiers of a passkey: its public key and its credential.
func passkeyIDs(k *webauthn.Key) []string {
	ids := []string{"webauthn:" + string(k.CredentialID)}
	if k.ES256 != nil {
		ids = append(ids, pubKeyID(webauthn.ES256, elliptic.Marshal(elliptic.P256(), k.ES256.X, k.ES256.Y)))
	} else if len(k.Ed25519) == ed25519.PublicKeySize {
		ids = append(ids, pubKeyID(webauthn.EdDSA, k.Ed25519))
	}
	return ids
}

// ValidIdentity refuses an identity that two byte strings could spell alike: not in Unicode normal form NFC, with leading or trailing white space, empty,
// or with a control character. Identities are the identity provider's sub values and are compared as written.
func ValidIdentity(id string) error {
	switch {
	case id == "":
		return errors.New("identity is empty")
	case len(id) > 256:
		return errors.New("identity is longer than 256 bytes")
	case id != strings.TrimSpace(id):
		return fmt.Errorf("identity %q has leading or trailing white space", id)
	case !norm.NFC.IsNormalString(id):
		return fmt.Errorf("identity %q is not in Unicode normal form NFC", id)
	}
	for _, r := range id {
		if unicode.IsControl(r) {
			return fmt.Errorf("identity %q has a control character", id)
		}
	}
	return nil
}

// OperatorConfig is the validated operators section. An operator name is in Keys (Ed25519) or in Passkeys (WebAuthn), never both.
type OperatorConfig struct {
	Keys     map[string]ed25519.PublicKey
	Passkeys map[string]*webauthn.Key
	// Identity maps an operator name to its identity; absent (an Ed25519 operator with none) means the operator is its own identity.
	Identity map[string]string
	// Retired maps a retired operator's name to how far back its signature counts. A retired operator is also in Keys or Passkeys (so old records verify),
	// but counts for nothing new and not toward Min.
	Retired map[string]RetiredAfter
	Min     int
	MaxAge  time.Duration
}

// OperatorSigner is one operator whose signature counted, as the audit log records it.
type OperatorSigner struct {
	Name     string `json:"name"`
	Identity string `json:"identity"`
	Scheme   string `json:"scheme"` // ed25519 | webauthn
}

// VerifyOptions are what a caller adds to the check of operator signatures.
type VerifyOptions struct {
	// RequestedBy is the identity that asked for the change: a signature of an operator with that identity does not count, and offering one is refused.
	RequestedBy string
	// Stream and Seq say which log the message belongs to and its number (the sequence number, or the Gate setting's version): a retired operator's
	// signature counts only at or below its bound for that log. Without a Stream a retired operator never counts.
	Stream string
	Seq    int64
}

// count is the number of operators that can sign new records.
func (o *OperatorConfig) count() int { return len(o.Keys) + len(o.Passkeys) - len(o.Retired) }

// ids are the key identifiers of every operator (retired ones too), each mapped to its operator: the public key, and for a passkey also its credential.
func (o *OperatorConfig) ids() map[string]string {
	out := map[string]string{}
	for n, k := range o.Keys {
		out[pubKeyID(webauthn.EdDSA, k)] = n
	}
	for n, k := range o.Passkeys {
		for _, id := range passkeyIDs(k) {
			out[id] = n
		}
	}
	return out
}

// identityOf is the person behind an operator name.
func (o *OperatorConfig) identityOf(name string) string {
	if id := o.Identity[name]; id != "" {
		return id
	}
	return name
}

// namesByIdentity are the operators whose identity is id (the exact string), sorted: the zone maps an approval's actor (the identity provider's sub) to them. A
// person can have several entries (a retired key and the key that replaced it, an Ed25519 key and a passkey); an approval is tried against each, and Verify counts
// the person once. Retired operators are included (they count only for the records they signed, which Verify decides).
func (o *OperatorConfig) namesByIdentity(id string) []string {
	var names []string
	for n := range o.Keys {
		if o.identityOf(n) == id {
			names = append(names, n)
		}
	}
	for n := range o.Passkeys {
		if o.identityOf(n) == id {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names
}

// signers describes the operators named (the result of a verification) for the audit event.
func (o *OperatorConfig) signers(names []string) []OperatorSigner {
	out := make([]OperatorSigner, 0, len(names))
	for _, n := range names {
		sc := "ed25519"
		if _, pk := o.Passkeys[n]; pk {
			sc = "webauthn"
		}
		out = append(out, OperatorSigner{Name: n, Identity: o.identityOf(n), Scheme: sc})
	}
	return out
}

// build validates the section. approverKeys is the set of the static approvers' key identifiers (their public keys and credentials, as the config check
// makes them): no operator may use an approver's key or credential.
func (o *OperatorsFile) build(approverKeys map[string]string) (*OperatorConfig, error) {
	if len(o.Keys) == 0 {
		return nil, errors.New("gateway: config: operators.keys is empty")
	}
	oc := &OperatorConfig{Keys: map[string]ed25519.PublicKey{}, Passkeys: map[string]*webauthn.Key{}, Identity: map[string]string{}, Retired: map[string]RetiredAfter{}, Min: o.MinOperators, MaxAge: 10 * time.Minute}
	seen := map[string]string{} // key identifier -> operator
	type foldEntry struct {
		name, identity string
		active         bool
	}
	fold := map[string]foldEntry{} // identity, case-folded -> the operator holding it
	names := make([]string, 0, len(o.Keys))
	for name := range o.Keys {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		k := o.Keys[name]
		if name == "" {
			return nil, errors.New("gateway: config: an operator has an empty name")
		}
		var kids []string
		switch k.Scheme {
		case "", "ed25519":
			raw, err := hex.DecodeString(k.PublicKey)
			if err != nil || len(raw) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("gateway: config: operator %q: public_key must be %d hex bytes", name, ed25519.PublicKeySize)
			}
			kids = []string{pubKeyID(webauthn.EdDSA, raw)}
			oc.Keys[name] = ed25519.PublicKey(raw)
		case "webauthn":
			if k.Identity == "" {
				return nil, fmt.Errorf("gateway: config: operator %q: a passkey operator needs an identity (the identity provider's sub)", name)
			}
			wk, err := ApproverFile{PublicKey: k.PublicKey, Alg: k.Alg, CredentialID: k.CredentialID, RPID: k.RPID, Origins: k.Origins}.webauthnKey()
			if err != nil {
				return nil, fmt.Errorf("gateway: config: operator %q: %w", name, err)
			}
			kids = passkeyIDs(wk)
			oc.Passkeys[name] = wk
		default:
			return nil, fmt.Errorf("gateway: config: operator %q: scheme %q is neither ed25519 nor webauthn", name, k.Scheme)
		}
		for _, kid := range kids {
			if other, dup := seen[kid]; dup {
				return nil, fmt.Errorf("gateway: config: operators %q and %q share one public key or credential", other, name)
			}
			if ap, clash := approverKeys[kid]; clash {
				return nil, fmt.Errorf("gateway: config: operator %q uses the key or credential of approver %q: operators and approvers are different people with different keys", name, ap)
			}
			seen[kid] = name
		}
		who := name // the operator's own name is its identity when none is given: it must be a valid one
		if k.Identity == "" {
			if err := ValidIdentity(name); err != nil {
				return nil, fmt.Errorf("gateway: config: operator name %q (used as its identity, as none is given): %w", name, err)
			}
		}
		if k.Identity != "" {
			if err := ValidIdentity(k.Identity); err != nil {
				return nil, fmt.Errorf("gateway: config: operator %q: %w", name, err)
			}
			who = k.Identity
			oc.Identity[name] = k.Identity
		}
		// One person is one operator among those that can sign: a retired entry may share its person's identity with the entry that replaces it (that is
		// how a passkey is rotated), but identities that differ only in case are never allowed.
		if prev, dup := fold[strings.ToLower(who)]; dup {
			if prev.identity != who {
				return nil, fmt.Errorf("gateway: config: the identities of operators %q and %q differ only in case: one person is one operator", prev.name, name)
			}
			if prev.active && k.RetiredAfter == nil {
				return nil, fmt.Errorf("gateway: config: operators %q and %q share the identity %q: one person is one operator (retire the old entry to replace it)", prev.name, name, who)
			}
		}
		if prev, dup := fold[strings.ToLower(who)]; !dup || (!prev.active && k.RetiredAfter == nil) {
			fold[strings.ToLower(who)] = foldEntry{name: name, identity: who, active: k.RetiredAfter == nil}
		}
		if r := k.RetiredAfter; r != nil {
			if r.Approvers < 0 || r.Keysets < 0 || r.Gate < 0 || r.Shards < 0 || r.Writeoff < 0 || r.Parked < 0 {
				return nil, fmt.Errorf("gateway: config: operator %q: retired_after numbers are not negative", name)
			}
			oc.Retired[name] = *r
		}
	}
	n := oc.count()
	if n < 1 {
		return nil, errors.New("gateway: config: every operator is retired: nobody can sign a new change")
	}
	if oc.Min == 0 && len(oc.Retired) > 0 {
		return nil, errors.New("gateway: config: operators.min_operators must be set explicitly once an operator is retired (the default would shrink with the active operators, down to 1 of 1)")
	}
	if oc.Min == 0 {
		oc.Min = min(2, n)
	}
	if oc.Min > n || oc.Min < 1 || (n > 1 && oc.Min < 2) {
		return nil, fmt.Errorf("gateway: config: operators.min_operators %d: at least 2 (1 only with a single operator) and at most the %d operators that are not retired", oc.Min, n)
	}
	if o.MaxChangeAge != "" {
		v, err := time.ParseDuration(o.MaxChangeAge)
		if err != nil || v <= 0 {
			return nil, fmt.Errorf("gateway: config: operators.max_change_age %q is not a positive duration", o.MaxChangeAge)
		}
		oc.MaxAge = v
	}
	return oc, nil
}

// Build validates the operators section: the config's own check, for tools that need an OperatorConfig (approverKeys: the approvers' key identifiers
// as the config check builds them, or nil).
func (o *OperatorsFile) Build(approverKeys map[string]string) (*OperatorConfig, error) {
	return o.build(approverKeys)
}

// CheckOperatorFile runs the zone's own checks on one operator entry (what the config would refuse at start-up), for the tools that write one.
func CheckOperatorFile(name string, f OperatorFile) error {
	_, err := (&OperatorsFile{Keys: map[string]OperatorFile{name: f}, MinOperators: 1}).build(nil)
	return err
}

// OperatorSignature is one operator's signature of a change.
type OperatorSignature struct {
	Operator  string `json:"operator"`
	Signature string `json:"signature,omitempty"` // Ed25519 operators: hex
	// WebAuthn is the assertion of a passkey operator, whose challenge is the SHA-256 of the message. An operator's entry says which of the two it
	// must be; the other one present makes the signature invalid.
	WebAuthn *webauthn.Assertion `json:"webauthn,omitempty"`
}

// ApproverChange is a signed change of the approver set. Approver is the full entry of an enrolment and nil for the other actions.
type ApproverChange struct {
	Action     string              `json:"action"`
	Name       string              `json:"name"`
	Approver   *ApproverFile       `json:"approver,omitempty"`
	Seq        int64               `json:"seq"`       // must be higher than the current one
	SignedAt   int64               `json:"signed_at"` // unix seconds
	Signatures []OperatorSignature `json:"signatures"`
}

// ApproverChangeMessage is what the operators sign: a domain prefix and the change without its signatures, as JSON of a fixed field order.
func ApproverChangeMessage(c ApproverChange) []byte {
	body, _ := json.Marshal(struct {
		Action   string        `json:"action"`
		Name     string        `json:"name"`
		Approver *ApproverFile `json:"approver,omitempty"`
		Seq      int64         `json:"seq"`
		SignedAt int64         `json:"signed_at"`
	}{c.Action, c.Name, c.Approver, c.Seq, c.SignedAt})
	return append([]byte("qv-approver-change-v1\n"), body...)
}

// SignApproverChange adds one operator's signature to c (whose Signatures it replaces).
func SignApproverChange(priv ed25519.PrivateKey, operator string, c ApproverChange) ApproverChange {
	c.Signatures = []OperatorSignature{{Operator: operator, Signature: hex.EncodeToString(ed25519.Sign(priv, ApproverChangeMessage(c)))}}
	return c
}

// MergeApproverChanges joins the signatures of several operators over the same change.
func MergeApproverChanges(parts ...ApproverChange) (ApproverChange, error) {
	if len(parts) == 0 {
		return ApproverChange{}, errors.New("no signatures")
	}
	out := parts[0]
	out.Signatures = slices.Clone(parts[0].Signatures)
	for _, p := range parts[1:] {
		if !bytes.Equal(ApproverChangeMessage(p), ApproverChangeMessage(out)) {
			return ApproverChange{}, errors.New("the signatures are over different changes (action, name, approver, seq or time differ)")
		}
		out.Signatures = append(out.Signatures, p.Signatures...)
	}
	return out, nil
}

// shape checks what no state is needed for.
func (c ApproverChange) shape() error {
	if c.Seq < 1 {
		return errors.New("a change has a sequence number of at least 1")
	}
	if c.Name == "" {
		return errors.New("a change names an approver")
	}
	switch c.Action {
	case ActionEnrol:
		if c.Approver == nil || !c.Approver.Enabled {
			return errors.New("an enrolment carries the full approver entry, enabled")
		}
	case ActionDisable, ActionEnable, ActionRevoke:
		if c.Approver != nil {
			return fmt.Errorf("a %s carries no approver entry", c.Action)
		}
	default:
		return fmt.Errorf("action %q is none of enrol, disable, enable, revoke", c.Action)
	}
	return nil
}

// verify returns the distinct operators whose signature over c is valid, and an error when there are fewer than the config needs.
func (o *OperatorConfig) verify(c ApproverChange) ([]string, error) {
	if o == nil {
		return nil, errors.New("the zone's config has no operators section: signed approver changes are off")
	}
	return o.verifyMsg(StreamApprovers, c.Seq, ApproverChangeMessage(c), c.Signatures)
}

// verifyMsg returns the distinct operators whose signature over msg is valid, and an error when there are fewer than the config needs. The approver
// registry, the keyset registry and the Gate setting share it.
func (o *OperatorConfig) verifyMsg(stream string, seq int64, msg []byte, sigs []OperatorSignature) ([]string, error) {
	return o.Verify(msg, sigs, VerifyOptions{Stream: stream, Seq: seq})
}

// Verify is the one check of operator signatures over a message, run by the gateway and by every cosigner at every read and at every apply. A signature
// counts when it is valid for the operator it names: an Ed25519 signature of the message, or a WebAuthn assertion (user present and verified, the
// enrolled credential, relying party and origin) whose challenge is the SHA-256 of the message. Operators count by identity: two valid signatures of one
// identity are one. With opts.RequestedBy, an operator of that identity does not count, and a signature of theirs is an error (a requester does not
// approve their own request, even when enough others signed). It returns the names of the operators that counted, sorted.
func (o *OperatorConfig) Verify(msg []byte, sigs []OperatorSignature, opts VerifyOptions) ([]string, error) {
	challenge := sha256.Sum256(msg)
	return o.verifyWith(msg, challenge[:], sigs, opts)
}

// VerifyHash is Verify for a statement that is identified by its hash (a change request: the console's approvals are over the SHA-256 of its canonical
// bytes): an Ed25519 operator signs the 32-byte hash, a passkey operator answers it as the challenge.
func (o *OperatorConfig) VerifyHash(hash []byte, sigs []OperatorSignature, opts VerifyOptions) ([]string, error) {
	if len(hash) != sha256.Size {
		return nil, errors.New("the hash is not 32 bytes")
	}
	return o.verifyWith(hash, hash, sigs, opts)
}

// verifyWith checks Ed25519 signatures over edMsg and passkey assertions whose challenge is the given bytes.
func (o *OperatorConfig) verifyWith(edMsg, challenge []byte, sigs []OperatorSignature, opts VerifyOptions) ([]string, error) {
	if o == nil {
		return nil, errors.New("the zone's config has no operators section: signed changes are off")
	}
	if opts.RequestedBy != "" {
		if err := ValidIdentity(opts.RequestedBy); err != nil {
			return nil, fmt.Errorf("requested_by: %w", err)
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range sigs {
		name := s.Operator
		var ok bool
		if key, isKey := o.Keys[name]; isKey {
			sig, err := hex.DecodeString(s.Signature)
			ok = s.WebAuthn == nil && err == nil && len(sig) == ed25519.SignatureSize && ed25519.Verify(key, edMsg, sig)
		} else if pk, isPasskey := o.Passkeys[name]; isPasskey {
			ok = s.WebAuthn != nil && s.Signature == "" && webauthn.Verify(pk, challenge, s.WebAuthn) == nil
		}
		if !ok {
			continue
		}
		if r, retired := o.Retired[name]; retired && !(opts.Stream != "" && r.bound(opts.Stream) > 0 && opts.Seq <= r.bound(opts.Stream)) {
			continue // a retired operator counts only for the records it signed while it served
		}
		id := o.identityOf(name)
		if opts.RequestedBy != "" && strings.EqualFold(id, opts.RequestedBy) {
			return nil, fmt.Errorf("operator %q is the requester of this change (identity %q) and may not sign it", name, id)
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, name)
	}
	sort.Strings(out)
	if len(out) < o.Min {
		return nil, fmt.Errorf("%d valid signatures of distinct configured operators, %d needed", len(out), o.Min)
	}
	return out, nil
}

// ---- the effective set ----

// ApproverSet is the approvers in force at one moment: the config's approvers with the verified change log applied.
type ApproverSet struct {
	// Approvers are the approvers that are not revoked, enabled or not. Only an enabled one counts.
	Approvers map[string]Approver
	// Revoked names the approvers a signed revoke removed for good (a name is never enrolled again, nor its key).
	Revoked map[string]bool
	// Seq is the sequence number of the last change applied (0: none, the config alone).
	Seq int64
	// Ignored counts the rows of the log that did not verify (signatures, order, content) and were skipped.
	Ignored int

	// Former holds the approvers a signed revoke removed, as they were: a shard record they signed while they served still verifies when the zone reads its log back.
	Former map[string]Approver

	keys    map[string]string // key identifier of every approver ever known (revoked too) -> name
	applied map[int64][]byte  // sequence number -> message of the change applied
}

// approverIDs identify the key (and for a passkey the credential) of an approver, the same way the config check for shared keys does.
func approverIDs(a Approver) []string {
	if a.WebAuthn != nil {
		return passkeyIDs(a.WebAuthn)
	}
	return []string{pubKeyID(webauthn.EdDSA, a.Key)}
}

// StaticApprovers is the set of the config file alone.
func (c *Config) StaticApprovers() *ApproverSet {
	s := &ApproverSet{Approvers: maps.Clone(c.Approvers), Revoked: map[string]bool{}, keys: map[string]string{}, applied: map[int64][]byte{}}
	if s.Approvers == nil {
		s.Approvers = map[string]Approver{}
	}
	for n, a := range s.Approvers {
		for _, id := range approverIDs(a) {
			s.keys[id] = n
		}
	}
	return s
}

func (s *ApproverSet) clone() *ApproverSet {
	return &ApproverSet{Approvers: maps.Clone(s.Approvers), Revoked: maps.Clone(s.Revoked), Former: maps.Clone(s.Former), Seq: s.Seq, Ignored: s.Ignored, keys: maps.Clone(s.keys),
		applied: maps.Clone(s.applied)}
}

// Enabled lists the names of the enabled approvers.
func (s *ApproverSet) Enabled() []string {
	var out []string
	for n, a := range s.Approvers {
		if a.Enabled {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// enabledPeople counts the distinct people with an enabled key (only Ed25519 keys when ed25519Only: route and fee-cap changes use no other).
func (s *ApproverSet) enabledPeople(ed25519Only bool) int {
	people := map[string]bool{}
	for _, a := range s.Approvers {
		if a.Enabled && (!ed25519Only || a.WebAuthn == nil) {
			people[a.Identity] = true
		}
	}
	return len(people)
}

// MinEnabledApprovers is what a change must leave enabled: the highest number of approvals any tier asks (distinct people), and the number a route
// or fee-cap change asks (distinct people with an Ed25519 key).
func (c *Config) MinEnabledApprovers() (people, ed25519People int) {
	people, ed25519People = 1, 0
	for _, cc := range c.Chains {
		for _, p := range cc.Assets {
			for _, t := range p.Tiers {
				people = max(people, t.Approvals)
			}
		}
		if cc.BTC.FeeCaps != nil {
			ed25519People = max(ed25519People, cc.BTC.FeeCaps.MinApprovers)
		}
	}
	if c.Route != nil {
		ed25519People = max(ed25519People, c.Route.MinApprovers)
	}
	return people, ed25519People
}

// apply puts one change into the set. strict adds the checks of applying a new change (the state must really change, and the set must keep enough
// enabled approvers); reading the log back applies only what makes a change meaningful, so a signed revoke is never dropped because the config's tiers
// changed since. A refused change leaves the set as it was.
func (s *ApproverSet) apply(cfg *Config, c ApproverChange, strict bool) error {
	if err := c.shape(); err != nil {
		return err
	}
	next := s.clone()
	switch c.Action {
	case ActionEnrol:
		ap, _, err := c.Approver.build(c.Name)
		if err != nil {
			return err
		}
		if _, known := next.Approvers[c.Name]; known || next.Revoked[c.Name] {
			return fmt.Errorf("approver %q already exists (or was revoked: a name is never used again)", c.Name)
		}
		var opIDs map[string]string
		if cfg.Operators != nil {
			opIDs = cfg.Operators.ids() // retired operators' keys too: a key that signed for the zone is never an approver's
		}
		for _, id := range approverIDs(ap) {
			if other, dup := next.keys[id]; dup {
				return fmt.Errorf("the key or credential is already used by approver %q (revoked ones too)", other)
			}
			if op, clash := opIDs[id]; clash {
				return fmt.Errorf("the key or credential is operator %q's: operators and approvers have different keys", op)
			}
		}
		next.Approvers[c.Name] = ap
		for _, id := range approverIDs(ap) {
			next.keys[id] = c.Name
		}
	case ActionRevoke:
		if next.Revoked[c.Name] {
			if strict {
				return fmt.Errorf("approver %q is already revoked", c.Name)
			}
			break
		}
		if _, ok := next.Approvers[c.Name]; !ok {
			return fmt.Errorf("approver %q is unknown", c.Name)
		}
		if next.Former == nil {
			next.Former = map[string]Approver{}
		}
		next.Former[c.Name] = next.Approvers[c.Name]
		delete(next.Approvers, c.Name)
		next.Revoked[c.Name] = true
	case ActionDisable, ActionEnable:
		ap, ok := next.Approvers[c.Name]
		if !ok {
			return fmt.Errorf("approver %q is unknown or revoked", c.Name)
		}
		want := c.Action == ActionEnable
		if ap.Enabled == want && strict {
			return fmt.Errorf("approver %q is already %sd", c.Name, c.Action)
		}
		ap.Enabled = want
		next.Approvers[c.Name] = ap
	}
	if strict && (c.Action == ActionDisable || c.Action == ActionRevoke) {
		need, needEd := cfg.MinEnabledApprovers()
		if have := next.enabledPeople(false); have < need {
			return fmt.Errorf("the change would leave %d enabled approvers (distinct people), the highest approval tier needs %d", have, need)
		}
		if have := next.enabledPeople(true); have < needEd {
			return fmt.Errorf("the change would leave %d enabled approvers with an Ed25519 key, route and fee-cap changes need %d", have, needEd)
		}
	}
	next.Seq = c.Seq
	next.applied[c.Seq] = ApproverChangeMessage(c)
	*s = *next
	return nil
}

// foldApprovers is the effective set: the config's approvers with every row of the log that verifies applied in sequence order. A row is ignored (and
// counted) when its signatures do not satisfy the operators of the config, its sequence number is not higher than the last one applied, or its
// content does not fit the set.
func (c *Config) foldApprovers(rows []ApproverChange) *ApproverSet {
	s := c.StaticApprovers()
	for _, r := range rows {
		if _, err := c.Operators.verify(r); err != nil || r.Seq <= s.Seq {
			s.Ignored++
			continue
		}
		if err := s.apply(c, r, false); err != nil {
			s.Ignored++
		}
	}
	return s
}

// ---- storage ----

type queryer interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// loadApproverRows reads the whole log, oldest first.
func loadApproverRows(ctx context.Context, q queryer) ([]ApproverChange, error) {
	rows, err := q.Query(ctx, `SELECT seq, action, name, approver, signed_at, signatures FROM approver_changes ORDER BY seq, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ApproverChange
	for rows.Next() {
		var c ApproverChange
		var ap, sigs []byte
		if err := rows.Scan(&c.Seq, &c.Action, &c.Name, &ap, &c.SignedAt, &sigs); err != nil {
			return nil, err
		}
		// A row that does not parse stays in the list as a change nothing can verify, so it is counted.
		if len(ap) > 0 {
			var f ApproverFile
			if json.Unmarshal(ap, &f) == nil {
				c.Approver = &f
			} else {
				c.Action = "unreadable"
			}
		}
		if json.Unmarshal(sigs, &c.Signatures) != nil {
			c.Signatures = nil
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// EffectiveApprovers reads the guard database's log and returns the set in force. Without an operators section the config's approvers are the
// whole set and the database is not read. An error is an outage: the caller retries.
func (g *Guard) EffectiveApprovers(ctx context.Context, cfg *Config) (*ApproverSet, error) {
	if cfg.Operators == nil || g == nil {
		return cfg.StaticApprovers(), nil
	}
	rows, err := loadApproverRows(ctx, g.pool)
	if err != nil {
		return nil, fmt.Errorf("gateway: read approver changes: %w", err)
	}
	s := cfg.foldApprovers(rows)
	if s.Ignored > 0 && g.approverIgnored.Swap(int64(s.Ignored)) != int64(s.Ignored) {
		slog.Error("ALERT approver registry: rows of the approver_changes table do not carry valid operator signatures (or do not fit) and are ignored", "rows", s.Ignored)
	}
	return s, nil
}

// ApplyApproverChange checks a signed change and records it, with its audit event, in one transaction. A change signed by too few operators (or by
// one operator twice, or by approvers), stale, not newer than the log, naming an unknown or already used approver, or leaving too few enabled
// approvers is refused and nothing changes. The same change applied twice is not an error (so an operator can finish applying it to the other
// databases). actor names the zone process in the audit event (gateway, cosigner).
func (g *Guard) ApplyApproverChange(ctx context.Context, cfg *Config, c ApproverChange, now time.Time, actor string) error {
	refuse := func(err error) error { return fmt.Errorf("gateway: approver change refused: %w", err) }
	if err := c.shape(); err != nil {
		return refuse(err)
	}
	operators, err := cfg.Operators.verify(c)
	if err != nil {
		return refuse(err)
	}
	if age := now.Sub(time.Unix(c.SignedAt, 0)); age > cfg.Operators.MaxAge || age < -cfg.Operators.MaxAge {
		return refuse(fmt.Errorf("signed %s from now, the limit is %s", age.Round(time.Second), cfg.Operators.MaxAge))
	}
	tx, err := g.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('qv-approver-registry'))`); err != nil {
		return err
	}
	rows, err := loadApproverRows(ctx, tx)
	if err != nil {
		return err
	}
	cur := cfg.foldApprovers(rows)
	if msg, done := cur.applied[c.Seq]; done && bytes.Equal(msg, ApproverChangeMessage(c)) {
		return nil // already applied
	}
	if c.Seq <= cur.Seq {
		return refuse(fmt.Errorf("sequence %d is not higher than the current %d", c.Seq, cur.Seq))
	}
	next := cur.clone()
	if err := next.apply(cfg, c, true); err != nil {
		return refuse(err)
	}
	sigs, _ := json.Marshal(c.Signatures)
	var entry []byte
	if c.Approver != nil {
		entry, _ = json.Marshal(c.Approver)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO approver_changes (seq, action, name, approver, signed_at, signatures) VALUES ($1, $2, $3, $4, $5, $6)`,
		c.Seq, c.Action, c.Name, entry, c.SignedAt, sigs); err != nil {
		return err
	}
	payload := map[string]any{"action": c.Action, "name": c.Name, "seq": c.Seq, "operators": operators, "signers": cfg.Operators.signers(operators), "signed_at": c.SignedAt, "enabled_after": next.Enabled()}
	if c.Approver != nil {
		payload["identity"], payload["scheme"] = cmp.Or(c.Approver.Identity, c.Name), cmp.Or(c.Approver.Scheme, "ed25519")
	}
	pj, _ := json.Marshal(payload)
	if _, err := audit.AppendTx(ctx, tx, domain.AuditEvent{Actor: actor, Type: EventApproverChanged, Payload: pj}, ""); err != nil {
		return fmt.Errorf("gateway: audit %s: %w", EventApproverChanged, err)
	}
	return tx.Commit(ctx)
}

// ---- use in a decision ----

// validApprovers names the distinct approvers whose approval over hash verifies: enabled, in the set, one per person (the same actor or two keys of
// one identity count once). Unknown or disabled actors and bad signatures count for nothing. The order is the order given.
func (s *ApproverSet) validApprovers(hash []byte, approvals []signjob.Approval) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, a := range approvals {
		ap, ok := s.Approvers[a.Actor]
		if !ok || !ap.Enabled || seen[ap.Identity] {
			continue
		}
		if approvalHolds(ap, hash, a) {
			seen[ap.Identity] = true
			out = append(out, a.Actor)
		}
	}
	return out
}

// lagging reports whether an approval names an approver this set does not count but another zone's set may: unknown here, or known and disabled.
// Revoked approvers are final.
func (s *ApproverSet) lagging(approvals []signjob.Approval) bool {
	for _, a := range approvals {
		if s.Revoked[a.Actor] {
			continue
		}
		if ap, ok := s.Approvers[a.Actor]; !ok || !ap.Enabled {
			return true
		}
	}
	return false
}

// identity is the person behind an approver name ("" when unknown).
func (s *ApproverSet) identity(name string) string { return s.Approvers[name].Identity }

// approvalHolds reports whether a is a valid approval over hash by the key ap. An approval carries exactly the proof its key's scheme asks for: an
// Ed25519 signature, or a WebAuthn assertion whose challenge is the intent hash. The other field present makes it invalid.
func approvalHolds(ap Approver, hash []byte, a signjob.Approval) bool {
	if ap.WebAuthn != nil {
		if a.WebAuthn == nil || len(a.Signature) != 0 {
			return false
		}
		return webauthn.Verify(ap.WebAuthn, hash, (*webauthn.Assertion)(a.WebAuthn)) == nil
	}
	return a.WebAuthn == nil && len(a.Signature) == ed25519.SignatureSize && ed25519.Verify(ap.Key, hash, a.Signature)
}
