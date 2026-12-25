package change

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
)

// The signing zone's verdict on a btc_writeoff change (VW1-fix2a): after it has verified the approvals, the zone signs what it decided with its own Ed25519
// verdict key, a key used for nothing else, and the core books a write-off only on a verdict whose signature verifies under a key in its config. A mark in
// the business database that someone wrote without the zone's key (a database owner, a superuser) therefore books nothing and turns Reconcile red.
//
// The signed bytes are VerdictPrefix, then each field as a 4-byte big-endian length and the bytes: org, change id, the change's hash (the 32 bytes; it binds
// the outpoint, the value and the account), ok ("1" or "0"), the number of operators (4 bytes) and each counted operator identity in sorted order, and the
// zone's verify time (unix seconds, decimal). No free-form field is signed: a refusal's reason is not part of it.

// VerdictPrefix separates the verdict's signed bytes from every other message signed anywhere.
const VerdictPrefix = "qv-writeoff-verdict-v1"

// ParkedVerdictPrefix is the prefix of the zone's verdict on a parked_release (PC1). Its signed bytes are those of a write-off verdict under this prefix,
// with one more field at the end: the action (cancel or abandon). A verdict signed for one kind never verifies as the other's.
const ParkedVerdictPrefix = "qv-parked-verdict-v1"

// Verdict is what the zone signs.
type Verdict struct {
	Org        string
	ChangeID   string
	ChangeHash []byte
	OK         bool
	Operators  []string // the counted operators' identities (empty on a refusal)
	VerifiedAt time.Time
	Prefix     string // "" is VerdictPrefix (a write-off); ParkedVerdictPrefix for a parked_release
	Action     string // a parked_release's action, signed as the last field; empty (and not signed) for a write-off
}

// ParkedVerdict is the zone's verdict on a parked_release: the write-off verdict's fields under ParkedVerdictPrefix, and the action.
func ParkedVerdict(org, id string, hash []byte, ok bool, operators []string, at time.Time, action string) Verdict {
	return Verdict{Org: org, ChangeID: id, ChangeHash: hash, OK: ok, Operators: operators, VerifiedAt: at, Prefix: ParkedVerdictPrefix, Action: action}
}

// Bytes is the canonical signed form. The operators are sorted here, whatever order they came in.
func (v Verdict) Bytes() []byte {
	prefix := v.Prefix
	if prefix == "" {
		prefix = VerdictPrefix
	}
	b := []byte(prefix)
	field := func(p []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	field([]byte(v.Org))
	field([]byte(v.ChangeID))
	field(v.ChangeHash)
	ok := "0"
	if v.OK {
		ok = "1"
	}
	field([]byte(ok))
	ops := slices.Clone(v.Operators)
	slices.Sort(ops)
	b = binary.BigEndian.AppendUint32(b, uint32(len(ops)))
	for _, o := range ops {
		field([]byte(o))
	}
	field([]byte(fmt.Sprint(v.VerifiedAt.Unix())))
	if prefix != VerdictPrefix { // a parked_release verdict signs its action; a write-off's bytes are as they always were
		field([]byte(v.Action))
	}
	return b
}

// Sign signs the verdict with the zone's verdict key.
func (v Verdict) Sign(key ed25519.PrivateKey) []byte { return ed25519.Sign(key, v.Bytes()) }

// VerdictKey is one public verdict key the core accepts, by its kid.
type VerdictKey struct {
	Kid string
	Key ed25519.PublicKey
}

// Fingerprint names a verdict public key: SHA256: and the first 16 bytes of its hash, in hex. A changed fingerprint for a kid means the key was swapped.
func (k VerdictKey) Fingerprint() string {
	h := sha256.Sum256(k.Key)
	return "SHA256:" + hex.EncodeToString(h[:16])
}

var kidRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ValidKid checks a verdict key id.
func ValidKid(kid string) error {
	if !kidRE.MatchString(kid) {
		return fmt.Errorf("kid %q: 1 to 64 of A-Z a-z 0-9 . _ -", kid)
	}
	return nil
}

// Errors of VerifyVerdict.
var (
	ErrVerdictMissing    = errors.New("the zone verdict has no signature")
	ErrVerdictUnknownKid = errors.New("the zone verdict is signed under a kid this core does not hold")
	ErrVerdictForged     = errors.New("the zone verdict's signature does not verify")
)

// VerifyVerdict checks the signature of v under the key named kid among keys.
func VerifyVerdict(keys []VerdictKey, kid string, sig []byte, v Verdict) error {
	if len(sig) == 0 || kid == "" {
		return ErrVerdictMissing
	}
	for _, k := range keys {
		if k.Kid == kid {
			if len(sig) != ed25519.SignatureSize || !ed25519.Verify(k.Key, v.Bytes(), sig) {
				return ErrVerdictForged
			}
			return nil
		}
	}
	return fmt.Errorf("%w (%q)", ErrVerdictUnknownKid, kid)
}

// ParseVerdictPrivateKey reads a verdict private key file's contents: the 32-byte Ed25519 seed in hex (64 characters, surrounding whitespace ignored).
func ParseVerdictPrivateKey(b []byte) (ed25519.PrivateKey, error) {
	s := string(b)
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r' || s[len(s)-1] == ' ') {
		s = s[:len(s)-1]
	}
	seed, err := hex.DecodeString(s)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("a verdict key file holds the 32-byte Ed25519 seed in hex (64 characters)")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// ParseVerdictPublicKey reads a verdict public key: 32 bytes in hex.
func ParseVerdictPublicKey(s string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("a verdict public key is 32 bytes in hex (64 characters)")
	}
	return ed25519.PublicKey(b), nil
}
