package ceremony

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"
)

// VerifyResult is what a business-side reader of a ceremony result does before it uses the public key or an address (V13b, verify_key): it never takes the runner's `addresses` on
// trust, it re-derives them from the public key; and it compares the public key with party A's own report of the keyset (Health), which the runner copied into the result.
// An error says what disagrees. A result without party A's report is refused: the key could not be cross-checked.
func VerifyResult(r Result) error {
	pub, err := hex.DecodeString(r.PublicKey)
	if err != nil || len(pub) == 0 {
		return fmt.Errorf("the public key is not hex")
	}
	want := AddressesOf(r.Scheme, r.PublicKey)
	if len(want) == 0 {
		return fmt.Errorf("no address can be derived from the public key for scheme %q", r.Scheme)
	}
	if len(r.Addresses) != len(want) {
		return fmt.Errorf("the addresses the runner gave (%d) are not the ones the public key has (%d)", len(r.Addresses), len(want))
	}
	for fam, a := range want {
		if got := r.Addresses[fam]; !sameAddress(fam, got, a) {
			return fmt.Errorf("the %s address %q is not the one the public key derives (%s)", fam, got, a)
		}
	}
	h := r.Health
	if h == nil {
		return fmt.Errorf("party A's report of the keyset is missing: the public key cannot be cross-checked")
	}
	if !h.Resolved || h.Generation < 1 {
		return fmt.Errorf("party A reports the keyset as not ready (resolved %v, generation %d)", h.Resolved, h.Generation)
	}
	hp, err := hex.DecodeString(h.PublicKey)
	if err != nil || !samePublicKey(r.Scheme, pub, hp) {
		return fmt.Errorf("party A reports another public key for the keyset than the result carries")
	}
	return nil
}

func sameAddress(family, a, b string) bool {
	if family == "evm" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// samePublicKey compares two encodings of one key: secp256k1 compressed (33 bytes) or not (65), Ed25519 raw (32).
func samePublicKey(scheme string, a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	if scheme != "ecdsa-2of3" {
		return false
	}
	norm := func(k []byte) []byte {
		if len(k) == 65 {
			if p, err := crypto.UnmarshalPubkey(k); err == nil {
				return crypto.CompressPubkey(p)
			}
		}
		return k
	}
	return bytes.Equal(norm(a), norm(b))
}
