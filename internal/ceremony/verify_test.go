package ceremony

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/ethereum/go-ethereum/crypto"
)

func goodResult(t *testing.T) Result {
	t.Helper()
	k, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := hex.EncodeToString(crypto.CompressPubkey(&k.PublicKey))
	return Result{KeysetID: "ks-a", PublicKey: pub, Generation: 1, Scheme: "ecdsa-2of3", Addresses: AddressesOf("ecdsa-2of3", pub),
		Health: &KeysetHealth{PublicKey: pub, Generation: 1, Resolved: true, Scheme: "ecdsa-2of3"}}
}

// Guard (verify_key): a result is used only when its addresses are the ones its public key derives and party A reports the same public key. A forged address, a swapped
// public key, a missing or unready report each fail. Each case is a mutation of a good result; the good one passes (so the checks are not vacuous).
func TestVerifyResultRefusesForgeries(t *testing.T) {
	if err := VerifyResult(goodResult(t)); err != nil {
		t.Fatalf("a good result: %v", err)
	}
	other, _ := crypto.GenerateKey()
	otherPub := hex.EncodeToString(crypto.CompressPubkey(&other.PublicKey))
	for name, mutate := range map[string]func(r *Result){
		"a forged EVM address":                   func(r *Result) { r.Addresses = map[string]string{"evm": crypto.PubkeyToAddress(other.PublicKey).Hex()} },
		"an extra address":                       func(r *Result) { r.Addresses["solana"] = "x" },
		"no address":                             func(r *Result) { r.Addresses = nil },
		"the public key swapped, addresses kept": func(r *Result) { r.PublicKey = otherPub },
		"party A reports another key":            func(r *Result) { r.Health.PublicKey = otherPub },
		"party A's report missing":               func(r *Result) { r.Health = nil },
		"party A says not resolved":              func(r *Result) { r.Health.Resolved = false },
		"party A says generation 0":              func(r *Result) { r.Health.Generation = 0 },
		"a public key that is not hex":           func(r *Result) { r.PublicKey = "zz" },
		"an unknown scheme":                      func(r *Result) { r.Scheme = "rsa" },
		"the key and the address both swapped":   func(r *Result) { r.PublicKey, r.Addresses = otherPub, AddressesOf("ecdsa-2of3", otherPub) }, // party A still reports the first key
	} {
		r := goodResult(t)
		mutate(&r)
		if err := VerifyResult(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// the same key in the other encoding (uncompressed at party A) is the same key
	r := goodResult(t)
	pub, _ := hex.DecodeString(r.PublicKey)
	k, _ := crypto.DecompressPubkey(pub)
	r.Health.PublicKey = hex.EncodeToString(crypto.FromECDSAPub(k))
	if err := VerifyResult(r); err != nil {
		t.Errorf("the uncompressed encoding of the same key: %v", err)
	}
	// Ed25519 (Solana)
	ep, _, _ := ed25519.GenerateKey(nil)
	e := Result{KeysetID: "ks-e", PublicKey: hex.EncodeToString(ep), Generation: 1, Scheme: "ed25519-2of3", Addresses: map[string]string{"solana": base58.Encode(ep)},
		Health: &KeysetHealth{PublicKey: hex.EncodeToString(ep), Generation: 1, Resolved: true}}
	if err := VerifyResult(e); err != nil {
		t.Fatalf("ed25519: %v", err)
	}
	e.Addresses["solana"] = strings.Repeat("1", 32)
	if err := VerifyResult(e); err == nil {
		t.Error("a forged Solana address was accepted")
	}
}
