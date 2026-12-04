package idp

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

// Sealed delivery: Gate gives an X25519 public key when it starts the flow; the worker seals {client_id, client_secret} to it with a NaCl sealed box
// (golang.org/x/crypto/nacl/box SealAnonymous: an ephemeral X25519 key, XSalsa20-Poly1305; the same construction as libsodium's crypto_box_seal) and stores only the
// ciphertext. Only the holder of the private key opens it, on Gate's side (OpenSealed, or the qv-seal tool). The sealed box is chosen over HPKE because the library is
// already in go.mod and libsodium's sealed box is widely available on Gate's side in any language.

// SealedPrefix starts every sealed blob; the version is part of it so a later scheme can be told apart.
const SealedPrefix = "qv-sealed-v1:"

// PublicKeySize is the size of an X25519 public key.
const PublicKeySize = 32

// SealKey is a key pair for sealed delivery. Gate makes it (qv-seal keygen) and gives the Vault only the public half.
type SealKey struct{ Public, Private [32]byte }

// GenerateSealKey makes a key pair.
func GenerateSealKey() (SealKey, error) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return SealKey{}, err
	}
	return SealKey{Public: *pub, Private: *priv}, nil
}

// ParsePublicKey reads a public key written in base64 (standard or URL alphabet, with or without padding).
func ParsePublicKey(s string) ([32]byte, error) {
	var out [32]byte
	s = strings.TrimSpace(s)
	var b []byte
	var err error
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err = enc.DecodeString(s); err == nil {
			break
		}
	}
	if err != nil || len(b) != PublicKeySize {
		return out, fmt.Errorf("%w: the sealing key must be %d bytes of base64 (an X25519 public key)", ErrInvalid, PublicKeySize)
	}
	copy(out[:], b)
	var zero [32]byte
	if out == zero {
		return out, fmt.Errorf("%w: the sealing key is all zero", ErrInvalid)
	}
	// a low-order point (a small subgroup element) makes every shared secret the same few values, so the ciphertext would be open to anyone: the X25519 of a throwaway
	// scalar with it must not fail or be all zero
	var scalar [32]byte
	if _, err := rand.Read(scalar[:]); err != nil {
		return out, err
	}
	if sh, err := curve25519.X25519(scalar[:], out[:]); err != nil || [32]byte(sh) == zero {
		return out, fmt.Errorf("%w: the sealing key is a low-order point, not a public key", ErrInvalid)
	}
	return out, nil
}

type sealedPayload struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// Seal encrypts the client's id and secret to the public key and returns the blob (SealedPrefix + base64). Two calls give two different blobs.
func Seal(pub [32]byte, clientID string, s Secret) (string, error) {
	pt, err := json.Marshal(sealedPayload{ClientID: clientID, ClientSecret: s.Reveal()})
	if err != nil {
		return "", err
	}
	ct, err := box.SealAnonymous(nil, pt, &pub, rand.Reader)
	if err != nil {
		return "", errors.New("idp: sealing failed")
	}
	return SealedPrefix + base64.StdEncoding.EncodeToString(ct), nil
}

// OpenSealed decrypts a blob made by Seal with the key pair. A blob for another key, a damaged blob and one of another version all fail with the same error.
func OpenSealed(k SealKey, blob string) (clientID string, secret Secret, err error) {
	bad := errors.New("idp: the sealed blob cannot be opened with this key")
	raw, ok := strings.CutPrefix(strings.TrimSpace(blob), SealedPrefix)
	if !ok {
		return "", Secret{}, bad
	}
	ct, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return "", Secret{}, bad
	}
	pt, ok := box.OpenAnonymous(nil, ct, &k.Public, &k.Private)
	if !ok {
		return "", Secret{}, bad
	}
	var p sealedPayload
	if json.Unmarshal(pt, &p) != nil || p.ClientID == "" || p.ClientSecret == "" {
		return "", Secret{}, bad
	}
	return p.ClientID, NewSecret(p.ClientSecret), nil
}
