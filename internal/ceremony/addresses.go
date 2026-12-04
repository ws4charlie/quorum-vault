package ceremony

import (
	"encoding/hex"

	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/ethereum/go-ethereum/crypto"
)

// AddressesOf derives the addresses of a DKG's public key (hex) for the scheme: an EVM address for ecdsa-2of3 (the key is a secp256k1 point, compressed or not), the base58 key for
// ed25519-2of3 (a Solana address). An HD keyset has no single address (addresses derive per path), and an unreadable key gives none.
func AddressesOf(scheme, pubHex string) map[string]string {
	pub, err := hex.DecodeString(pubHex)
	if err != nil {
		return nil
	}
	switch scheme {
	case "ecdsa-2of3":
		k, err := crypto.DecompressPubkey(pub)
		if len(pub) == 65 {
			k, err = crypto.UnmarshalPubkey(pub)
		}
		if err != nil || k == nil {
			return nil
		}
		return map[string]string{"evm": crypto.PubkeyToAddress(*k).Hex()}
	case "ed25519-2of3":
		if len(pub) != 32 {
			return nil
		}
		return map[string]string{"solana": base58.Encode(pub)}
	}
	return nil
}
