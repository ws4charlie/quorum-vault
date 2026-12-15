package shardrec

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/ws4charlie/quorum-vault/internal/partition"
)

func payloadWith(t *testing.T, dkg string) []byte {
	t.Helper()
	k, _ := crypto.GenerateKey()
	d := ShardDef{Chain: "evm-x", Use: UseWithdrawals, Index: 2, KeysetID: "ks-1", Scheme: SchemeECDSA2of3, PublicKey: hex.EncodeToString(crypto.FromECDSAPub(&k.PublicKey)),
		Address: crypto.PubkeyToAddress(k.PublicKey).Hex(), Partitions: []string{(partition.Key{Entity: "qv-us", Chain: "evm-x", Asset: "ETH", Tier: partition.TierHot, Pool: partition.PoolOmnibus, Shard: 2}).String()}, DKGChangeID: dkg}
	b, _ := json.Marshal(ShardPayload{Version: 1, Shard: d})
	return b
}

// dkg_change_id is optional for the zone's structural check (the core demands it) but, when present, a lower-case UUID.
func TestDKGChangeIDShape(t *testing.T) {
	for _, ok := range []string{"", "0a1b2c3d-0000-4000-8000-0123456789ab"} {
		if err := Validate(payloadWith(t, ok)); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"x", "0A1B2C3D-0000-4000-8000-0123456789AB", strings.Repeat("a", 36)} {
		if err := Validate(payloadWith(t, bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
