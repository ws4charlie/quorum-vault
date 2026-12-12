// Package shardrec is the payload of a shard_activation change (V14a, V14b): the shard a signed record adds to the signing zone and to the core's registry, and the check of it that needs no
// configuration. The signing zone (internal/gateway) and the core (internal/custody) both read it from here, so neither imports the other.
package shardrec

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/ws4charlie/quorum-vault/internal/partition"
)

// ChangeKind is the kind of the console's change request that carries a shard record.
const ChangeKind = "shard_activation"

const (
	maxPartitions   = 16
	SchemeECDSA2of3 = "ecdsa-2of3"
)

// The uses of a shard (the segregation of V10). The zone enforces it for the partitions a record adds (shardUseRule in decider.go): a `gate` shard signs only payments of a Gate-governed wallet and
// never a Vault withdrawal; a `withdrawals` shard is no Gate wallet's. The core's own choice of a shard (V14b) is the first line; the zone does not trust it.
const (
	UseWithdrawals = "withdrawals"
	UseGate        = "gate"
)

// ShardDef is the shard a record adds.
type ShardDef struct {
	Chain      string   `json:"chain"`
	Use        string   `json:"use"` // withdrawals | gate
	Index      int      `json:"index"`
	KeysetID   string   `json:"keyset_id"`
	Scheme     string   `json:"scheme"`     // ecdsa-2of3
	PublicKey  string   `json:"public_key"` // 65-byte uncompressed secp256k1, hex
	Address    string   `json:"address"`    // 0x, derived from the public key
	Partitions []string `json:"partitions"` // one hot partition per asset, all with shard Index
	// DKGChangeID is the dkg_authorization change whose ceremony made the keyset (V14c). The CORE binds the record to it: the change must be applied and its zone_result must carry this keyset id
	// and this public key, and one DKG result feeds one shard. The zone does not check it (it checks the keyset against the parties itself); empty is allowed here and refused by the core.
	DKGChangeID string `json:"dkg_change_id,omitempty"`
}

// ShardPayload is the payload of a shard_activation change.
type ShardPayload struct {
	Version int64    `json:"version"`
	Shard   ShardDef `json:"shard"`
}

var reUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

var reKeyset = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("data after the JSON value")
	}
	return nil
}

// Validate is the check that needs no configuration: exactly {"version","shard"}, the shape of every field, the public key a point of secp256k1, the address the one it derives,
// every partition a hot omnibus partition of the chain with the shard's index.
func Validate(payload []byte) error {
	var p ShardPayload
	if err := strictJSON(payload, &p); err != nil {
		return fmt.Errorf("payload: %v", err)
	}
	if p.Version < 1 {
		return errors.New("version is at least 1")
	}
	d := p.Shard
	switch {
	case d.Chain == "" || len(d.Chain) > 64:
		return errors.New("shard.chain is required")
	case d.Use != UseWithdrawals && d.Use != UseGate:
		return fmt.Errorf("shard.use is %s or %s", UseWithdrawals, UseGate)
	case d.Index < 1 || d.Index > 1<<20:
		return errors.New("shard.index is at least 1 (shard 0 is configuration)")
	case !reKeyset.MatchString(d.KeysetID):
		return errors.New("shard.keyset_id is 1-64 of [A-Za-z0-9._-]")
	case d.DKGChangeID != "" && !reUUID.MatchString(d.DKGChangeID):
		return errors.New("shard.dkg_change_id is the id of a dkg_authorization change (a lower-case UUID)")
	case d.Scheme != SchemeECDSA2of3:
		return fmt.Errorf("shard.scheme is %s: the only scheme of an EVM hot shard", SchemeECDSA2of3)
	}
	pub, err := hex.DecodeString(d.PublicKey)
	if err != nil || len(pub) != 65 {
		return errors.New("shard.public_key is a 65-byte uncompressed secp256k1 key in hex")
	}
	k, err := crypto.UnmarshalPubkey(pub)
	if err != nil {
		return errors.New("shard.public_key is not a point of secp256k1")
	}
	if !common.IsHexAddress(d.Address) || !strings.EqualFold(crypto.PubkeyToAddress(*k).Hex(), d.Address) {
		return errors.New("shard.address is not the address the public key derives")
	}
	if len(d.Partitions) < 1 || len(d.Partitions) > maxPartitions {
		return fmt.Errorf("shard.partitions has 1 to %d entries", maxPartitions)
	}
	seen := map[string]bool{}
	for _, id := range d.Partitions {
		pk, err := partition.Parse(id)
		if err != nil || pk.String() != id {
			return fmt.Errorf("partition %q is not a partition id", id)
		}
		if pk.Tier != partition.TierHot || pk.Pool != partition.PoolOmnibus || pk.Shard != d.Index || pk.Chain != d.Chain {
			return fmt.Errorf("partition %q is not a hot omnibus partition of chain %s with shard index %d", id, d.Chain, d.Index)
		}
		if seen[pk.Asset] {
			return fmt.Errorf("two partitions of asset %s", pk.Asset)
		}
		seen[pk.Asset] = true
	}
	return nil
}
