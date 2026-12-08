package evm

import (
	"context"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/partition"
)

// Guard (V14b fix1, P2-2): the key reference of a fee bump or a cancel for the address of a shard that is in no configuration map (a shard the core registered after a zone record) is a partition of
// that shard, not "": a replacement built with an empty PartitionID would leave a stuck transaction blocking the shard.
func TestPartitionOfAddressForARegistryShard(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	a := &Adapter{cfg: Config{NativeAsset: "ETH", HotAddresses: map[string]common.Address{}}, pool: pool}
	addr := common.HexToAddress("0x00000000000000000000000000000000000000e7")
	shard := "qv-us/evm-x/omnibus/7"
	if _, err := pool.Exec(ctx, `INSERT INTO keysets (shard_id, generation, address, state) VALUES ($1, 1, $2, 'active')`, shard, addr.Hex()); err != nil {
		t.Fatal(err)
	}
	p := a.partitionOfAddress(ctx, pool, addr)
	if p == "" {
		t.Fatal("no partition for a registry shard's address")
	}
	k, err := partition.Parse(p)
	if err != nil || string(k.ShardID()) != shard || k.Asset != "ETH" {
		t.Fatalf("partition %q: %v (shard %s)", p, err, k.ShardID())
	}
	if got := a.partitionOfAddress(ctx, pool, common.HexToAddress("0x00000000000000000000000000000000000000e8")); got != "" {
		t.Fatalf("an unknown address gave %q", got)
	}
}
