package custody

import (
	"context"
	"strings"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/shardrec"
)

// newRegSvcOn is a second core (another chain, same org) on the database of s: EVM cores of several chains share one database and one zone chain of versions.
func newRegSvcOn(t *testing.T, s *Service, chainName string) *Service {
	t.Helper()
	cfg, err := rebalFile(func(f *File) { f.Chain.Name = chainName }).Build()
	if err != nil {
		t.Fatal(err)
	}
	b := New(s.Pool, cfg, s.Chain, s.Reader)
	b.ChangeCfg = s.ChangeCfg
	if err := b.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	return b
}

// Guard (V14b fix1, P1): versions form one zone chain shared by every chain's cores; a change of another chain is not this core's candidate, so it neither blocks nor is registered by it.
func TestAnotherChainsChangeDoesNotBlockThisChain(t *testing.T) {
	ctx := context.Background()
	a, _ := newRegSvc(t)
	b := newRegSvcOn(t, a, "chain-b")
	ka, kb := newRegKey(t), newRegKey(t)
	_, h1 := a.proposeShard(t, 1, b.shardDef(t, kb, 2, shardrec.UseWithdrawals)) // v1: chain B's
	_, h2 := a.proposeShard(t, 2, a.shardDef(t, ka, 2, shardrec.UseWithdrawals)) // v2: chain A's
	c := chainHashOf(h1, h2)
	for _, n := range []string{"gateway", "cosigner-b", "cosigner-c"} {
		a.report(t, n, 2, c)
	}
	rep, err := a.RegisterShards(ctx, quietLog())
	if err != nil || len(rep.Registered) != 1 || rep.Waiting != "" {
		t.Fatalf("core A: %+v %v", rep, err)
	}
	rep, err = b.RegisterShards(ctx, quietLog())
	if err != nil || len(rep.Registered) != 1 || rep.Waiting != "" {
		t.Fatalf("core B: %+v %v", rep, err)
	}
	var n int
	if err := a.Pool.QueryRow(ctx, `SELECT count(*) FROM shards WHERE (chain = $1 AND lower(address) = lower($2)) OR (chain = 'chain-b' AND lower(address) = lower($3))`, a.Cfg.Chain, ka.addr, kb.addr).Scan(&n); err != nil || n != 2 {
		t.Fatalf("each chain's shard under its own chain: %d %v", n, err)
	}
}

// Guard (V14b fix1, P1 + P2-1): a record the core refuses is skipped, not waited behind; a record that covers only some of the chain's assets is refused, because the core makes the partitions and
// accounts of every asset and would pick the shard for an asset the zone does not cover.
func TestPartialPartitionSetIsRefusedAndSkipped(t *testing.T) {
	ctx := context.Background()
	s, _ := newRegSvc(t)
	kp, kg := newRegKey(t), newRegKey(t)
	partial := s.shardDef(t, kp, 2, shardrec.UseWithdrawals)
	partial.Partitions = partial.Partitions[:1]
	_, h1 := s.proposeShard(t, 1, partial)
	_, h2 := s.proposeShard(t, 2, s.shardDef(t, kg, 2, shardrec.UseWithdrawals))
	c := chainHashOf(h1, h2)
	for _, n := range []string{"gateway", "cosigner-b", "cosigner-c"} {
		s.report(t, n, 2, c)
	}
	rep, err := s.RegisterShards(ctx, quietLog())
	if err != nil || len(rep.Registered) != 1 || !strings.Contains(rep.Waiting, "partitions") {
		t.Fatalf("%+v %v", rep, err)
	}
	var n int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM shards WHERE lower(address) = lower($1)`, kp.addr).Scan(&n); err != nil || n != 0 {
		t.Fatalf("the partial record has a row: %d %v", n, err)
	}
}

// Guard (V14b fix1, P2-3): the next index the Gate onboarding proposes is past the registry's shards.
func TestOnboardingIndexCountsTheRegistry(t *testing.T) {
	ctx := context.Background()
	s, _ := newRegSvc(t)
	before := s.HotShardCount()
	k := newRegKey(t)
	_, h := s.proposeShard(t, 1, s.shardDef(t, k, before, shardrec.UseWithdrawals))
	for _, n := range []string{"gateway", "cosigner-b", "cosigner-c"} {
		s.report(t, n, 1, chainHashOf(h))
	}
	if rep, err := s.RegisterShards(ctx, quietLog()); err != nil || len(rep.Registered) != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
	if got := s.HotShardCount(); got != before+1 {
		t.Fatalf("HotShardCount %d, want %d", got, before+1)
	}
	if i, ok := s.HotShardIndexOf(k.addr); !ok || i != before {
		t.Fatalf("HotShardIndexOf the registry shard: %d %v", i, ok)
	}
}
