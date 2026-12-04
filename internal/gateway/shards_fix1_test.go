package gateway

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// Guard (zone, fix1 P2-1): a record never takes an index the config holds for ANY asset. ETH …/1 is in the config; a record that adds USDT …/1 with another key is refused, at the gateway and at
// a cosigner, and nothing is stored (it would have given one shard two keys).
func TestShardRecordCannotReuseAConfigIndexForAnotherAsset(t *testing.T) {
	r := newShardRig(t)
	k := newShardKey(t)
	d := r.def(k, 1, "USDT")
	d.Index = 1
	d.Partitions = []string{"qv-us/" + testChain + "/USDT/hot/omnibus/1"} // the config's ETH shard 1 is testColdPartition: the index is held
	gw, cos := r.both(r.rec(1, d, envOpt{}))
	if !errors.Is(gw, ErrShardRefused) || !errors.Is(cos, ErrShardRefused) {
		t.Fatalf("gateway %v, cosigner %v", gw, cos)
	}
	if v, _ := r.guard.ShardVersion(context.Background(), r.cfg); v != 0 {
		t.Fatalf("stored: %d", v)
	}
}

// Guard (zone, fix1 P2-2): an address the config names for another role is refused (a cold address, the deposit factory, the sweep destination), and nothing is stored, so one bad record can never
// make the effective configuration unbuildable and wedge every reload.
func TestShardRecordAddressOfAnotherRoleIsRefused(t *testing.T) {
	for name, set := range map[string]func(r *shardRig, a common.Address){
		"a cold address":        func(r *shardRig, a common.Address) { r.cfg.Chains[testChain].EVM.ColdAddresses["omnibus/token"] = a },
		"the factory":           func(r *shardRig, a common.Address) { r.cfg.Chains[testChain].EVM.Factory = a },
		"the sweep destination": func(r *shardRig, a common.Address) { r.cfg.Chains[testChain].EVM.SweepDestination = a },
	} {
		r := newShardRig(t)
		k := newShardKey(t)
		set(r, common.HexToAddress(k.addr))
		gw, cos := r.both(r.rec(1, r.def(k, 1), envOpt{}))
		if !errors.Is(gw, ErrShardRefused) || !errors.Is(cos, ErrShardRefused) {
			t.Errorf("%s: gateway %v, cosigner %v", name, gw, cos)
		}
		if v, _ := r.guard.ShardVersion(context.Background(), r.cfg); v != 0 {
			t.Errorf("%s: stored (version %d)", name, v)
		}
		// the zone is not wedged: a fine record still applies
		if gw, cos := r.both(r.rec(1, r.def(newShardKey(t), 2), envOpt{})); gw != nil || cos != nil {
			t.Errorf("%s: a good record after the refused one: %v %v", name, gw, cos)
		}
	}
}

// Guard (zone, fix1 P2-6): one keyset, one role. A keyset id a config signer holds, or one an earlier record holds, is refused; so is a public key an earlier record holds.
func TestShardRecordKeysetHasOneRole(t *testing.T) {
	r := newShardRig(t)
	if gw, cos := r.both(r.rec(1, r.def(newShardKey(t), 1), envOpt{})); gw != nil || cos != nil {
		t.Fatal(gw, cos)
	}
	reuse := r.def(newShardKey(t), 2)
	reuse.KeysetID = "ks-1" // an earlier record's keyset id
	cfgReuse := r.def(newShardKey(t), 3)
	cfgReuse.KeysetID = "hot-0" // a config signer's keyset id (the template's)
	for name, d := range map[string]ShardDef{"a keyset id of an earlier record": reuse, "a keyset id of a config signer": cfgReuse} {
		gw, cos := r.both(r.rec(2, d, envOpt{}))
		if !errors.Is(gw, ErrShardRefused) || !errors.Is(cos, ErrShardRefused) {
			t.Errorf("%s: gateway %v, cosigner %v", name, gw, cos)
		}
	}
}

// Guard (zone, fix1 P2-5): a record applies within its approval window at EVERY checker. A cosigner that gets it after the window refuses it (and the consumer records the refusal and is done with it);
// a replay of a record the gateway refused for the window does not split the zone. Inside the window it is taken, and the same message again is a replay, not an error.
func TestShardRecordWindowBindsEveryChecker(t *testing.T) {
	r := newShardRig(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	k := newShardKey(t)
	env := r.rec(1, r.def(k, 1), envOpt{})
	late := r.clock().Add(48 * time.Hour) // the envelope's window is 24 h
	if err := r.cosGuard.ApplyForwardedShardEnvelope(ctx, r.cfg, env, late, "cosigner"); !errors.Is(err, ErrShardRefused) {
		t.Fatalf("a cosigner after the window: %v", err)
	}
	if !ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner", mustJSON(env), late, log) {
		t.Fatal("a refused record is not done with")
	}
	if v, _ := r.cosGuard.ShardVersion(ctx, r.cfg); v != 0 {
		t.Fatalf("a late record was stored at a cosigner: %d", v)
	}
	if err := r.cosGuard.ApplyForwardedShardEnvelope(ctx, r.cfg, env, r.clock(), "cosigner"); err != nil {
		t.Fatalf("a cosigner inside the window: %v", err)
	}
	if err := r.cosGuard.ApplyForwardedShardEnvelope(ctx, r.cfg, env, late, "cosigner"); err != nil {
		t.Fatalf("the same record again, after the window, is already held: %v", err)
	}
}

// Guard (zone, fix1 P2-3 and P2-4): the status reports what the RUNNING checker enforces (version and the hash of the newest record), not what is stored. The record is stored; the reported version stays
// behind until the reload took it, and it carries the record's hash.
func TestZoneStatusReportsTheLiveShardVersionAndHash(t *testing.T) {
	r := newShardRig(t)
	ctx := context.Background()
	r.guard.SetLiveShards(r.gw.LiveShards)
	server, client := newTestCert(t, "party-a"), newTestCert(t, "gateway")
	r.pointAt(startParty(t, server, client.pin).addr, client, server)
	k := newShardKey(t)
	env := r.rec(1, r.def(k, 1), envOpt{})
	if err := r.guard.ApplyShardEnvelope(ctx, r.cfg, env, r.clock(), "gateway", nil); err != nil {
		t.Fatal(err)
	}
	st := r.guard.ZoneStatus(ctx, r.cfg, "gateway", r.clock())
	if st.ShardVersion == nil || *st.ShardVersion != 0 || st.ShardHash != "" {
		t.Fatalf("stored but not live: reported %v %q", st.ShardVersion, st.ShardHash)
	}
	partyAddr := startParty(t, server, client.pin).addr
	r.pointAt(partyAddr, client, server)
	broken := client
	broken.certFile, broken.keyFile = "/nonexistent.crt", "/nonexistent.key"
	r.pointAt(partyAddr, broken, server) // a reload that cannot open the signers
	r.gw.viewMu.Lock()
	for _, cc := range r.cfg.Chains {
		for id := range cc.EVM.HotAddresses {
			if r.gw.signers[id] == nil {
				r.gw.signers[id] = r.signer
			}
		}
	}
	r.gw.viewMu.Unlock()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := r.gw.ReloadShards(ctx, r.cfg, nil, log); err == nil {
		t.Fatal("a reload that could not open the signers succeeded")
	}
	if st = r.guard.ZoneStatus(ctx, r.cfg, "gateway", r.clock()); st.ShardVersion == nil || *st.ShardVersion != 0 {
		t.Fatalf("a failed reload: the status says version %v while the checker still enforces 0", st.ShardVersion)
	}
	r.pointAt(partyAddr, client, server)
	if err := r.gw.ReloadShards(ctx, r.cfg, nil, log); err != nil {
		t.Fatal(err)
	}
	st = r.guard.ZoneStatus(ctx, r.cfg, "gateway", r.clock())
	_, head := mustSet(t, r).ShardHead()
	if st.ShardVersion == nil || *st.ShardVersion != 1 || st.ShardHash == "" || st.ShardHash != head {
		t.Fatalf("live: reported %v %q, want 1 %q", st.ShardVersion, st.ShardHash, head)
	}
	r.gw.CloseShardSigners()
}

func mustSet(t *testing.T, r *shardRig) *ShardSet {
	t.Helper()
	_, set, err := r.guard.EffectiveShards(context.Background(), r.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// Guard (zone, fix1 P3): a `gate` shard signs only payments of a Gate-governed wallet (a Vault withdrawal from it is refused whatever approvers signed), and a `withdrawals` shard is no Gate wallet's.
func TestShardUseRule(t *testing.T) {
	cfg := &Config{ShardUse: map[string]string{"g": ShardUseGate, "w": ShardUseWithdrawals}}
	wd := func(p string) signjob.Intent { return signjob.Intent{Kind: "withdrawal", PartitionID: p} }
	gov, free := &PaymentScope{WalletID: "wallet-1"}, &PaymentScope{}
	for name, c := range map[string]struct {
		i    signjob.Intent
		s    *PaymentScope
		want bool // refused
	}{
		"a Vault withdrawal from a gate shard":        {wd("g"), free, true},
		"a Gate wallet's payment from a gate shard":   {wd("g"), gov, false},
		"a Vault withdrawal from a withdrawals shard": {wd("w"), free, false},
		"a Gate wallet's payment from a withdrawals":  {wd("w"), gov, true},
		"a config partition (no record)":              {wd("c"), free, false},
		"a sweep of a gate shard is not a payment":    {signjob.Intent{Kind: "sweep", PartitionID: "g"}, free, false},
	} {
		if err := shardUseRule(cfg, c.i, c.s); (err != nil) != c.want {
			t.Errorf("%s: refused=%v (%v), want %v", name, err != nil, err, c.want)
		}
	}
	if err := shardUseRule(nil, wd("g"), free); err != nil {
		t.Errorf("no config: %v", err)
	}
}

// Guard (zone, fix1 P3): the effective configuration carries each record's use, so the decider of the reloaded view enforces it.
func TestWithShardsCarriesTheUse(t *testing.T) {
	r := newShardRig(t)
	d := r.def(newShardKey(t), 1)
	d.Use = ShardUseGate
	if gw, cos := r.both(r.rec(1, d, envOpt{})); gw != nil || cos != nil {
		t.Fatal(gw, cos)
	}
	eff, _, err := r.guard.EffectiveShards(context.Background(), r.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if eff.ShardUse[shardPart("ETH", 1)] != ShardUseGate || eff.ShardUse[shardPart("USDT", 1)] != ShardUseGate {
		t.Errorf("use: %v", eff.ShardUse)
	}
	if r.cfg.ShardUse != nil {
		t.Error("the base configuration was changed")
	}
}
