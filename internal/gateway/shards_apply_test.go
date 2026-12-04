package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	pb "github.com/ws4charlie/quorum-vault/mpc-party/api/mpcparty/v1"
)

// Guard (zone): a record whose key address is already a hot address of the config is refused at every checker (a record cannot put a second partition over a config key).
func TestShardRecordOverAConfigAddressIsRefused(t *testing.T) {
	r := newShardRig(t)
	k := newShardKey(t)
	r.cfg.Chains[testChain].EVM.HotAddresses[shardPart("USDT", 8)] = common.HexToAddress(k.addr)
	env := r.rec(1, r.def(k, 1), envOpt{})
	gw, cos := r.both(env)
	if !errors.Is(gw, ErrShardRefused) || !errors.Is(cos, ErrShardRefused) {
		t.Fatalf("gateway %v, cosigner %v", gw, cos)
	}
}

// Guard (zone): the keyset check against a party's Health: listed, resolved, the same scheme, the same key. Anything else is a mismatch (an unresolved keyset is only "not yet").
func TestKeysetInHealth(t *testing.T) {
	k := newShardKey(t)
	comp := crypto.CompressPubkey(&k.priv.PublicKey)
	h := func(ks ...*pb.KeysetStatus) *pb.HealthResponse { return &pb.HealthResponse{Keysets: ks} }
	mk := func(key []byte, sch pb.Scheme, res bool) *pb.KeysetStatus {
		return &pb.KeysetStatus{KeysetId: "ks-1", Scheme: sch, Resolved: res, PublicKey: key}
	}
	good := mk(comp, pb.Scheme_SCHEME_ECDSA_2OF3, true)
	if err := keysetInHealth(h(good), "ks-1", k.pub); err != nil {
		t.Fatal(err)
	}
	other := newShardKey(t)
	wrongKey := mk(crypto.CompressPubkey(&other.priv.PublicKey), pb.Scheme_SCHEME_ECDSA_2OF3, true)
	wrongScheme := mk(comp, pb.Scheme_SCHEME_UNSPECIFIED, true)
	unresolved := mk(comp, pb.Scheme_SCHEME_ECDSA_2OF3, false)
	for name, c := range map[string]struct {
		h   *pb.HealthResponse
		id  string
		pub string
	}{
		"another key":      {h(wrongKey), "ks-1", k.pub},
		"another scheme":   {h(wrongScheme), "ks-1", k.pub},
		"record key bad":   {h(good), "ks-1", "zz"},
		"record not point": {h(good), "ks-1", "04" + "00"},
	} {
		if err := keysetInHealth(c.h, c.id, c.pub); !errors.Is(err, ErrShardKeysetMismatch) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]struct {
		h  *pb.HealthResponse
		id string
	}{"unresolved": {h(unresolved), "ks-1"}, "not listed yet": {h(), "ks-1"}, "another keyset only": {h(good), "ks-2"}} {
		if err := keysetInHealth(c.h, c.id, k.pub); err == nil || errors.Is(err, ErrShardKeysetMismatch) {
			t.Errorf("%s must wait (a plain error), got %v", name, err)
		}
	}
}

// Guard (zone): the apply topic. A good record is applied and the hook runs; the same message again is done (replay); a record ahead waits (not done, not dropped); a record that does not
// verify is audited and done (not retried forever).
func TestConsumeApplyShardRecords(t *testing.T) {
	r := newShardRig(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	hooked := 0
	hook := WithShardsApplied(func(context.Context) { hooked++ })
	raw := func(e GateEnvelope) []byte { b, _ := json.Marshal(e); return b }
	k1, k2 := newShardKey(t), newShardKey(t)
	rec1, rec2 := r.rec(1, r.def(k1, 1), envOpt{}), r.rec(2, r.def(k2, 2), envOpt{})

	if ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner", raw(rec2), r.clock(), log, hook) {
		t.Fatal("a record ahead was dropped")
	}
	if hooked != 0 {
		t.Fatal("the hook ran for a record that was not applied")
	}
	if !ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner", raw(rec1), r.clock(), log, hook) || hooked != 1 {
		t.Fatalf("a good record: hooked %d", hooked)
	}
	if !ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner", raw(rec1), r.clock(), log, hook) {
		t.Fatal("a replay is not done")
	}
	if !ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner", raw(rec2), r.clock(), log, hook) {
		t.Fatal("the next record after the gap was filled")
	}
	if v, _ := r.cosGuard.ShardVersion(ctx, r.cfg); v != 2 {
		t.Fatalf("version %d", v)
	}
	// a record that does not verify (the operators dropped): done, nothing stored
	bad := r.rec(3, r.def(newShardKey(t), 3), envOpt{})
	bad.Approvals = nil
	if !ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner", raw(bad), r.clock(), log, hook) {
		t.Fatal("a refused record is retried forever")
	}
	if v, _ := r.cosGuard.ShardVersion(ctx, r.cfg); v != 2 {
		t.Fatalf("a refused record was stored: %d", v)
	}
}

// Guard (zone): a cosigner's config has no signer entries (production: the zone's rules and trust roots, not the parties). A record still applies there and adds the hot address; the
// gateway's config without a template for the asset still waits instead.
func TestShardRecordAtACosignerWithNoSigners(t *testing.T) {
	r := newShardRig(t)
	k := newShardKey(t)
	cos := *r.cfg
	cos.Signers = nil
	env := r.rec(1, r.def(k, 1), envOpt{})
	ctx := context.Background()
	if err := r.cosGuard.ApplyForwardedShardEnvelope(ctx, &cos, env, r.clock(), "cosigner"); err != nil {
		t.Fatal(err)
	}
	eff, _, err := r.cosGuard.EffectiveShards(ctx, &cos)
	if err != nil {
		t.Fatal(err)
	}
	if got := eff.Chains[testChain].EVM.HotAddresses[shardPart("ETH", 1)]; got != common.HexToAddress(k.addr) {
		t.Errorf("the hot address of the record at a cosigner: %s", got)
	}
	if len(eff.Signers) != 0 {
		t.Errorf("a cosigner gained signers: %d", len(eff.Signers))
	}
	if _, has := cos.Chains[testChain].EVM.HotAddresses[shardPart("ETH", 1)]; has {
		t.Error("the base config was changed")
	}
}
