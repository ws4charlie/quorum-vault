package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/ws4charlie/quorum-vault/internal/partition"
	"github.com/ws4charlie/quorum-vault/internal/webauthn/webauthntest"
)

// enrolOrChange applies a signed approver-log change (two Ed25519 operators) to guard g.
func (r *shardRig) approverChange(g *Guard, action, name string, ap *ApproverFile, seq int64) error {
	r.t.Helper()
	base := ApproverChange{Action: action, Name: name, Approver: ap, Seq: seq, SignedAt: r.clock().Unix()}
	c, err := MergeApproverChanges(SignApproverChange(r.edPriv, "op-ed", base), SignApproverChange(r.ed2, "op-ed2", base))
	if err != nil {
		r.t.Fatal(err)
	}
	return g.ApplyApproverChange(context.Background(), r.cfg, c, r.clock(), "gateway")
}

func (r *shardRig) version(g *Guard) int64 {
	r.t.Helper()
	v, err := g.ShardVersion(context.Background(), r.cfg)
	if err != nil {
		r.t.Fatal(err)
	}
	return v
}

// recWith is a record signed by the two operators and exactly the approvers named.
func (r *shardRig) recWith(version int64, d ShardDef, approvers ...string) GateEnvelope {
	env := r.recEnv(version, d, envOpt{})
	aps := []EnvelopeApproval{r.edApproval(env), r.pkApproval(env, r.pk, "alice", webauthntest.Options{})}
	for _, a := range approvers {
		if priv, ok := r.apKeys[a]; ok {
			h := sha256.Sum256(env.Canonical)
			aps = append(aps, EnvelopeApproval{Actor: a, Signature: ed25519.Sign(priv, h[:])})
		} else {
			h := sha256.Sum256(env.Canonical)
			aps = append(aps, EnvelopeApproval{Actor: a, Signature: ed25519.Sign(r.harness.keys[a], h[:])})
		}
	}
	return r.signed(env, aps...)
}

// Guard (zone, fix2 P2-a): a stored record is judged by the rule that held when it was applied. Disabling an approver, revoking one, or raising a tier afterwards does not make a live shard vanish
// at the next read; a NEW record after the change needs the rule in force now.
func TestShardSurvivesApproverAndTierChanges(t *testing.T) {
	ctx := context.Background()
	r := newShardRig(t)
	if gw, cos := r.both(r.recWith(1, r.def(newShardKey(t), 1), "ap1", "ap2")); gw != nil || cos != nil {
		t.Fatal(gw, cos)
	}
	// disabling ap1, then revoking ap2, in the signed approver log (at both checkers)
	for _, g := range []*Guard{r.guard, r.cosGuard} {
		if err := r.approverChange(g, ActionDisable, "ap1", nil, 1); err != nil {
			t.Fatal(err)
		}
		if err := r.approverChange(g, ActionRevoke, "ap2", nil, 2); err != nil {
			t.Fatal(err)
		}
		if v := r.version(g); v != 1 {
			t.Fatalf("an approver disabled or revoked made a live shard vanish: version %d", v)
		}
		if eff, _, err := g.EffectiveShards(ctx, r.cfg); err != nil || eff.Chains[testChain].EVM.HotAddresses[shardPart("ETH", 1)] == (common.Address{}) {
			t.Fatalf("the shard is not in the effective configuration: %v", err)
		}
	}
	// a new record needs the approvers enabled NOW: ap1 (disabled) and ap2 (revoked) do not count; "auto" and "bob" (harness approvers) do
	d2 := r.def(newShardKey(t), 2)
	if err := r.guard.ApplyShardEnvelope(ctx, r.cfg, r.recWith(2, d2, "ap1", "ap2"), r.clock(), "gateway", nil); !errors.Is(err, ErrShardRefused) {
		t.Fatalf("a new record signed by a disabled and a revoked approver: %v", err)
	}
	if err := r.guard.ApplyShardEnvelope(ctx, r.cfg, r.recWith(2, d2, "auto", "bob"), r.clock(), "gateway", nil); err != nil {
		t.Fatalf("a new record signed by the approvers enabled now: %v", err)
	}
	// raising a tier afterwards: the earlier records stay, a new one needs the new quorum
	for _, a := range []string{"ETH", "USDT"} {
		p := r.cfg.Chains[testChain].Assets[a]
		p.Tiers = []Tier{{Min: big.NewInt(0), Approvals: 3}}
		r.cfg.Chains[testChain].Assets[a] = p
	}
	if v := r.version(r.guard); v != 2 {
		t.Fatalf("raising a tier made live shards vanish: version %d", v)
	}
	d3 := r.def(newShardKey(t), 3)
	if err := r.guard.ApplyShardEnvelope(ctx, r.cfg, r.recWith(3, d3, "auto", "bob"), r.clock(), "gateway", nil); !errors.Is(err, ErrShardRefused) {
		t.Fatalf("a new record with two approvers under a quorum of three: %v", err)
	}
	if err := r.guard.ApplyShardEnvelope(ctx, r.cfg, r.recWith(3, d3, "auto", "bob", "carol"), r.clock(), "gateway", nil); err != nil {
		t.Fatalf("three approvers under the quorum of three (carol is an operator elsewhere, but did not sign as one here): %v", err)
	}
}

// Guard (zone, fix2 P2-b): a forwarded record falls short of the quorum only because an approver it names is not in THIS cosigner's approver log yet: the cosigner waits (ErrShardApproversLagging,
// the consumer is not done with the message) and applies it once the enrolment arrives. An approver revoked at the cosigner between the gateway's apply and its own still counts.
func TestCosignerWaitsForALaggingApproverLog(t *testing.T) {
	ctx := context.Background()
	r := newShardRig(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	// ap3 is enrolled in the gateway's log only
	pub, priv := newEd(t)
	r.apKeys["ap3"] = priv
	enrol := &ApproverFile{PublicKey: hex.EncodeToString(pub), Enabled: true}
	if err := r.approverChange(r.guard, ActionEnrol, "ap3", enrol, 1); err != nil {
		t.Fatal(err)
	}
	env := r.recWith(1, r.def(newShardKey(t), 1), "ap1", "ap3")
	if err := r.guard.ApplyShardEnvelope(ctx, r.cfg, env, r.clock(), "gateway", nil); err != nil {
		t.Fatalf("the gateway, which holds the enrolment: %v", err)
	}
	err := r.cosGuard.ApplyForwardedShardEnvelope(ctx, r.cfg, env, r.clock(), "cosigner")
	if !errors.Is(err, ErrShardApproversLagging) || errors.Is(err, ErrShardRefused) {
		t.Fatalf("a cosigner whose approver log lags must wait, not refuse: %v", err)
	}
	if ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner", mustJSON(env), r.clock(), log) {
		t.Fatal("the consumer is done with a record it is only waiting for")
	}
	if v := r.version(r.cosGuard); v != 0 {
		t.Fatalf("stored while waiting: %d", v)
	}
	if err := r.approverChange(r.cosGuard, ActionEnrol, "ap3", enrol, 1); err != nil {
		t.Fatal(err)
	}
	if !ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner", mustJSON(env), r.clock(), log) || r.version(r.cosGuard) != 1 {
		t.Fatalf("the record is not applied once the enrolment arrived: version %d", r.version(r.cosGuard))
	}
	// revoked at the cosigner between the gateway's apply and its own: the forwarded record still counts the approver
	env2 := r.recWith(2, r.def(newShardKey(t), 2), "ap1", "ap2")
	if err := r.guard.ApplyShardEnvelope(ctx, r.cfg, env2, r.clock(), "gateway", nil); err != nil {
		t.Fatal(err)
	}
	if err := r.approverChange(r.cosGuard, ActionRevoke, "ap2", nil, 2); err != nil {
		t.Fatal(err)
	}
	if err := r.cosGuard.ApplyForwardedShardEnvelope(ctx, r.cfg, env2, r.clock(), "cosigner"); err != nil {
		t.Fatalf("an approver revoked at the cosigner after the gateway applied: %v", err)
	}
	// a shortfall for any other reason stays final: a forwarded record with one approver
	env3 := r.recWith(3, r.def(newShardKey(t), 3), "ap1")
	if err := r.cosGuard.ApplyForwardedShardEnvelope(ctx, r.cfg, env3, r.clock(), "cosigner"); !errors.Is(err, ErrShardRefused) {
		t.Fatalf("one approver of two: %v", err)
	}
}

// Guard (zone, fix2 P3-d): the fold refuses a stored row applied outside the record's window (after it ended, or long before it was created).
func TestShardFoldChecksTheApplyTime(t *testing.T) {
	ctx := context.Background()
	r := newShardRig(t)
	env := r.rec(1, r.def(newShardKey(t), 1), envOpt{})
	_, f, _ := r.cfg.openShardEnvelope(env)
	b, _ := json.Marshal(env)
	for name, at := range map[string]time.Time{"after the window": f.ExpiresAt.Add(time.Hour), "before the record existed": f.CreatedAt.Add(-48 * time.Hour)} {
		if _, err := r.guardDB.Exec(ctx, `INSERT INTO shard_changes (version, envelope, applied_at, quorum, approver_seq) VALUES (1, $1, $2, 2, 0)`, b, at); err != nil {
			t.Fatal(err)
		}
		if v := r.version(r.guard); v != 0 {
			t.Fatalf("%s: a row applied outside the window was folded (version %d)", name, v)
		}
		// the table is append-only: use a fresh guard database for the next case
		r = newShardRig(t)
		env = r.rec(1, r.def(newShardKey(t), 1), envOpt{})
		_, f, _ = r.cfg.openShardEnvelope(env)
		b, _ = json.Marshal(env)
	}
	if err := r.guard.ApplyShardEnvelope(ctx, r.cfg, env, r.clock(), "gateway", nil); err != nil || r.version(r.guard) != 1 {
		t.Fatalf("a record applied inside its window: %v", err)
	}
}

// Guard (zone, fix2 P3-a): the keyset log is part of the one-role check: an address or key that is ANY generation of a shard in the log (candidate, active, retired) is refused.
func TestShardRecordRefusedForAKeysetLogAddress(t *testing.T) {
	r := newShardRig(t)
	k := newShardKey(t)
	pk, err := partition.Parse(shardPart("ETH", 0))
	if err != nil {
		t.Fatal(err)
	}
	kv := &KeysetView{gens: map[partition.ShardID]map[int]*KeysetEntry{pk.ShardID(): {1: {Address: "0x0000000000000000000000000000000000000001"}, 2: {Address: k.addr, State: "candidate"}}}}
	if err := r.cfg.checkShard(r.def(k, 1), &ShardSet{partIdx: map[string]int{}}, kv); !errors.Is(err, ErrShardRefused) {
		t.Fatalf("the address of a generation in the keyset log: %v", err)
	}
	kv.gens[pk.ShardID()][2] = &KeysetEntry{PublicKey: k.pub}
	if err := r.cfg.checkShard(r.def(k, 1), &ShardSet{partIdx: map[string]int{}}, kv); !errors.Is(err, ErrShardRefused) {
		t.Fatalf("the public key of a generation in the keyset log: %v", err)
	}
	if err := r.cfg.checkShard(r.def(newShardKey(t), 1), &ShardSet{partIdx: map[string]int{}}, kv); err != nil {
		t.Fatalf("an unrelated key: %v", err)
	}
}

// Guard (zone, fix2 P3-e): a withdrawals shard of a record is no Gate wallet's, refused when the setting is applied (a final refusal, not a wait for configuration); an approver with an empty identity
// is refused at config load.
func TestGateWalletOnAWithdrawalsShardAndEmptyIdentity(t *testing.T) {
	cfg := &Config{ShardUse: map[string]string{"qv-us/x/ETH/hot/omnibus/9": ShardUseWithdrawals}}
	err := cfg.gateWalletFits(GateWallet{WalletID: "w", Partition: "qv-us/x/ETH/hot/omnibus/9"})
	if err == nil || errors.Is(err, errGateConfigFit) {
		t.Fatalf("a Gate wallet on a withdrawals shard must be a final refusal: %v", err)
	}
	if _, _, err := (ApproverFile{PublicKey: hex.EncodeToString(make([]byte, 32)), Enabled: true}).build("   "); err == nil {
		t.Fatal("an approver with an empty identity was accepted")
	}
}
