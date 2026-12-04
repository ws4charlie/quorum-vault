package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/ws4charlie/quorum-vault/internal/webauthn/webauthntest"
)

// V14a: shard records. The zone's shards are config UNION applied records; every checker verifies the operators, the key/address binding and the fit with its config itself.

const shardEntity = "qv-us"

// si maps a test's shard number to the index the zone sees: the harness's config already uses shards 1 and 2 of ETH, so records start at 11 (shard 0 stays 0: the config's template).
func si(idx int) int {
	if idx == 0 {
		return 0
	}
	return idx + 10
}

func shardPart(asset string, idx int) string {
	return fmt.Sprintf("%s/%s/%s/hot/omnibus/%d", shardEntity, testChain, asset, si(idx))
}

type shardKey struct {
	priv *ecdsa.PrivateKey
	pub  string
	addr string
}

func newShardKey(t *testing.T) shardKey {
	t.Helper()
	k, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return shardKey{priv: k, pub: hex.EncodeToString(crypto.FromECDSAPub(&k.PublicKey)), addr: crypto.PubkeyToAddress(k.PublicKey).Hex()}
}

// shardRig is the zone of the envelope tests plus a 2-of-3 signer template per asset in the config (what a record copies the parties from).
type shardRig struct {
	*envRig
	apKeys map[string]ed25519.PrivateKey // the approvers of withdrawals added to the zone's config: ap1, ap2 (persons that are neither operators nor the requester)
	ed2    ed25519.PrivateKey            // a second Ed25519 operator ("op-ed2", identity frank): two Ed25519 operators can sign the approver log's changes
}

func newShardRig(t *testing.T) *shardRig {
	r := &shardRig{envRig: newEnvRig(t), apKeys: map[string]ed25519.PrivateKey{}}
	pub2, priv2 := newEd(t)
	r.ed2 = priv2
	oc, err := (&OperatorsFile{Keys: map[string]OperatorFile{"op-ed": edFile(r.edPriv.Public().(ed25519.PublicKey), "eve"), "op-ed2": edFile(pub2, "frank"),
		"op-pk": passkeyFile(r.pk, "alice"), "op-3": passkeyFile(r.third, "carol")}, MinOperators: 2}).build(nil)
	if err != nil {
		t.Fatal(err)
	}
	r.cfg.Operators = oc
	for _, n := range []string{"ap1", "ap2"} {
		pub, priv := newEd(t)
		r.apKeys[n] = priv
		r.cfg.Approvers[n] = Approver{Key: pub, Enabled: true, Identity: n}
	}
	if r.cfg.Signers == nil {
		r.cfg.Signers = map[string]SignerFile{}
	}
	for _, a := range []string{"ETH", "USDT"} {
		r.cfg.Signers[shardPart(a, 0)] = SignerFile{Backend: "mpc", Scheme: "ecdsa-2of3", KeysetID: "hot-0", PublicKey: "04" + strings.Repeat("11", 64),
			Coordinators: []MPCSignerFile{{Name: "A", Address: "party-a:7001"}, {Name: "B", Address: "party-b:7001"}}}
	}
	return r
}

func (r *shardRig) def(k shardKey, idx int, assets ...string) ShardDef {
	if len(assets) == 0 {
		assets = []string{"ETH", "USDT"}
	}
	d := ShardDef{Chain: testChain, Use: ShardUseGate, Index: si(idx), KeysetID: fmt.Sprintf("ks-%d", idx), Scheme: "ecdsa-2of3", PublicKey: k.pub, Address: k.addr}
	for _, a := range assets {
		d.Partitions = append(d.Partitions, shardPart(a, idx))
	}
	return d
}

// apApproval is an approver's approval of the change: an Ed25519 signature over its hash, as a withdrawal's approval is over the intent's.
func (r *shardRig) apApproval(env GateEnvelope, name string) EnvelopeApproval {
	h := sha256.Sum256(env.Canonical)
	return EnvelopeApproval{Actor: name, Signature: ed25519.Sign(r.apKeys[name], h[:])}
}

// rec is a record approved by two operators AND two approvers (the quorums the zone's config needs: both tiers of the harness's assets ask for two approvals).
func (r *shardRig) rec(version int64, d ShardDef, o envOpt) GateEnvelope {
	if o.requester == "" {
		o.requester = "req"
	}
	env := r.recEnv(version, d, o)
	return r.signed(env, r.edApproval(env), r.pkApproval(env, r.pk, "alice", webauthntest.Options{}), r.apApproval(env, "ap1"), r.apApproval(env, "ap2"))
}

// recEnv is the record's bytes with no approvals.
func (r *shardRig) recEnv(version int64, d ShardDef, o envOpt) GateEnvelope {
	if o.requester == "" {
		o.requester = "req"
	}
	o.kind, o.version, o.payload = ChangeKindShardActivation, version, ShardPayload{Version: version, Shard: d}
	return r.envelope(o)
}

func (r *shardRig) both(env GateEnvelope) (gw, cos error) {
	ctx := context.Background()
	return r.guard.ApplyShardEnvelope(ctx, r.cfg, env, r.clock(), "gateway", nil), r.cosGuard.ApplyForwardedShardEnvelope(ctx, r.cfg, env, r.clock(), "cosigner")
}

// Guard: a good record applies at the gateway and at a cosigner, is the next version, and adds the shard to the zone's configuration (hot address and signer entry from the config's template
// with the record's keyset and key) without changing the base configuration. The same record again is not an error.
func TestShardRecordAppliesAndAddsToTheConfig(t *testing.T) {
	r := newShardRig(t)
	k := newShardKey(t)
	env := r.rec(1, r.def(k, 1), envOpt{})
	if gw, cos := r.both(env); gw != nil || cos != nil {
		t.Fatalf("a good record: gateway %v, cosigner %v", gw, cos)
	}
	if gw, cos := r.both(env); gw != nil || cos != nil {
		t.Fatalf("the same record again: gateway %v, cosigner %v", gw, cos)
	}
	for name, g := range map[string]*Guard{"gateway": r.guard, "cosigner": r.cosGuard} {
		eff, set, err := g.EffectiveShards(context.Background(), r.cfg)
		if err != nil || set.Version != 1 || len(set.Records) != 1 || set.Ignored != 0 {
			t.Fatalf("%s: %+v %v", name, set, err)
		}
		for _, a := range []string{"ETH", "USDT"} {
			id := shardPart(a, 1)
			if eff.Chains[testChain].EVM.HotAddresses[id] != common.HexToAddress(k.addr) {
				t.Errorf("%s: hot address of %s: %s", name, id, eff.Chains[testChain].EVM.HotAddresses[id])
			}
			sf := eff.Signers[id]
			if sf.KeysetID != "ks-1" || sf.PublicKey != k.pub || sf.Scheme != "ecdsa-2of3" || len(sf.Coordinators) != 2 || sf.Coordinators[0].Address != "party-a:7001" {
				t.Errorf("%s: signer of %s: %+v", name, id, sf)
			}
		}
		if _, ok := r.cfg.Signers[shardPart("ETH", 1)]; ok {
			t.Errorf("%s: the base configuration was changed", name)
		}
		if _, ok := r.cfg.Chains[testChain].EVM.HotAddresses[shardPart("ETH", 1)]; ok {
			t.Errorf("%s: the base hot addresses were changed", name)
		}
	}
	// the next record, version 2, with another key
	k2 := newShardKey(t)
	if gw, cos := r.both(r.rec(2, r.def(k2, 2, "ETH"), envOpt{})); gw != nil || cos != nil {
		t.Fatalf("record 2: %v %v", gw, cos)
	}
	if v, _ := r.guard.ShardVersion(context.Background(), r.cfg); v != 2 {
		t.Errorf("version %d", v)
	}
}

// Guard (zone): each of these is refused by the gateway AND by a cosigner on its own, and nothing is stored: too few operators, the requester counted, a bad signature, an address that is not
// the key's, a key that is not a point, a partition that is not a hot omnibus partition of the shard's index, another org, another kind, an expired window, a record that conflicts with the config
// (partition, signer, address), a version with a gap and a version already held.
func TestShardRecordRefusals(t *testing.T) {
	r := newShardRig(t)
	k := newShardKey(t)
	good := r.def(k, 1)
	one := func(d ShardDef) GateEnvelope { // one operator only, with the approvers
		env := r.recEnv(1, d, envOpt{})
		return r.signed(env, r.edApproval(env), r.apApproval(env, "ap1"), r.apApproval(env, "ap2"))
	}
	other := newShardKey(t)
	bad := func(mut func(*ShardDef)) GateEnvelope {
		d := good
		d.Partitions = append([]string{}, good.Partitions...)
		mut(&d)
		return r.rec(1, d, envOpt{})
	}
	r.cfg.Signers[shardPart("ETH", 7)] = r.cfg.Signers[shardPart("ETH", 0)]
	hotAddr := common.HexToAddress(newShardKey(t).addr)
	r.cfg.Chains[testChain].EVM.HotAddresses[shardPart("USDT", 8)] = hotAddr
	cases := map[string]GateEnvelope{
		"fewer than min_operators":     one(good),
		"the requester counted":        r.rec(1, good, envOpt{requester: "eve"}),
		"an approver is the requester": r.rec(1, good, envOpt{requester: "ap1"}),
		"operators only": func() GateEnvelope {
			e := r.recEnv(1, good, envOpt{})
			return r.signed(e, r.edApproval(e), r.pkApproval(e, r.pk, "alice", webauthntest.Options{}))
		}(),
		"approvers only": func() GateEnvelope {
			e := r.recEnv(1, good, envOpt{})
			return r.signed(e, r.apApproval(e, "ap1"), r.apApproval(e, "ap2"))
		}(),
		"one approver of two": func() GateEnvelope {
			e := r.recEnv(1, good, envOpt{})
			return r.signed(e, r.edApproval(e), r.pkApproval(e, r.pk, "alice", webauthntest.Options{}), r.apApproval(e, "ap1"))
		}(),
		"an operator counted as an approver too": func() GateEnvelope { // alice is an operator (the passkey) and an approver of the harness: she counts once, as an operator
			e := r.recEnv(1, good, envOpt{})
			h := sha256.Sum256(e.Canonical)
			return r.signed(e, r.edApproval(e), r.pkApproval(e, r.pk, "alice", webauthntest.Options{}), r.apApproval(e, "ap1"),
				EnvelopeApproval{Actor: "alice", Signature: ed25519.Sign(r.harness.keys["alice"], h[:])})
		}(),

		"an address that is not the key": bad(func(d *ShardDef) { d.Address = other.addr }),
		"a key that is not a point":      bad(func(d *ShardDef) { d.PublicKey = "04" + strings.Repeat("00", 64) }),
		"a compressed key":               bad(func(d *ShardDef) { d.PublicKey = hex.EncodeToString(crypto.CompressPubkey(&k.priv.PublicKey)) }),
		"shard 0 (config's)":             bad(func(d *ShardDef) { d.Index = 0; d.Partitions = []string{shardPart("ETH", 0)} }),
		"a partition of another index":   bad(func(d *ShardDef) { d.Partitions = []string{shardPart("ETH", 3)} }),
		"a cold partition":               bad(func(d *ShardDef) { d.Partitions = []string{strings.Replace(shardPart("ETH", 1), "/hot/", "/cold/", 1)} }),
		"another chain":                  bad(func(d *ShardDef) { d.Chain = "other" }),
		"another scheme":                 bad(func(d *ShardDef) { d.Scheme = "hd" }),
		"another use":                    bad(func(d *ShardDef) { d.Use = "cold" }),
		"an asset the chain lacks":       bad(func(d *ShardDef) { d.Partitions = []string{shardPart("DAI", 1)} }),
		"a signer the config has":        bad(func(d *ShardDef) { d.Index = si(7); d.Partitions = []string{shardPart("ETH", 7)} }),
		"a config hot address":           bad(func(d *ShardDef) { d.Address = hotAddr.Hex() }),
		"another org":                    r.rec(1, good, envOpt{org: "other"}),
		"another kind":                   r.good(envOpt{kind: ChangeKindGateSetting}),
		"an expired window":              r.rec(1, good, envOpt{expires: r.clock().Add(-time.Hour)}),
		"a gap":                          r.rec(2, good, envOpt{}),
	}
	// the hot address of the config is a conflict as an address too (a record cannot make a second partition over a config key)
	ctx := context.Background()
	for name, env := range cases {
		gw := r.guard.ApplyShardEnvelope(ctx, r.cfg, env, r.clock(), "gateway", nil)
		cos := r.cosGuard.ApplyForwardedShardEnvelope(ctx, r.cfg, env, r.clock(), "cosigner")
		if gw == nil || cos == nil {
			t.Errorf("%s: gateway %v, cosigner %v", name, gw, cos)
		}
		if cos != nil && !errors.Is(cos, ErrShardRefused) && !errors.Is(cos, ErrShardConfigDependent) && !errors.Is(cos, ErrShardGap) {
			t.Errorf("%s: the cosigner's error is not a refusal: %v", name, cos)
		}
	}
	if v, _ := r.guard.ShardVersion(ctx, r.cfg); v != 0 {
		t.Errorf("a refused record was stored: version %d", v)
	}
	// stale: record 1 applied, then another record 1
	if gw, cos := r.both(r.rec(1, good, envOpt{})); gw != nil || cos != nil {
		t.Fatal(gw, cos)
	}
	k2 := newShardKey(t)
	err := r.guard.ApplyShardEnvelope(ctx, r.cfg, r.rec(1, r.def(k2, 2), envOpt{}), r.clock(), "gateway", nil)
	if !errors.Is(err, ErrShardStale) {
		t.Errorf("a version already held: %v", err)
	}
	// a second record that reuses a partition or an address of the first
	if err := r.guard.ApplyShardEnvelope(ctx, r.cfg, r.rec(2, r.def(k, 2), envOpt{}), r.clock(), "gateway", nil); !errors.Is(err, ErrShardRefused) {
		t.Errorf("an address an earlier record holds: %v", err)
	}
	d := r.def(k2, 1)
	if err := r.guard.ApplyShardEnvelope(ctx, r.cfg, r.rec(2, d, envOpt{}), r.clock(), "gateway", nil); !errors.Is(err, ErrShardRefused) {
		t.Errorf("a partition an earlier record holds: %v", err)
	}
}

// Guard (zone): a tampered message is refused by a cosigner: the bytes changed after the approvals, an approval of another change, and approvals dropped.
func TestShardRecordTamperedMessageIsRefused(t *testing.T) {
	r := newShardRig(t)
	k := newShardKey(t)
	env := r.rec(1, r.def(k, 1), envOpt{})
	ctx := context.Background()
	t1 := env
	t1.Canonical = append([]byte{}, env.Canonical...)
	t1.Canonical[len(t1.Canonical)-3] ^= 0x01
	other := r.rec(1, r.def(newShardKey(t), 1), envOpt{})
	t2 := GateEnvelope{Canonical: other.Canonical, Approvals: env.Approvals} // approvals of another change
	t3 := GateEnvelope{Canonical: env.Canonical}
	for name, e := range map[string]GateEnvelope{"changed bytes": t1, "approvals of another change": t2, "no approvals": t3} {
		if err := r.cosGuard.ApplyForwardedShardEnvelope(ctx, r.cfg, e, r.clock(), "cosigner"); err == nil {
			t.Errorf("%s: a cosigner took it", name)
		}
	}
	// a changed address inside an otherwise fine statement: the operators signed the bytes, so the statement carries another change_id and approvals no longer match
	if v, _ := r.cosGuard.ShardVersion(ctx, r.cfg); v != 0 {
		t.Errorf("a tampered message was stored: %d", v)
	}
}

// Guard (zone): the gateway asks the parties whether they hold the keyset with that key (KeysetChecker) and refuses a record they do not report; when the parties cannot be asked the apply is
// a transient error (not a refusal); a cosigner does not ask.
func TestShardRecordKeysetCheck(t *testing.T) {
	r := newShardRig(t)
	k := newShardKey(t)
	env := r.rec(1, r.def(k, 1), envOpt{})
	ctx := context.Background()
	mismatch := func(context.Context, ShardDef) error {
		return fmt.Errorf("%w: party A has no such keyset", ErrShardKeysetMismatch)
	}
	if err := r.guard.ApplyShardEnvelope(ctx, r.cfg, env, r.clock(), "gateway", mismatch); !errors.Is(err, ErrShardKeysetMismatch) {
		t.Fatalf("a keyset the parties do not report: %v", err)
	}
	down := func(context.Context, ShardDef) error { return errors.New("party A unreachable") }
	if err := r.guard.ApplyShardEnvelope(ctx, r.cfg, env, r.clock(), "gateway", down); err == nil || errors.Is(err, ErrShardRefused) || errors.Is(err, ErrShardKeysetMismatch) {
		t.Fatalf("parties down must be a transient error: %v", err)
	}
	if v, _ := r.guard.ShardVersion(ctx, r.cfg); v != 0 {
		t.Fatalf("stored although the check failed: %d", v)
	}
	var asked []string
	ok := func(_ context.Context, d ShardDef) error {
		asked = append(asked, d.KeysetID+"/"+d.PublicKey[:6])
		return nil
	}
	if err := r.guard.ApplyShardEnvelope(ctx, r.cfg, env, r.clock(), "gateway", ok); err != nil || len(asked) != 1 || asked[0] != "ks-1/"+k.pub[:6] {
		t.Fatalf("the check with a fine answer: %v %v", err, asked)
	}
}

// Guard (zone): the fold re-verifies at every read. A row written straight into the table (forged approvals, a version that is not the bytes', a record that conflicts with the config, a gap)
// is ignored and counted, never applied; a config that later gains a partition a record holds ignores the record.
func TestShardFoldReVerifiesEveryRead(t *testing.T) {
	r := newShardRig(t)
	ctx := context.Background()
	k := newShardKey(t)
	good := r.rec(1, r.def(k, 1), envOpt{})
	if gw, cos := r.both(good); gw != nil || cos != nil {
		t.Fatal(gw, cos)
	}
	ins := func(v int64, env GateEnvelope) {
		b, _ := json.Marshal(env)
		if _, err := r.guardDB.Exec(ctx, `INSERT INTO shard_changes (version, envelope) VALUES ($1, $2)`, v, b); err != nil {
			t.Fatal(err)
		}
	}
	forged := r.rec(2, r.def(newShardKey(t), 2), envOpt{})
	forged.Approvals = forged.Approvals[:1] // one operator only
	ins(2, forged)
	wrongVersion := r.rec(3, r.def(newShardKey(t), 3), envOpt{}) // stored as version 2
	ins(2, wrongVersion)
	gap := r.rec(5, r.def(newShardKey(t), 5), envOpt{})
	ins(5, gap)
	ins(2, GateEnvelope{Canonical: []byte("garbage")})
	eff, set, err := r.guard.EffectiveShards(ctx, r.cfg)
	if err != nil || set.Version != 1 || set.Ignored != 4 || len(eff.Signers) != len(r.cfg.Signers)+2 {
		t.Fatalf("the fold: version %d, ignored %d, %v", set.Version, set.Ignored, err)
	}
	// the config later gains a partition the record holds: the record is skipped (an ALERT line at the next apply)
	r.cfg.Signers[shardPart("ETH", 1)] = r.cfg.Signers[shardPart("ETH", 0)]
	_, set, _ = r.guard.EffectiveShards(ctx, r.cfg)
	if set.Version != 0 || len(set.Conflicts) == 0 || !strings.Contains(set.Conflicts[0], "never overrides the config") {
		t.Errorf("a config that gained the partition: version %d, conflicts %v", set.Version, set.Conflicts)
	}
}

// Guard (zone): the guard table is append-only (the zone's own history).
func TestShardChangesAreAppendOnly(t *testing.T) {
	r := newShardRig(t)
	ctx := context.Background()
	k := newShardKey(t)
	if gw, cos := r.both(r.rec(1, r.def(k, 1), envOpt{})); gw != nil || cos != nil {
		t.Fatal(gw, cos)
	}
	if _, err := r.guardDB.Exec(ctx, `UPDATE shard_changes SET version = 9`); err == nil {
		t.Error("a shard record was updated")
	}
	if _, err := r.guardDB.Exec(ctx, `DELETE FROM shard_changes`); err == nil {
		t.Error("a shard record was deleted")
	}
	if _, err := r.guardDB.Exec(ctx, `TRUNCATE shard_changes`); err == nil {
		t.Error("shard records were truncated")
	}
}
