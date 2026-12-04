package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/webauthn"
	"github.com/ws4charlie/quorum-vault/internal/webauthn/webauthntest"
)

// SIMULATED passkeys (webauthntest). V9: a Gate setting that arrives as a change envelope (the console's change request and the operators' approvals over its
// hash), verified by the gateway and by a cosigner on their own at apply and at every read.

const envOrg = "org-1"

type envRig struct {
	*gateZone
	edPriv ed25519.PrivateKey          // operator "op-ed", identity "eve"
	pk     *webauthntest.Authenticator // operator "op-pk", identity "alice"
	third  *webauthntest.Authenticator // operator "op-3", identity "carol"
}

func newEnvRig(t *testing.T) *envRig {
	t.Helper()
	z := newGateZone(t, 84532)
	r := &envRig{gateZone: z}
	pub, priv := newEd(t)
	r.edPriv = priv
	r.pk = webauthntest.New(t, webauthn.ES256, waRP, waOrigin)
	r.third = webauthntest.New(t, webauthn.EdDSA, waRP, waOrigin)
	oc, err := (&OperatorsFile{Keys: map[string]OperatorFile{"op-ed": edFile(pub, "eve"), "op-pk": passkeyFile(r.pk, "alice"), "op-3": passkeyFile(r.third, "carol")}, MinOperators: 2}).build(nil)
	if err != nil {
		t.Fatal(err)
	}
	z.cfg.Operators = oc
	z.cfg.ChangeOrg = envOrg
	return r
}

type envOpt struct {
	org, kind, requester string
	version              int64
	expires              time.Time
	payload              any
}

// envelope builds the canonical bytes of a gate_setting change (no approvals yet).
func (r *envRig) envelope(o envOpt) GateEnvelope {
	r.t.Helper()
	if o.org == "" {
		o.org = envOrg
	}
	if o.kind == "" {
		o.kind = ChangeKindGateSetting
	}
	if o.requester == "" {
		o.requester = "bob"
	}
	if o.version == 0 {
		o.version = 1
	}
	now := r.clock().UTC().Truncate(time.Second)
	if o.expires.IsZero() {
		o.expires = now.Add(24 * time.Hour)
	}
	if o.payload == nil {
		o.payload = GatePayload{Version: o.version, Setting: r.settingFile()}
	}
	pj, err := json.Marshal(o.payload)
	if err != nil {
		r.t.Fatal(err)
	}
	canon, err := change.Canonical(change.Header{ID: uuid.NewString(), Org: o.org, Kind: o.kind, RequestedBy: o.requester, CreatedAt: now, ExpiresAt: o.expires}, pj)
	if err != nil {
		r.t.Fatal(err)
	}
	return GateEnvelope{Canonical: canon}
}

func (r *envRig) edApproval(env GateEnvelope) EnvelopeApproval {
	h := sha256.Sum256(env.Canonical)
	return EnvelopeApproval{Actor: "eve", Signature: ed25519.Sign(r.edPriv, h[:])}
}

func (r *envRig) pkApproval(env GateEnvelope, a *webauthntest.Authenticator, actor string, o webauthntest.Options) EnvelopeApproval {
	h := sha256.Sum256(env.Canonical)
	return EnvelopeApproval{Actor: actor, WebAuthn: (*webauthn.Assertion)(a.Assert(h[:], o))}
}

func (r *envRig) signed(env GateEnvelope, ap ...EnvelopeApproval) GateEnvelope {
	env.Approvals = ap
	return env
}

func (r *envRig) good(o envOpt) GateEnvelope {
	env := r.envelope(o)
	return r.signed(env, r.edApproval(env), r.pkApproval(env, r.pk, "alice", webauthntest.Options{}))
}

func (r *envRig) both(env GateEnvelope) (gw, cos error) {
	ctx := context.Background()
	return r.guard.ApplyGateEnvelope(ctx, r.cfg, env, r.clock(), "gateway"), r.cosGuard.ApplyGateEnvelope(ctx, r.cfg, env, r.clock(), "cosigner")
}

func TestGateEnvelopeApplyAndRefusals(t *testing.T) {
	r := newEnvRig(t)
	other := r.envelope(envOpt{}) // a different change: its approvals do not carry over
	cases := map[string]GateEnvelope{
		"the requester is a counted operator": r.signed(r.envelope(envOpt{requester: "eve"}), r.edApproval(r.envelope(envOpt{requester: "eve"}))),
		"fewer than min_operators":            func() GateEnvelope { e := r.envelope(envOpt{}); return r.signed(e, r.edApproval(e)) }(),
		"a wrong org": func() GateEnvelope {
			e := r.envelope(envOpt{org: "org-2"})
			return r.signed(e, r.edApproval(e), r.pkApproval(e, r.pk, "alice", webauthntest.Options{}))
		}(),
		"a wrong kind": func() GateEnvelope {
			e := r.envelope(envOpt{kind: "noop", payload: map[string]string{"note": "x"}})
			return r.signed(e, r.edApproval(e), r.pkApproval(e, r.pk, "alice", webauthntest.Options{}))
		}(),
		"a version that is not the next":       r.good(envOpt{version: 2}),
		"a window longer than the zone allows": r.good(envOpt{expires: r.clock().UTC().Truncate(time.Second).Add(MaxChangeWindow + time.Hour)}),
		"approvals over a different change":    r.signed(r.envelope(envOpt{}), r.edApproval(other), r.pkApproval(other, r.pk, "alice", webauthntest.Options{})),
		"a passkey assertion for another change": func() GateEnvelope {
			e := r.envelope(envOpt{})
			return r.signed(e, r.edApproval(e), r.pkApproval(other, r.pk, "alice", webauthntest.Options{}))
		}(),
		"no user verification": func() GateEnvelope {
			e := r.envelope(envOpt{})
			return r.signed(e, r.edApproval(e), r.pkApproval(e, r.pk, "alice", webauthntest.Options{NoUV: true}))
		}(),
		"approvers who are not operators": func() GateEnvelope {
			e := r.envelope(envOpt{})
			a := r.edApproval(e)
			a.Actor = "mallory"
			b := r.pkApproval(e, r.pk, "zed", webauthntest.Options{})
			return r.signed(e, a, b)
		}(),
		"the same operator twice":         func() GateEnvelope { e := r.envelope(envOpt{}); return r.signed(e, r.edApproval(e), r.edApproval(e)) }(),
		"a setting the zone refuses":      r.good(envOpt{payload: GatePayload{Version: 1, Setting: GateSettingFile{Audience: ""}}}),
		"a payload with an unknown field": r.good(envOpt{payload: map[string]any{"version": 1, "setting": r.settingFile(), "extra": 1}}),
	}
	for name, env := range cases {
		gw, cos := r.both(env)
		if gw == nil || cos == nil {
			t.Errorf("%s: gateway %v, cosigner %v: want both refused", name, gw, cos)
		}
	}
	// the requester's own signature is refused with a clear error even when enough others signed
	e := r.envelope(envOpt{requester: "eve"})
	e = r.signed(e, r.edApproval(e), r.pkApproval(e, r.pk, "alice", webauthntest.Options{}), r.pkApproval(e, r.third, "carol", webauthntest.Options{}))
	if gw, _ := r.both(e); gw == nil || !strings.Contains(gw.Error(), "requester") {
		t.Errorf("a requester who signed: %v", gw)
	}
	// nothing was applied by any refusal
	for name, g := range map[string]*Guard{"gateway": r.guard, "cosigner": r.cosGuard} {
		if s, err := g.EffectiveGate(context.Background(), r.cfg); err != nil || s.Version != 0 {
			t.Errorf("%s: after the refusals: %+v %v", name, s, err)
		}
	}
	// the good one: an Ed25519 operator and a passkey operator, requested by someone else
	good := r.good(envOpt{})
	if gw, cos := r.both(good); gw != nil || cos != nil {
		t.Fatalf("good envelope: gateway %v, cosigner %v", gw, cos)
	}
	if gw, cos := r.both(good); gw != nil || cos != nil {
		t.Errorf("the same envelope again: %v %v", gw, cos)
	}
	for name, g := range map[string]*Guard{"gateway": r.guard, "cosigner": r.cosGuard} {
		s, err := g.EffectiveGate(context.Background(), r.cfg)
		if err != nil || s.Version != 1 || s.Ignored != 0 || len(s.Wallets) != 1 || len(s.Signers) != 2 {
			t.Errorf("%s: %+v %v", name, s, err)
		}
		var payload []byte
		pool := r.guardDB
		if name == "cosigner" {
			pool = r.cosDB
		}
		if err := pool.QueryRow(context.Background(), `SELECT payload FROM audit_log WHERE type = $1`, EventGateSettingChanged).Scan(&payload); err != nil {
			t.Fatal(err)
		}
		var ev struct {
			Signers     []OperatorSigner `json:"signers"`
			RequestedBy string           `json:"requested_by"`
			ChangeID    string           `json:"change_id"`
		}
		if err := json.Unmarshal(payload, &ev); err != nil || len(ev.Signers) != 2 || ev.RequestedBy != "bob" || ev.ChangeID == "" {
			t.Errorf("%s audit: %s %v", name, payload, err)
		}
	}
}

// Guard: a tampered envelope is refused by a cosigner that gets it after the gateway took the real one.
func TestGateEnvelopeTamperedBeforeACosigner(t *testing.T) {
	r := newEnvRig(t)
	good := r.good(envOpt{})
	if err := r.guard.ApplyGateEnvelope(context.Background(), r.cfg, good, r.clock(), "gateway"); err != nil {
		t.Fatal(err)
	}
	// the approvals stay, the bytes change: a higher wallet limit
	bigger := r.settingFile()
	bigger.Wallets[0].Limits = map[string]GateLimitFile{"USDT": {PerPayment: "999999999999", PerHour: "999999999999", PerDay: "999999999999"}}
	forged := r.envelope(envOpt{payload: GatePayload{Version: 1, Setting: bigger}})
	forged.Approvals = good.Approvals
	if err := r.cosGuard.ApplyGateEnvelope(context.Background(), r.cfg, forged, r.clock(), "cosigner"); err == nil {
		t.Fatal("the cosigner applied a tampered envelope")
	}
	// flipped bits in the real bytes
	bad := good
	bad.Canonical = append([]byte{}, good.Canonical...)
	bad.Canonical[len(bad.Canonical)-3] ^= 1
	if err := r.cosGuard.ApplyGateEnvelope(context.Background(), r.cfg, bad, r.clock(), "cosigner"); err == nil {
		t.Fatal("the cosigner applied envelope bytes with a flipped bit")
	}
	if err := r.cosGuard.ApplyGateEnvelope(context.Background(), r.cfg, good, r.clock(), "cosigner"); err != nil {
		t.Fatalf("the real one: %v", err)
	}
}

// Guard: at every read the zone verifies an envelope again; a stored row that does not verify is ignored (counted) and changes nothing.
func TestGateEnvelopeFoldReverifies(t *testing.T) {
	r := newEnvRig(t)
	ctx := context.Background()
	// a forged row: valid-looking bytes (version 1), approvals that do not verify, written straight into the guard database
	e := r.envelope(envOpt{})
	e = r.signed(e, EnvelopeApproval{Actor: "eve", Signature: make([]byte, 64)}, EnvelopeApproval{Actor: "alice"})
	ej, _ := json.Marshal(e)
	setting, _ := json.Marshal(r.settingFile())
	if _, err := r.guardDB.Exec(ctx, `INSERT INTO gate_setting_changes (version, setting, signed_at, signatures, envelope) VALUES (1, $1, $2, '[]', $3)`, setting, r.clock().Unix(), ej); err != nil {
		t.Fatal(err)
	}
	s, err := r.guard.EffectiveGate(ctx, r.cfg)
	if err != nil || s.Version != 0 || s.Ignored != 1 || len(s.Wallets) != 0 {
		t.Fatalf("a forged envelope row: %+v %v", s, err)
	}
	// a row whose columns disagree with its (valid) bytes: ignored too
	good := r.good(envOpt{})
	gj, _ := json.Marshal(good)
	if _, err := r.cosDB.Exec(ctx, `INSERT INTO gate_setting_changes (version, setting, signed_at, signatures, envelope) VALUES (5, $1, $2, '[]', $3)`, setting, r.clock().Unix(), gj); err != nil {
		t.Fatal(err)
	}
	if s, err := r.cosGuard.EffectiveGate(ctx, r.cfg); err != nil || s.Version != 0 || s.Ignored != 1 {
		t.Fatalf("a row with the wrong version: %+v %v", s, err)
	}
	// and the real one still applies after the junk
	if err := r.guard.ApplyGateEnvelope(ctx, r.cfg, good, r.clock(), "gateway"); err != nil {
		t.Fatal(err)
	}
	if s, err := r.guard.EffectiveGate(ctx, r.cfg); err != nil || s.Version != 1 {
		t.Fatalf("%+v %v", s, err)
	}
	// operator removal: the stored envelope falls below quorum at the next read (ignored), as for any operator-signed row
	oc2 := *r.cfg.Operators
	oc2.Keys = map[string]ed25519.PublicKey{}
	cfg2 := *r.cfg
	cfg2.Operators = &oc2
	if s, _ := r.guard.EffectiveGate(ctx, &cfg2); s.Version != 0 {
		t.Errorf("a stored envelope stayed in force with an operator missing: %+v", s)
	}
}

// Guard: the envelope path and the version-file path (qv-approvers gate-apply) share one version sequence.
func TestGateEnvelopeAndVersionFilesShareOneSequence(t *testing.T) {
	r := newEnvRig(t)
	ctx := context.Background()
	if err := r.guard.ApplyGateEnvelope(ctx, r.cfg, r.good(envOpt{}), r.clock(), "gateway"); err != nil {
		t.Fatal(err)
	}
	// version 2 through the CLI path, signed by two Ed25519 operators
	pub2, priv2 := newEd(t)
	_, priv3 := newEd(t)
	_ = priv3
	oc := r.cfg.Operators
	oc.Keys["op-ed2"] = pub2
	oc.Identity["op-ed2"] = "dan"
	c := GateChange{Version: 2, SignedAt: r.clock().Unix(), Setting: r.settingFile()}
	var parts []GateChange
	parts = append(parts, SignGateChange(r.edPriv, "op-ed", c), SignGateChange(priv2, "op-ed2", c))
	m, err := MergeGateChanges(parts...)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.guard.ApplyGateChange(ctx, r.cfg, m, r.clock(), "cli"); err != nil {
		t.Fatalf("version 2 by file: %v", err)
	}
	// an envelope for version 2 is not the next any more; version 3 is
	other := r.settingFile()
	other.SkewSeconds = 45
	if err := r.guard.ApplyGateEnvelope(ctx, r.cfg, r.good(envOpt{version: 2, payload: GatePayload{Version: 2, Setting: other}}), r.clock(), "gateway"); err == nil {
		t.Error("an envelope for an applied version")
	}
	if err := r.guard.ApplyGateEnvelope(ctx, r.cfg, r.good(envOpt{version: 3}), r.clock(), "gateway"); err != nil {
		t.Fatalf("version 3 by envelope: %v", err)
	}
	if s, err := r.guard.EffectiveGate(ctx, r.cfg); err != nil || s.Version != 3 || s.Ignored != 0 {
		t.Fatalf("%+v %v", s, err)
	}
	// a version file is refused when it carries an envelope
	if err := r.guard.ApplyGateChange(ctx, r.cfg, GateChange{Version: 4, Envelope: &GateEnvelope{}}, r.clock(), "cli"); err == nil {
		t.Error("ApplyGateChange took an envelope")
	}
}

// Expiry binds the gateway's FIRST apply only: a retry after the window is the same change already held, and a cosigner that was down past the window still takes
// it (hash, approvals and exactly-the-next-version protect it as well).
func TestGateEnvelopeExpiryBindsOnlyTheFirstApply(t *testing.T) {
	r := newEnvRig(t)
	ctx := context.Background()
	soon := r.clock().UTC().Truncate(time.Second).Add(time.Hour)
	env := r.good(envOpt{expires: soon})
	late := soon.Add(time.Minute)
	if err := r.guard.ApplyGateEnvelope(ctx, r.cfg, env, late, "gateway"); err == nil || !errors.Is(err, ErrGateChangeRefused) {
		t.Fatalf("the gateway's first apply after the window: %v", err)
	}
	if err := r.guard.ApplyGateEnvelope(ctx, r.cfg, env, r.clock(), "gateway"); err != nil {
		t.Fatal(err)
	}
	if err := r.guard.ApplyGateEnvelope(ctx, r.cfg, env, late, "gateway"); err != nil {
		t.Errorf("a retry after the window of a change the gateway holds: %v", err)
	}
	if err := r.cosGuard.ApplyForwardedGateEnvelope(ctx, r.cfg, env, late, "cosigner"); err != nil {
		t.Errorf("a cosigner past the window: %v", err)
	}
	if s, err := r.cosGuard.EffectiveGate(ctx, r.cfg); err != nil || s.Version != 1 {
		t.Fatalf("%+v %v", s, err)
	}
	skip := r.good(envOpt{version: 3, expires: soon})
	if err := r.cosGuard.ApplyForwardedGateEnvelope(ctx, r.cfg, skip, late, "cosigner"); !errors.Is(err, ErrGateVersionGap) {
		t.Errorf("a gap past the window: %v", err)
	}
	forged := r.envelope(envOpt{version: 2, expires: soon})
	forged.Approvals = env.Approvals
	if err := r.cosGuard.ApplyForwardedGateEnvelope(ctx, r.cfg, forged, late, "cosigner"); err == nil {
		t.Error("a cosigner took approvals over another change past the window")
	}
}

// Rotation: a person's retired entry sorts before the entry that replaced it. The approval is tried against both; the new key's counts, once.
func TestGateEnvelopeApprovalAfterARotation(t *testing.T) {
	r := newEnvRig(t)
	ctx := context.Background()
	old := webauthntest.New(t, webauthn.ES256, waRP, waOrigin)
	retired := passkeyFile(old, "alice")
	retired.RetiredAfter = &RetiredAfter{Gate: 0}
	edPub := r.cfg.Operators.Keys["op-ed"]
	oc, err := (&OperatorsFile{Keys: map[string]OperatorFile{"a-old": retired, "b-new": passkeyFile(r.pk, "alice"), "op-ed": edFile(edPub, "eve"), "op-3": passkeyFile(r.third, "carol")}, MinOperators: 2}).build(nil)
	if err != nil {
		t.Fatal(err)
	}
	r.cfg.Operators = oc
	if got := oc.namesByIdentity("alice"); len(got) != 2 || got[0] != "a-old" {
		t.Fatalf("names %v", got)
	}
	env := r.good(envOpt{})
	if gw, cos := r.both(env); gw != nil || cos != nil {
		t.Fatalf("an approval by the new key after a rotation: gateway %v, cosigner %v", gw, cos)
	}
	if s, err := r.guard.EffectiveGate(ctx, r.cfg); err != nil || s.Version != 1 || len(s.Signers) != 2 {
		t.Fatalf("%+v %v", s, err)
	}
}

// What depends on a checker's own configuration is not a verdict: a cosigner waits (the message stays uncommitted) instead of dropping the change; the gateway,
// which has nothing to wait for, refuses it.
func TestGateEnvelopeConfigDependentIsTransientAtACosigner(t *testing.T) {
	r := newEnvRig(t)
	ctx := context.Background()
	log := slog.Default()
	elsewhere := r.settingFile()
	elsewhere.Wallets[0].Partition = "qv-us/evm-other/USDC/hot/omnibus/9"
	env := r.good(envOpt{payload: GatePayload{Version: 1, Setting: elsewhere}})
	msg, _ := json.Marshal(env)
	if ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner-b", msg, r.clock(), log) {
		t.Error("a setting this cosigner's config does not fit was dropped")
	}
	if err := r.guard.ApplyGateEnvelope(ctx, r.cfg, env, r.clock(), "gateway"); !errors.Is(err, ErrGateConfigDependent) {
		t.Errorf("the gateway: %v", err)
	}
	noOrg := *r.cfg
	noOrg.ChangeOrg = ""
	good, _ := json.Marshal(r.good(envOpt{}))
	if ConsumeApply(ctx, r.cosGuard, &noOrg, "cosigner-b", good, r.clock(), log) {
		t.Error("a missing change_org dropped the change")
	}
	var n int
	if err := r.cosDB.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE type = $1`, EventGateChangeRefused).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d refusal events for configuration waits (%v)", n, err)
	}
	if !ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner-b", good, r.clock(), log) {
		t.Error("the change did not apply with the right config")
	}
}

// The largest change the core accepts (payload 64 KiB) fits the zone's forwarding limit with room for the approvals.
func TestLargestChangeFitsTheApplyTopic(t *testing.T) {
	big := GateEnvelope{Canonical: make([]byte, 64<<10+512)}
	for i := 0; i < 4; i++ {
		big.Approvals = append(big.Approvals, EnvelopeApproval{Actor: "someone-with-a-long-subject-0123456789", WebAuthn: &webauthn.Assertion{CredentialID: make([]byte, 1024), AuthenticatorData: make([]byte, 256),
			ClientDataJSON: make([]byte, 2048), Signature: make([]byte, 512)}})
	}
	b, _ := json.Marshal(big)
	if len(b) >= MaxApplyMessage {
		t.Errorf("a 64 KiB change with 4 approvals is %d bytes, the limit is %d", len(b), MaxApplyMessage)
	}
}
