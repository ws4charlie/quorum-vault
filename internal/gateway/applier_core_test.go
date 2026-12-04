package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"log/slog"
	"math/big"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
	"github.com/ws4charlie/quorum-vault/internal/webauthn/webauthntest"
)

// The real chain of custody of a change: the core records it and the operators' approvals (an Ed25519 signature and a WebAuthn assertion, in the form the core
// stores them), the gateway's source reads them back through the view, and the zone verifies them. The same bytes and JSON, with no helper in between.
func TestChangeFromTheCoreIsVerifiedByTheZone(t *testing.T) {
	RegisterChangeKinds()
	r := newEnvRig(t)
	ctx := context.Background()
	bdb := dbtest.New(t)
	svc := custody.New(bdb, &custody.Config{Chain: "eth", Tiers: map[string][]custody.Tier{"USDC": {{Min: big.NewInt(0), Approvals: 1}}}}, nil, nil)
	svc.ChangeCfg = custody.ChangeSettings{Org: envOrg, Production: true, TTL: time.Hour, GateSettingApprovals: 2}
	payload, _ := json.Marshal(GatePayload{Version: 1, Setting: r.settingFile()})
	c, _, err := svc.CreateChange(ctx, custody.ChangeRequest{Kind: ChangeKindGateSetting, Payload: payload, RequestedBy: "bob", IdempotencyKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(c.Canonical)
	if c.Hash != h {
		t.Fatal("the core's hash is not the SHA-256 of its bytes")
	}
	// eve (Ed25519 operator) signs the hash; alice (passkey operator) answers it
	if _, err := svc.AddChangeApproval(ctx, c.ID, custody.ChangeApproval{Actor: "eve", Signature: r.edApproval(GateEnvelope{Canonical: c.Canonical}).Signature}); err != nil {
		t.Fatal(err)
	}
	as := r.pk.Assert(c.Hash[:], webauthntest.Options{})
	if _, err := svc.AddChangeApproval(ctx, c.ID, custody.ChangeApproval{Actor: "alice", WebAuthn: (*signjob.WebAuthnAssertion)(as)}); err != nil {
		t.Fatal(err)
	}
	if got, _ := svc.GetChange(ctx, c.ID); got.Status != custody.ChangeApproved {
		t.Fatalf("status %s", got.Status)
	}
	// the gateway's side: the view, through PGSource
	src := PGSource{Pool: bdb}
	pending, err := src.Pending(ctx)
	if err != nil || len(pending) != 1 || pending[0].ID != c.ID {
		t.Fatalf("pending %v %v", pending, err)
	}
	fwd := &fakeForwarder{}
	now := svc.Now()
	if n, err := ApplyPending(ctx, src, r.guard, r.cfg, fwd, now, slog.Default()); err != nil || n != 1 {
		t.Fatalf("applied %d: %v", n, err)
	}
	if s, err := r.guard.EffectiveGate(ctx, r.cfg); err != nil || s.Version != 1 || len(s.Signers) != 2 {
		t.Fatalf("%+v %v", s, err)
	}
	// marked: no longer offered
	if p, _ := src.Pending(ctx); len(p) != 0 {
		t.Errorf("a handed-over change is still pending: %d", len(p))
	}
	// the cosigner takes the forwarded bytes
	if !ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner-b", fwd.sent[0], now, slog.Default()) {
		t.Fatal("not done")
	}
	if s, err := r.cosGuard.EffectiveGate(ctx, r.cfg); err != nil || s.Version != 1 {
		t.Fatalf("cosigner %+v %v", s, err)
	}
}
