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
	"github.com/ws4charlie/quorum-vault/internal/webauthn/webauthntest"
)

// pkEnvelope builds the canonical bytes of a parked_release change (no approvals yet).
func (r *envRig) pkEnvelope(requester, payloadRequester, action string) GateEnvelope {
	r.t.Helper()
	now := r.clock().UTC().Truncate(time.Second)
	p, err := json.Marshal(change.ParkedRelease{OwnerKind: "batch", OwnerID: "B1", Chain: "btc", Action: action, Reason: "parked: the cancel was refused",
		Tracks: []string{"batch:B1", "cancel:batch:B1"}, Note: "INC-7", RequestedBy: payloadRequester})
	if err != nil {
		r.t.Fatal(err)
	}
	canon, err := change.Canonical(change.Header{ID: uuid.NewString(), Org: envOrg, Kind: ChangeKindParkedRelease, RequestedBy: requester, CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour)}, p)
	if err != nil {
		r.t.Fatal(err)
	}
	return GateEnvelope{Canonical: canon}
}

// PC1 item 2: a parked_release is verified by the write-off verifier's code path (zoneChange): the same operators' rule, at least two, its own refusal, and
// the action carried for the signed verdict; a write-off envelope is not a parked release and the other way round.
func TestParkedVerifySharesTheWriteoffRule(t *testing.T) {
	r := newEnvRig(t)
	now := r.clock()
	env := r.pkEnvelope("ops", "ops", change.ParkedActionCancel)
	good := r.signed(env, r.edApproval(env), r.pkApproval(env, r.pk, "alice", webauthntest.Options{}))
	hash, ops, action, err := r.cfg.VerifyParked(good, now)
	if err != nil || strings.Join(ops, ",") != "op-ed,op-pk" || len(hash) != 32 || action != change.ParkedActionCancel {
		t.Fatalf("a valid quorum: %v %q %v", ops, action, err)
	}
	cases := map[string]struct {
		env  func() GateEnvelope
		want string
	}{
		"one operator": {func() GateEnvelope { e := r.pkEnvelope("ops", "ops", "cancel"); return r.signed(e, r.edApproval(e)) }, "1 valid signatures"},
		"a signature by the requester": {func() GateEnvelope {
			e := r.pkEnvelope("eve", "eve", "cancel")
			return r.signed(e, r.edApproval(e), r.pkApproval(e, r.pk, "alice", webauthntest.Options{}))
		}, "is the requester"},
		"a payload naming another requester": {func() GateEnvelope {
			e := r.pkEnvelope("ops", "the-cfo", "cancel")
			return r.signed(e, r.edApproval(e), r.pkApproval(e, r.pk, "alice", webauthntest.Options{}))
		}, `names requester "the-cfo"`},
		"a write-off envelope": {func() GateEnvelope { return r.woGood() }, "not parked_release"},
	}
	for name, c := range cases {
		_, ops, _, err := r.cfg.VerifyParked(c.env(), now)
		if !errors.Is(err, ErrParkedRefused) || errors.Is(err, ErrWriteoffRefused) || !strings.Contains(err.Error(), c.want) || ops != nil {
			t.Errorf("%s: %v %v, want a parked refusal with %q", name, ops, err, c.want)
		}
	}
	// never below two, whatever min_operators says
	r.cfg.Operators.Min = 1
	one := r.pkEnvelope("ops", "ops", "cancel")
	if _, _, _, err := r.cfg.VerifyParked(r.signed(one, r.edApproval(one)), now); !errors.Is(err, ErrParkedRefused) || !strings.Contains(err.Error(), "a parked release needs at least 2") {
		t.Errorf("one operator with min_operators 1: %v", err)
	}
	if _, _, err := r.cfg.VerifyWriteoff(good, now); !errors.Is(err, ErrWriteoffRefused) || !strings.Contains(err.Error(), "not btc_writeoff") {
		t.Errorf("a parked release through the write-off verifier: %v", err)
	}
}

type fakePkSource struct{ wo *fakeWoSource }

func (f fakePkSource) PendingParked(ctx context.Context) ([]PendingChange, error) {
	return f.wo.PendingWriteoffs(ctx)
}
func (f fakePkSource) MarkParked(ctx context.Context, id string, m WriteoffMark) (bool, error) {
	return f.wo.MarkWriteoff(ctx, id, m)
}

// One round of the parked verifier: the verdict is signed under the parked prefix with the action, recorded as parked.verified (not writeoff.verified), and
// a second round reuses the recorded verdict.
func TestParkedVerifierSignsItsOwnVerdict(t *testing.T) {
	r := newEnvRig(t)
	env := r.pkEnvelope("ops", "ops", change.ParkedActionCancel)
	good := r.signed(env, r.edApproval(env), r.pkApproval(env, r.pk, "alice", webauthntest.Options{}))
	id := woID(t, good)
	src := fakePkSource{&fakeWoSource{pending: []PendingChange{{ID: id, Envelope: good}}, marks: map[string]string{}}}
	signer := testVerdictSigner(t)
	if n, err := VerifyPendingParked(context.Background(), src, r.guard, r.cfg, signer, r.clock(), slog.Default()); err != nil || n != 1 {
		t.Fatalf("round: %d %v", n, err)
	}
	m := src.wo.signed[id]
	h := sha256.Sum256(good.Canonical)
	keys := []change.VerdictKey{{Kid: signer.Kid, Key: signer.Key.Public().(ed25519.PublicKey)}}
	if err := change.VerifyVerdict(keys, m.Kid, m.Signature, change.ParkedVerdict(r.cfg.ChangeOrg, id, h[:], true, m.Operators, m.VerifiedAt, change.ParkedActionCancel)); err != nil {
		t.Fatalf("parked verdict: %v", err)
	}
	if change.VerifyVerdict(keys, m.Kid, m.Signature, change.ParkedVerdict(r.cfg.ChangeOrg, id, h[:], true, m.Operators, m.VerifiedAt, change.ParkedActionAbandon)) == nil ||
		change.VerifyVerdict(keys, m.Kid, m.Signature, change.Verdict{Org: r.cfg.ChangeOrg, ChangeID: id, ChangeHash: h[:], OK: true, Operators: m.Operators, VerifiedAt: m.VerifiedAt}) == nil {
		t.Fatal("the parked verdict also verifies for abandon or as a write-off verdict")
	}
	if p, err := r.guard.PriorParkedVerdict(context.Background(), id, h[:]); err != nil || p == nil || !p.OK {
		t.Fatalf("parked.verified: %+v %v", p, err)
	}
	if p, err := r.guard.PriorWriteoffVerdict(context.Background(), id, h[:]); err != nil || p != nil {
		t.Fatalf("recorded as a write-off verdict: %+v %v", p, err)
	}
	if n, err := VerifyPendingParked(context.Background(), src, r.guard, r.cfg, signer, r.clock().Add(time.Minute), slog.Default()); err != nil || n != 1 || !src.wo.signed[id].VerifiedAt.Equal(m.VerifiedAt) {
		t.Fatalf("second round: %d %v %v", n, err, src.wo.signed[id].VerifiedAt)
	}
}
