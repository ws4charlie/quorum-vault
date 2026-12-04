package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

type fakeSource struct {
	pending []PendingChange
	marks   map[string]string // id -> "applied" | reason
}

func (f *fakeSource) Pending(context.Context) ([]PendingChange, error) {
	var out []PendingChange
	for _, p := range f.pending {
		if _, done := f.marks[p.ID]; !done {
			out = append(out, p)
		}
	}
	return out, nil
}

func (f *fakeSource) Mark(_ context.Context, id string, applied bool, reason string) (bool, error) {
	if f.marks == nil {
		f.marks = map[string]string{}
	}
	if applied {
		f.marks[id] = "applied"
	} else {
		f.marks[id] = reason
	}
	return true, nil
}

type fakeForwarder struct {
	sent [][]byte
	err  error
}

func (f *fakeForwarder) Forward(_ context.Context, _ string, payload []byte) error {
	if f.err != nil {
		return f.err
	}
	f.sent = append(f.sent, payload)
	return nil
}

// The gateway's applier: a good change is applied, forwarded, then marked; a refusal is recorded (marker, audit) and not forwarded; a failed forward leaves it unmarked
// for the next round; the cosigner takes what was forwarded and refuses what was altered.
func TestApplierRoundAndCosignerConsumption(t *testing.T) {
	r := newEnvRig(t)
	ctx := context.Background()
	log := slog.Default()
	good := r.good(envOpt{})
	bad := r.good(envOpt{org: "org-2"}) // another org: refused on its merits
	src := &fakeSource{pending: []PendingChange{{ID: "bad", Envelope: bad}, {ID: "good", Envelope: good}}}
	fwd := &fakeForwarder{err: errors.New("kafka down")}
	// the forward fails: the good change is applied locally but NOT marked, the bad one is refused and marked
	n, err := ApplyPending(ctx, src, r.guard, r.cfg, fwd, r.clock(), log)
	if err == nil || n != 0 {
		t.Fatalf("a failed forward: handed %d, err %v", n, err)
	}
	if _, marked := src.marks["good"]; marked {
		t.Fatal("a change was marked handed over although the forward failed")
	}
	if !strings.Contains(src.marks["bad"], "org") {
		t.Errorf("the refusal reason: %q", src.marks["bad"])
	}
	var refusals int
	if err := r.guardDB.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE type = $1`, EventGateChangeRefused).Scan(&refusals); err != nil || refusals != 1 {
		t.Errorf("%d refusal audit events (%v)", refusals, err)
	}
	// next round, Kafka is back: the same change again (idempotent apply), forwarded once, marked
	fwd.err = nil
	n, err = ApplyPending(ctx, src, r.guard, r.cfg, fwd, r.clock(), log)
	if err != nil || n != 1 || src.marks["good"] != "applied" || len(fwd.sent) != 1 {
		t.Fatalf("second round: handed %d, err %v, marks %v, sent %d", n, err, src.marks, len(fwd.sent))
	}
	if s, err := r.guard.EffectiveGate(ctx, r.cfg); err != nil || s.Version != 1 {
		t.Fatalf("gateway: %+v %v", s, err)
	}
	// the cosigner consumes the forwarded bytes and applies them to its own guard
	if !ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner-b", fwd.sent[0], r.clock(), log) {
		t.Fatal("the cosigner did not finish a good message")
	}
	if s, err := r.cosGuard.EffectiveGate(ctx, r.cfg); err != nil || s.Version != 1 {
		t.Fatalf("cosigner: %+v %v", s, err)
	}
	// the same message again, junk, and an altered envelope: done (not retried), nothing changes, the altered one is audited as a refusal
	var env GateEnvelope
	if err := json.Unmarshal(fwd.sent[0], &env); err != nil {
		t.Fatal(err)
	}
	if !ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner-b", fwd.sent[0], r.clock(), log) {
		t.Error("a replayed message was retried")
	}
	if !ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner-b", []byte(`{"canonical": 5}`), r.clock(), log) {
		t.Error("junk was retried")
	}
	env.Canonical[len(env.Canonical)-2] ^= 1
	altered, _ := json.Marshal(env)
	if !ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner-b", altered, r.clock(), log) {
		t.Error("an altered envelope was retried")
	}
	if err := r.cosDB.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE type = $1`, EventGateChangeRefused).Scan(&refusals); err != nil || refusals != 1 {
		t.Errorf("the cosigner audited %d refusals (%v), want 1 (the altered one; the replay is only stale)", refusals, err)
	}
	// a database that is down is a transient failure: the message is tried again
	db := newGuardDB(t)
	g2, err := OpenGuard(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	if ConsumeApply(ctx, g2, r.cfg, "cosigner-c", fwd.sent[0], r.clock(), log) {
		t.Error("a database error was treated as done")
	}
}
