package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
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

// Out of order and replay at a cosigner: a version ahead of it waits (not done, one ALERT) until the one before arrives; a lower version is skipped; each is applied once, in order.
func TestCosignerOrdersAndReplaysTheApplyTopic(t *testing.T) {
	r := newEnvRig(t)
	ctx := context.Background()
	log := slog.Default()
	v1 := r.good(envOpt{})
	other := r.settingFile()
	other.SkewSeconds = 45
	v2 := r.good(envOpt{version: 2, payload: GatePayload{Version: 2, Setting: other}})
	m1, _ := json.Marshal(v1)
	m2, _ := json.Marshal(v2)
	now := r.clock()
	if ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner-b", m2, now, log) {
		t.Fatal("version 2 was taken before version 1")
	}
	if ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner-b", m2, now, log) {
		t.Fatal("version 2 was taken on the retry")
	}
	if s, _ := r.cosGuard.EffectiveGate(ctx, r.cfg); s.Version != 0 {
		t.Fatalf("a version ahead was applied: %d", s.Version)
	}
	if !ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner-b", m1, now, log) {
		t.Fatal("version 1 not done")
	}
	if !ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner-b", m2, now, log) {
		t.Fatal("version 2 not done after version 1")
	}
	// replays and an older version are skipped, nothing changes
	for _, m := range [][]byte{m1, m2, m1} {
		if !ConsumeApply(ctx, r.cosGuard, r.cfg, "cosigner-b", m, now, log) {
			t.Error("a replay was retried")
		}
	}
	if s, err := r.cosGuard.EffectiveGate(ctx, r.cfg); err != nil || s.Version != 2 || s.Skew != 45*time.Second {
		t.Fatalf("%+v %v", s, err)
	}
	var n int
	if err := r.cosDB.QueryRow(ctx, `SELECT count(*) FROM gate_setting_changes`).Scan(&n); err != nil || n != 2 {
		t.Errorf("%d rows, want 2 (%v)", n, err)
	}
}
