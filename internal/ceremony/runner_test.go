package ceremony

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/mpc-party/api/admin"
)

type fakeSrc struct {
	failMark map[string]error // change id -> the error Mark returns for it
	mu       sync.Mutex
	pending  []Pending
	marks    []mark
	marked   map[string]bool
}

type mark struct {
	id      string
	applied bool
	result  json.RawMessage
	reason  string
}

func (f *fakeSrc) Pending(context.Context) ([]Pending, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Pending
	for _, p := range f.pending {
		if !f.marked[p.ID] {
			out = append(out, p)
		}
	}
	return out, nil
}

func (f *fakeSrc) Mark(_ context.Context, id string, applied bool, result json.RawMessage, reason string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failMark[id]; err != nil {
		return false, err
	}
	f.marks = append(f.marks, mark{id, applied, result, reason})
	if f.marked == nil {
		f.marked = map[string]bool{}
	}
	if f.marked[id] {
		return false, nil
	}
	f.marked[id] = true
	return true, nil
}

type fakeExec struct {
	keyset    *Result // what party A reports for the keyset (nil: none)
	keysetErr error
	asked     int
	calls     int
	files     []string
	err       error
	pub       string
}

func (e *fakeExec) DKG(_ context.Context, file string, p Payload) (Result, error) {
	e.calls++
	b, err := os.ReadFile(file)
	if err != nil {
		return Result{}, err
	}
	if _, err := admin.ParseRequest(b); err != nil { // the file the tool gets is a valid v2 file with the signatures
		return Result{}, err
	}
	e.files = append(e.files, file)
	if e.err != nil {
		return Result{}, e.err
	}
	return Result{KeysetID: p.KeysetID, PublicKey: e.pub, Generation: 1}, nil
}

func (e *fakeExec) Keyset(_ context.Context, p Payload) (Result, bool, error) {
	e.asked++
	if e.keysetErr != nil {
		return Result{}, false, e.keysetErr
	}
	if e.keyset == nil {
		return Result{}, false, nil
	}
	return *e.keyset, true, nil
}

type rig struct {
	src  *fakeSrc
	exec *fakeExec
	run  *Runner
	st   string
	logs *strings.Builder
	a    admins
	now  time.Time
}

func newRig(t *testing.T) *rig {
	t.Helper()
	a := newAdmins(t, 3)
	r := &rig{src: &fakeSrc{}, exec: &fakeExec{pub: "02" + strings.Repeat("11", 32)}, a: a, now: t0.Add(5 * time.Minute), logs: &strings.Builder{}}
	r.st = filepath.Join(t.TempDir(), "state.jsonl")
	st, err := OpenState(r.st)
	if err != nil {
		t.Fatal(err)
	}
	r.run = &Runner{Src: r.src, Exec: r.exec, Policy: func() admin.Policy { return a.policy(2, "prod") }, State: st, Now: func() time.Time { return r.now },
		Log: slog.New(slog.NewTextHandler(r.logs, nil)), WorkDir: t.TempDir()}
	return r
}

func (r *rig) add(t *testing.T, id string, p Payload, signers ...ed25519.PrivateKey) {
	t.Helper()
	r.src.pending = append(r.src.pending, Pending{ID: id, Canonical: canonicalOf(t, p), Approvals: approvals(p, signers...)})
}

func (r *rig) last() mark { return r.src.marks[len(r.src.marks)-1] }

// Guard: the runner runs a valid request once and records the public result; each bad request is refused WITHOUT the parties being contacted, and the refusal is recorded with its reason.
func TestRunnerRefusesWhatItMustAndRunsTheRest(t *testing.T) {
	ctx := context.Background()
	type tc struct {
		name   string
		mutate func(r *rig, t *testing.T)
		want   string
	}
	for _, c := range []tc{
		{"an expired request", func(r *rig, t *testing.T) {
			r.add(t, "c1", payload(t), r.a.keys[0], r.a.keys[1])
			r.now = t0.Add(2 * time.Hour)
		}, "expired"},
		{"another domain", func(r *rig, t *testing.T) {
			p := payload(t)
			p.Domain = "staging"
			r.add(t, "c1", p, r.a.keys[0], r.a.keys[1])
		}, "domain"},
	} {
		r := newRig(t)
		c.mutate(r, t)
		if err := r.run.Once(ctx); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if r.exec.calls != 0 {
			t.Errorf("%s: the parties were called", c.name)
		}
		m := r.last()
		if m.applied || !strings.Contains(m.reason, c.want) {
			t.Errorf("%s: marker %+v (want a refusal containing %q)", c.name, m, c.want)
		}
		if !strings.Contains(r.logs.String(), "ALERT") {
			t.Errorf("%s: no ALERT line", c.name)
		}
	}

	// the good one: run once, the result is public data, the addresses are derived
	r := newRig(t)
	r.add(t, "c1", payload(t), r.a.keys[0], r.a.keys[1])
	if err := r.run.Once(ctx); err != nil || r.exec.calls != 1 {
		t.Fatalf("the good request: %v (calls %d)", err, r.exec.calls)
	}
	m := r.last()
	var res Result
	json.Unmarshal(m.result, &res)
	if !m.applied || res.KeysetID != "ks-abc123" || res.PublicKey != r.exec.pub || res.Generation != 1 || res.Scheme != "ecdsa-2of3" {
		t.Fatalf("marker %+v result %+v", m, res)
	}
	// the request file is removed after the call
	if _, err := os.Stat(r.exec.files[0]); !errors.Is(err, os.ErrNotExist) {
		t.Error("the request file was left behind")
	}
}

// Guard: signatures that are not good yet never burn a change. Fewer than M valid signatures, an unknown key, a duplicate, a payload altered after signing and a bad signature
// each leave the change UNMARKED (the parties are not contacted, one ALERT, however often it is looked at); a good signature that comes later makes it run; a bad signature
// stored BEFORE a good one of the same key does not hide the good one.
func TestRunnerWaitsForWhatMayStillBecomeValid(t *testing.T) {
	ctx := context.Background()
	for name, mutate := range map[string]func(r *rig, t *testing.T){
		"fewer than M":    func(r *rig, t *testing.T) { r.add(t, "c1", payload(t), r.a.keys[0]) },
		"an unknown key":  func(r *rig, t *testing.T) { r.add(t, "c1", payload(t), r.a.keys[0], newAdmins(t, 1).keys[0]) },
		"a duplicate key": func(r *rig, t *testing.T) { r.add(t, "c1", payload(t), r.a.keys[0], r.a.keys[0]) },
		"a tampered payload": func(r *rig, t *testing.T) {
			p := payload(t)
			sig := approvals(p, r.a.keys[0], r.a.keys[1])
			q := p
			q.KeysetID = "ks-evil"
			r.src.pending = append(r.src.pending, Pending{ID: "c1", Canonical: canonicalOf(t, q), Approvals: sig})
		},
	} {
		r := newRig(t)
		mutate(r, t)
		for i := 0; i < 3; i++ {
			if err := r.run.Once(ctx); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if len(r.src.marks) != 0 || r.exec.calls != 0 {
			t.Errorf("%s: the change was marked (%+v) or the parties called (%d)", name, r.src.marks, r.exec.calls)
		}
		if n := strings.Count(r.logs.String(), "ALERT dkg authorization waits"); n != 1 {
			t.Errorf("%s: %d ALERT lines for three rounds, want one", name, n)
		}
	}
	// a bad signature of key 1 first, the good one of key 1 later, then it runs
	r := newRig(t)
	p := payload(t)
	good := approvals(p, r.a.keys[0], r.a.keys[1])
	var list []map[string]any
	json.Unmarshal(good, &list)
	bad := map[string]any{"actor": list[1]["actor"], "scheme": list[1]["scheme"], "signature": make([]byte, 64)}
	mixed, _ := json.Marshal([]map[string]any{list[0], bad, list[1]})
	r.src.pending = append(r.src.pending, Pending{ID: "c1", Canonical: canonicalOf(t, p), Approvals: mixed})
	if err := r.run.Once(ctx); err != nil || r.exec.calls != 1 {
		t.Fatalf("a bad signature before a good one of the same key blocked the change: %v (calls %d)", err, r.exec.calls)
	}
	if m := r.last(); !m.applied {
		t.Errorf("marker %+v", m)
	}
	// still waiting, then the second signature arrives: it runs
	r2 := newRig(t)
	r2.add(t, "c1", p, r2.a.keys[0])
	r2.run.Once(ctx)
	r2.src.pending[0].Approvals = approvals(p, r2.a.keys[0], r2.a.keys[1])
	if err := r2.run.Once(ctx); err != nil || r2.exec.calls != 1 {
		t.Fatalf("the second signature did not make it run: %v (calls %d)", err, r2.exec.calls)
	}
}

// Guard: one change that cannot be handled never stops the round: a source that fails for one change is logged (ALERT) and the next change runs.
func TestOnceContinuesAfterAFailingChange(t *testing.T) {
	r := newRig(t)
	r.add(t, "bad", payload(t), r.a.keys[0], r.a.keys[1])
	p2, _ := NewPayload("ks-second", "ecdsa-2of3", "", "prod", t0, 30*time.Minute, func(b []byte) error { copy(b, []byte("0123456789abcdef")); return nil })
	r.add(t, "good", p2, r.a.keys[0], r.a.keys[1])
	r.src.failMark = map[string]error{"bad": errors.New("marker refused: zone_result already set")}
	if err := r.run.Once(context.Background()); err != nil {
		t.Fatalf("Once: %v", err)
	}
	var goodDone bool
	for _, m := range r.src.marks {
		if m.id == "good" && m.applied {
			goodDone = true
		}
	}
	if !goodDone {
		t.Errorf("the change after a failing one did not run: %+v", r.src.marks)
	}
	if !strings.Contains(r.logs.String(), "ALERT dkg authorization could not be handled") {
		t.Error("no ALERT for the failing change")
	}
}

// Guard: a crash after a successful ceremony (the record says started, no end) asks party A: the keyset is there with the expected parameters, so the change is marked applied with its
// public key; the keyset is not there, it is refused as before; party A cannot be asked, nothing changes and it is asked again.
func TestRunnerRecoversACrashAfterASuccessfulCeremony(t *testing.T) {
	ctx := context.Background()
	mk := func() *rig {
		r := newRig(t)
		p, _ := NewPayload("ks-crash", "ecdsa-2of3", "", "prod", t0, 30*time.Minute, func(b []byte) error { copy(b, []byte("0123456789abcdef")); return nil })
		r.add(t, "c9", p, r.a.keys[0], r.a.keys[1])
		if err := r.run.State.Put(Entry{Change: "c9", Keyset: "ks-crash", State: "started", At: t0}); err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := mk()
	r.exec.keyset = &Result{KeysetID: "ks-crash", PublicKey: "02" + strings.Repeat("22", 32), Generation: 1}
	if err := r.run.Once(ctx); err != nil || r.exec.calls != 0 {
		t.Fatalf("recovery: %v (calls %d)", err, r.exec.calls)
	}
	m := r.last()
	var res Result
	json.Unmarshal(m.result, &res)
	if !m.applied || res.PublicKey != "02"+strings.Repeat("22", 32) || res.Scheme != "ecdsa-2of3" || len(res.Addresses) == 0 {
		t.Errorf("the recovered ceremony: %+v %+v", m, res)
	}
	if e, _ := r.run.State.Get("c9"); e.State != "done" {
		t.Errorf("the record says %q, want done", e.State)
	}
	// no such keyset: refused
	r = mk()
	if err := r.run.Once(ctx); err != nil || r.exec.calls != 0 {
		t.Fatal(err)
	}
	if m := r.last(); m.applied || !strings.Contains(m.reason, "no such keyset") {
		t.Errorf("no keyset on A: %+v", m)
	}
	// A cannot be asked: no marker, asked again next round
	r = mk()
	r.exec.keysetErr = errors.New("dial: connection refused")
	r.run.Once(ctx)
	r.run.Once(ctx)
	if len(r.src.marks) != 0 || r.exec.asked != 2 {
		t.Errorf("party A unreachable: marks %+v, asked %d", r.src.marks, r.exec.asked)
	}
}

// Guard: a request is used ONCE. A replay of an applied request (the marker lost, the change offered again) does not call the parties again; a restart in the middle of a call (a record
// that says started and no end) refuses instead of running again; a failed ceremony is not retried; the same keyset id in another change is refused; a damaged record stops the start.
func TestRunnerNeverRunsARequestTwice(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	p := payload(t)
	r.add(t, "c1", p, r.a.keys[0], r.a.keys[1])
	if err := r.run.Once(ctx); err != nil || r.exec.calls != 1 {
		t.Fatal(err)
	}
	// replay: the marker "was lost" (the change is offered again): no second call, the result is marked again from the record
	delete(r.src.marked, "c1")
	if err := r.run.Once(ctx); err != nil || r.exec.calls != 1 {
		t.Fatalf("a replay called the parties again (%d calls): %v", r.exec.calls, err)
	}
	if m := r.last(); !m.applied {
		t.Errorf("the replay's marker: %+v", m)
	}
	// the same keyset id in another change
	delete(r.src.marked, "c1")
	r.add(t, "c2", p, r.a.keys[0], r.a.keys[1])
	if err := r.run.Once(ctx); err != nil || r.exec.calls != 1 {
		t.Fatalf("keyset reuse: %v (calls %d)", err, r.exec.calls)
	}
	var found bool
	for _, m := range r.src.marks {
		if m.id == "c2" && !m.applied && strings.Contains(m.reason, "already ran a ceremony for keyset") {
			found = true
		}
	}
	if !found {
		t.Errorf("the same keyset id in another change was not refused: %+v", r.src.marks)
	}
	// a crash in the middle: the record says started; a new runner (the record read from the file) refuses
	r2 := newRig(t)
	p2, _ := NewPayload("ks-crash", "ecdsa-2of3", "", "prod", t0, 30*time.Minute, func(b []byte) error { copy(b, []byte("0123456789abcdef")); return nil })
	r2.add(t, "c9", p2, r2.a.keys[0], r2.a.keys[1])
	if err := r2.run.State.Put(Entry{Change: "c9", Keyset: "ks-crash", State: "started", At: t0}); err != nil {
		t.Fatal(err)
	}
	st, err := OpenState(r2.st)
	if err != nil {
		t.Fatal(err)
	}
	r2.run.State = st
	if err := r2.run.Once(ctx); err != nil || r2.exec.calls != 0 {
		t.Fatalf("after a crash: %v (calls %d)", err, r2.exec.calls)
	}
	if m := r2.last(); m.applied || !strings.Contains(m.reason, "did not record its end") {
		t.Errorf("after a crash: %+v", m)
	}
	// a failed ceremony is marked refused and not run again
	r3 := newRig(t)
	r3.exec.err = errors.New("party B: this authorization was already used")
	r3.add(t, "c3", payload(t), r3.a.keys[0], r3.a.keys[1])
	r3.run.Once(ctx)
	delete(r3.src.marked, "c3")
	r3.run.Once(ctx)
	if r3.exec.calls != 1 {
		t.Errorf("a failed ceremony was run again (%d calls)", r3.exec.calls)
	}
	if m := r3.src.marks[0]; m.applied || !strings.Contains(m.reason, "the ceremony failed") {
		t.Errorf("a failed ceremony's marker: %+v", m)
	}
	// a damaged record stops the start
	bad := filepath.Join(t.TempDir(), "s")
	os.WriteFile(bad, []byte("{not json\n"), 0o600)
	if _, err := OpenState(bad); err == nil {
		t.Error("a damaged record was accepted")
	}
}

// Guard (secrecy): the runner holds no key; what it writes (the record, its log, the marker) holds public data only: no private key, seed or share, and the executor's output is not copied.
func TestRunnerWritesNoSecret(t *testing.T) {
	r := newRig(t)
	r.exec.err = errors.New("boom: -----BEGIN PRIVATE KEY----- AAAA seed=deadbeef")
	r.add(t, "c1", payload(t), r.a.keys[0], r.a.keys[1])
	r.run.Once(context.Background())
	b, _ := os.ReadFile(r.st)
	all := string(b) + r.logs.String() + r.last().reason
	// the executor's error is trimmed text of the tool, not a secret of the runner: the tool never prints one; the runner cuts it anyway
	if len(r.last().reason) > 400 {
		t.Errorf("the reason is %d characters", len(r.last().reason))
	}
	for _, bad := range []string{"seed=", "deadbeef", "PRIVATE KEY", "AAAA"} {
		if strings.Contains(all, bad) {
			t.Errorf("the record, log or marker holds %q: %s", bad, all)
		}
	}
}

// The result the runner marks carries party A's own report of the keyset (the independent read the business side cross-checks), and a failure to ask does not fail the ceremony.
func TestRunnerReportsPartyAKeysetStatus(t *testing.T) {
	r := newRig(t)
	r.exec.keyset = &Result{KeysetID: "ks-abc123", PublicKey: r.exec.pub, Generation: 1, Health: &KeysetHealth{PublicKey: r.exec.pub, Generation: 1, Resolved: true, Scheme: "ecdsa-2of3"}}
	r.add(t, "c1", payload(t), r.a.keys[0], r.a.keys[1])
	if err := r.run.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	var res Result
	json.Unmarshal(r.last().result, &res)
	if res.Health == nil || res.Health.PublicKey != r.exec.pub || !res.Health.Resolved {
		t.Errorf("health in the marked result: %+v", res.Health)
	}
	r2 := newRig(t)
	r2.exec.keysetErr = errors.New("A unreachable")
	r2.add(t, "c1", payload(t), r2.a.keys[0], r2.a.keys[1])
	r2.run.Once(context.Background())
	var res2 Result
	json.Unmarshal(r2.last().result, &res2)
	if !r2.last().applied || res2.Health != nil {
		t.Errorf("a failed report: applied %v, health %+v", r2.last().applied, res2.Health)
	}
	if !strings.Contains(r2.logs.String(), "ALERT party A's keyset report") {
		t.Error("no ALERT for the failed report")
	}
}
