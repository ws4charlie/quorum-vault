package flow_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/flow/flowtest"
)

const org = "org-1"

type rig struct {
	pool *pgxpool.Pool
	reg  *flow.Registry
}

func newRig(t *testing.T) *rig {
	t.Helper()
	return &rig{pool: dbtest.New(t), reg: flow.NewRegistry(auth.Test)}
}

func (r *rig) engine(mut func(*flow.Engine)) *flow.Engine {
	e := &flow.Engine{Pool: r.pool, Reg: r.reg, WaitPoll: 20 * time.Millisecond, Poll: 10 * time.Millisecond, Lease: 10 * time.Second}
	if mut != nil {
		mut(e)
	}
	return e
}

func (r *rig) create(t *testing.T, kind, key, by, params string) *flow.Flow {
	t.Helper()
	k, ok := r.reg.Get(kind)
	if !ok {
		t.Fatalf("kind %s is not registered", kind)
	}
	p, err := k.Validate(json.RawMessage(params))
	if err != nil {
		t.Fatal(err)
	}
	f, _, err := flow.Create(context.Background(), r.pool, flow.CreateIn{Org: org, RequestedBy: by, Key: key, Kind: k, Params: p})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// drain runs the engine until it finds no flow that is due.
func drain(t *testing.T, e *flow.Engine) {
	t.Helper()
	for i := 0; i < 100; i++ {
		did, err := e.Once(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !did {
			return
		}
	}
	t.Fatal("the engine did not settle")
}

// until runs the engine until the flow has the status.
func until(t *testing.T, r *rig, e *flow.Engine, id uuid.UUID, status string) *flow.Flow {
	t.Helper()
	var f *flow.Flow
	for i := 0; i < 400; i++ {
		if _, err := e.Once(context.Background()); err != nil {
			t.Fatal(err)
		}
		var err error
		if f, err = flow.Get(context.Background(), r.pool, org, id); err != nil {
			t.Fatal(err)
		}
		if f.Status == status {
			return f
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("flow is %s, want %s", f.Status, status)
	return nil
}

// audit counts the console.flow.* events of a flow by type (and, for steps, by step and outcome).
func (r *rig) audit(t *testing.T, id uuid.UUID) map[string]int {
	t.Helper()
	rows, err := r.pool.Query(context.Background(), `SELECT payload->>'type', coalesce(payload->>'step', ''), coalesce(payload->>'outcome', '') FROM outbox WHERE topic = 'qv.audit' AND payload->>'flow_id' = $1`, id.String())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var typ, step, outc string
		if err := rows.Scan(&typ, &step, &outc); err != nil {
			t.Fatal(err)
		}
		k := typ
		if step != "" {
			k += "/" + step
		}
		if outc != "" {
			k += "/" + outc
		}
		out[k]++
	}
	return out
}

func stepStatuses(f *flow.Flow) map[string]string {
	m := map[string]string{}
	for _, s := range f.Steps {
		m[s.Name] = s.Status
	}
	return m
}

func TestNoopRunsToSucceeded(t *testing.T) {
	r := newRig(t)
	f := r.create(t, "noop", "k1", "alice", `{}`)
	if f.Status != flow.FlowRunning || len(f.Steps) != 3 {
		t.Fatalf("new flow: %s, %d steps", f.Status, len(f.Steps))
	}
	for _, s := range f.Steps {
		if s.Status != flow.StepPending {
			t.Errorf("step %s starts %s", s.Name, s.Status)
		}
	}
	f = until(t, r, r.engine(nil), f.ID, flow.FlowSucceeded)
	for _, s := range f.Steps {
		if s.Status != flow.StepDone || s.Attempt != 1 || s.StartedAt == nil || s.FinishedAt == nil || len(s.Result) == 0 {
			t.Errorf("step %+v", s)
		}
	}
	if f.CurrentStep != nil {
		t.Errorf("current_step %q after success", *f.CurrentStep)
	}
	a := r.audit(t, f.ID)
	want := map[string]int{"console.flow.created": 1, "console.flow.step/prepare/done": 1, "console.flow.step/wait/done": 1, "console.flow.step/finish/done": 1, "console.flow.done": 1}
	if len(a) != len(want) {
		t.Errorf("audit events %v, want %v", a, want)
	}
	for k, n := range want {
		if a[k] != n {
			t.Errorf("audit %s = %d, want %d (%v)", k, a[k], n, a)
		}
	}
}

// Guard: the same Idempotency-Key with the same body is the same flow; with another body it is refused. The key is per person.
func TestIdempotency(t *testing.T) {
	r := newRig(t)
	k, _ := r.reg.Get("noop")
	mk := func(by, key, params string) (*flow.Flow, bool, error) {
		p, err := k.Validate(json.RawMessage(params))
		if err != nil {
			t.Fatal(err)
		}
		return flow.Create(context.Background(), r.pool, flow.CreateIn{Org: org, RequestedBy: by, Key: key, Kind: k, Params: p})
	}
	a, created, err := mk("alice", "key", `{"wait_seconds": 5}`)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	b, created, err := mk("alice", "key", `{ "wait_seconds":5 }`)
	if err != nil || created || b.ID != a.ID {
		t.Errorf("same key and body: %v created=%v same=%v", err, created, b != nil && b.ID == a.ID)
	}
	if _, _, err := mk("alice", "key", `{"wait_seconds": 6}`); !errors.Is(err, flow.ErrIdempotencyConflict) {
		t.Errorf("same key, other body: %v, want ErrIdempotencyConflict", err)
	}
	c, created, err := mk("bob", "key", `{"wait_seconds": 6}`)
	if err != nil || !created || c.ID == a.ID {
		t.Errorf("another person's key: %v %v", err, created)
	}
	var n int
	if err := r.pool.QueryRow(context.Background(), `SELECT count(*) FROM flows`).Scan(&n); err != nil || n != 2 {
		t.Errorf("%d flows, want 2 (%v)", n, err)
	}
	if got := r.audit(t, a.ID)["console.flow.created"]; got != 1 {
		t.Errorf("created events for the repeated request: %d", got)
	}
	// concurrent requests with one key make one flow
	var wg sync.WaitGroup
	ids := make(chan uuid.UUID, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if f, _, err := mk("carol", "race", `{}`); err == nil {
				ids <- f.ID
			} else {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	close(ids)
	seen := map[uuid.UUID]bool{}
	for id := range ids {
		seen[id] = true
	}
	if len(seen) != 1 {
		t.Errorf("8 concurrent requests with one key made %d flows", len(seen))
	}
}

var errCrash = errors.New("simulated crash")

// Guard: kill the worker at any point; another worker finishes the flow once, with one audit event per step. The step whose effect ran when the worker
// died runs again (steps are idempotent); what is recorded does not repeat.
func TestCrashAndResume(t *testing.T) {
	for _, point := range []string{flow.HookClaimed, flow.HookEffectDone, flow.HookCommitted} {
		for _, step := range []string{"one", "two", "three"} {
			if point == flow.HookClaimed && step != "one" {
				continue // a claim has no step: crash at the first one
			}
			t.Run(point+"/"+step, func(t *testing.T) {
				r := newRig(t)
				var runs sync.Map // step -> *atomic.Int32
				count := func(name string) flow.Func {
					return func(context.Context, *flow.In) (json.RawMessage, error) {
						c, _ := runs.LoadOrStore(name, new(atomic.Int32))
						c.(*atomic.Int32).Add(1)
						return json.RawMessage(`{"n":1}`), nil
					}
				}
				if err := r.reg.Register(flowtest.Kind("crashy", flowtest.Step{Name: "one", Fn: count("one")}, flowtest.Step{Name: "two", Fn: count("two")}, flowtest.Step{Name: "three", Fn: count("three")})); err != nil {
					t.Fatal(err)
				}
				f := r.create(t, "crashy", "k", "alice", `{}`)
				crashed := false
				dying := r.engine(func(e *flow.Engine) {
					e.ID, e.Lease = "dying", 300*time.Millisecond
					e.Hook = func(p string, _ uuid.UUID, s string) error {
						if !crashed && p == point && (p == flow.HookClaimed || s == step) {
							crashed = true
							return errCrash
						}
						return nil
					}
				})
				// the dying worker works until it crashes
				for i := 0; i < 10 && !crashed; i++ {
					if _, err := dying.Once(context.Background()); err != nil {
						if !errors.Is(err, errCrash) {
							t.Fatal(err)
						}
					}
				}
				if !crashed {
					t.Fatal("the crash point was not reached")
				}
				time.Sleep(350 * time.Millisecond) // its lease runs out
				f = until(t, r, r.engine(func(e *flow.Engine) { e.ID = "second" }), f.ID, flow.FlowSucceeded)
				a := r.audit(t, f.ID)
				for _, s := range []string{"one", "two", "three"} {
					if a["console.flow.step/"+s+"/done"] != 1 {
						t.Errorf("step %s: %d done events, want 1 (%v)", s, a["console.flow.step/"+s+"/done"], a)
					}
				}
				if a["console.flow.done"] != 1 || a["console.flow.created"] != 1 {
					t.Errorf("flow events %v", a)
				}
				for _, s := range f.Steps {
					if s.Status != flow.StepDone {
						t.Errorf("step %s is %s", s.Name, s.Status)
					}
				}
			})
		}
	}
}

// The status of a flow whose worker died mid-step: the step's effect can run twice, the record shows the second attempt.
func TestCrashMidStepRunsItAgain(t *testing.T) {
	r := newRig(t)
	var runs atomic.Int32
	r.reg.Register(flowtest.Kind("mid", flowtest.Step{Name: "only", Fn: func(context.Context, *flow.In) (json.RawMessage, error) {
		runs.Add(1)
		return json.RawMessage(`{}`), nil
	}}))
	f := r.create(t, "mid", "k", "alice", `{}`)
	dying := r.engine(func(e *flow.Engine) {
		e.Lease = 300 * time.Millisecond
		e.Hook = func(p string, _ uuid.UUID, _ string) error {
			if p == flow.HookEffectDone {
				return errCrash
			}
			return nil
		}
	})
	if _, err := dying.Once(context.Background()); !errors.Is(err, errCrash) {
		t.Fatal(err)
	}
	g, _ := flow.Get(context.Background(), r.pool, org, f.ID)
	if g.Steps[0].Status != flow.StepRunning || g.Status != flow.FlowRunning {
		t.Fatalf("after the crash: flow %s step %s", g.Status, g.Steps[0].Status)
	}
	if did, _ := r.engine(nil).Once(context.Background()); did {
		t.Fatal("another worker took the flow before the lease ran out")
	}
	time.Sleep(350 * time.Millisecond)
	f = until(t, r, r.engine(nil), f.ID, flow.FlowSucceeded)
	if f.Steps[0].Attempt != 2 || runs.Load() != 2 {
		t.Errorf("attempt %d, effect runs %d, want 2 and 2", f.Steps[0].Attempt, runs.Load())
	}
}

// A waiting step is moved by data, not by the browser: it waits while the row is missing (one audit event however often it is looked at) and goes on
// when the row appears, even for a worker that did not see it wait.
func TestWaitingStepWakesOnData(t *testing.T) {
	r := newRig(t)
	wait := func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
		var ok bool
		var addr string
		if err := json.Unmarshal(in.Params, &addr); err != nil {
			return nil, err
		}
		if err := in.Q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM wallet_balances WHERE address = $1)`, addr).Scan(&ok); err != nil {
			return nil, err
		}
		if !ok {
			return nil, flow.ErrNotYet
		}
		return json.RawMessage(`{"seen":true}`), nil
	}
	r.reg.Register(flowtest.Kind("funded", flowtest.Step{Name: "start"}, flowtest.Step{Name: "await_funding", Fn: wait}, flowtest.Step{Name: "end"}))
	f := r.create(t, "funded", "k", "alice", `"0xfund"`)
	e := r.engine(nil)
	for i := 0; i < 6; i++ {
		e.Once(context.Background())
		time.Sleep(25 * time.Millisecond)
	}
	g, _ := flow.Get(context.Background(), r.pool, org, f.ID)
	if g.Status != flow.FlowWaiting || stepStatuses(g)["await_funding"] != flow.StepWaiting || g.CurrentStep == nil || *g.CurrentStep != "await_funding" {
		t.Fatalf("flow %s steps %v", g.Status, stepStatuses(g))
	}
	if n := r.audit(t, f.ID)["console.flow.step/await_funding/waiting"]; n != 1 {
		t.Errorf("%d waiting events after several looks, want 1", n)
	}
	if g.Steps[1].Attempt != 1 {
		t.Errorf("attempt %d: looking again is not a new attempt", g.Steps[1].Attempt)
	}
	if _, err := r.pool.Exec(context.Background(), `INSERT INTO wallet_balances (address, asset, amount, as_of_block) VALUES ('0xfund', 'ETH', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	f = until(t, r, r.engine(func(e *flow.Engine) { e.ID = "other" }), f.ID, flow.FlowSucceeded)
	if stepStatuses(f)["await_funding"] != flow.StepDone {
		t.Errorf("%v", stepStatuses(f))
	}
}

// A noop wait step with wait_seconds waits for the time, counted from when it started.
func TestNoopWaitTimer(t *testing.T) {
	r := newRig(t)
	f := r.create(t, "noop", "k", "alice", `{"wait_seconds": 1}`)
	e := r.engine(nil)
	start := time.Now()
	if g := until(t, r, e, f.ID, flow.FlowWaiting); stepStatuses(g)["wait"] != flow.StepWaiting {
		t.Fatalf("%v", stepStatuses(g))
	}
	until(t, r, e, f.ID, flow.FlowSucceeded)
	if d := time.Since(start); d < 900*time.Millisecond {
		t.Errorf("finished after %v, before the 1 s wait", d)
	}
}

// Guard: retry applies only to a failed step; a retried step runs again and the flow goes on.
func TestRetryOnlyFailed(t *testing.T) {
	r := newRig(t)
	var fails atomic.Int32
	fails.Store(1)
	r.reg.Register(flowtest.Kind("flaky", flowtest.Step{Name: "a"}, flowtest.Step{Name: "b", Fn: flowtest.Fail(func() bool { return fails.Add(-1) >= 0 })}, flowtest.Step{Name: "c"}))
	f := r.create(t, "flaky", "k", "alice", `{}`)
	ctx := context.Background()
	for _, step := range []string{"a", "b"} { // nothing has failed yet
		if _, err := flow.Retry(ctx, r.pool, org, f.ID, step, "alice"); !errors.Is(err, flow.ErrStepNotFailed) {
			t.Errorf("retry of %s before any failure: %v", step, err)
		}
	}
	e := r.engine(nil)
	f = until(t, r, e, f.ID, flow.FlowFailed)
	st := stepStatuses(f)
	if st["a"] != flow.StepDone || st["b"] != flow.StepFailed || st["c"] != flow.StepPending {
		t.Fatalf("%v", st)
	}
	if f.Steps[1].ErrorCode == nil || *f.Steps[1].ErrorCode != "boom" {
		t.Errorf("error code %v", f.Steps[1].ErrorCode)
	}
	if did, _ := e.Once(ctx); did {
		t.Error("the engine worked on a failed flow")
	}
	if _, err := flow.Retry(ctx, r.pool, org, f.ID, "a", "alice"); !errors.Is(err, flow.ErrStepNotFailed) {
		t.Errorf("retry of a done step: %v", err)
	}
	if _, err := flow.Retry(ctx, r.pool, org, f.ID, "nope", "alice"); !errors.Is(err, flow.ErrStepNotFound) {
		t.Errorf("retry of an unknown step: %v", err)
	}
	if _, err := flow.Retry(ctx, r.pool, "other-org", f.ID, "b", "alice"); !errors.Is(err, flow.ErrNotFound) {
		t.Errorf("retry in another org: %v", err)
	}
	g, err := flow.Retry(ctx, r.pool, org, f.ID, "b", "bob")
	if err != nil || g.Status != flow.FlowRunning || stepStatuses(g)["b"] != flow.StepPending || g.Steps[1].ErrorCode != nil {
		t.Fatalf("retry: %v %+v", err, g)
	}
	f = until(t, r, e, f.ID, flow.FlowSucceeded)
	if f.Steps[1].Attempt != 2 {
		t.Errorf("attempt %d, want 2", f.Steps[1].Attempt)
	}
	a := r.audit(t, f.ID)
	if a["console.flow.step/b/failed"] != 1 || a["console.flow.failed/b"] != 1 || a["console.flow.step_retried/b"] != 1 || a["console.flow.step/b/done"] != 1 {
		t.Errorf("audit %v", a)
	}
	if _, err := flow.Retry(ctx, r.pool, org, f.ID, "b", "bob"); !errors.Is(err, flow.ErrStepNotFailed) {
		t.Errorf("retry after success: %v", err)
	}
}

// A step that returns another error than a StepError fails with code "internal" and no detail.
func TestPlainErrorIsInternal(t *testing.T) {
	r := newRig(t)
	r.reg.Register(flowtest.Kind("plain", flowtest.Step{Name: "a", Fn: func(context.Context, *flow.In) (json.RawMessage, error) {
		return nil, errors.New("dial tcp 10.1.2.3: secret detail")
	}}))
	f := until(t, r, r.engine(nil), r.create(t, "plain", "k", "alice", `{}`).ID, flow.FlowFailed)
	if c, m := f.Steps[0].ErrorCode, f.Steps[0].ErrorMsg; c == nil || *c != "internal" || m == nil || *m != "the step failed" {
		t.Errorf("%v %v", c, m)
	}
}

// Guard: cancel is allowed until an irreversible step has started; after that it is refused, whatever the flow's state.
func TestCancel(t *testing.T) {
	r := newRig(t)
	var hold atomic.Bool
	hold.Store(true)
	gate := func(context.Context, *flow.In) (json.RawMessage, error) {
		if hold.Load() {
			return nil, flow.ErrNotYet
		}
		return json.RawMessage(`{}`), nil
	}
	r.reg.Register(flowtest.Kind("irrev", flowtest.Step{Name: "prepare", Fn: gate}, flowtest.Step{Name: "commit", Irreversible: true}, flowtest.Step{Name: "after", Fn: gate}))
	ctx := context.Background()
	e := r.engine(nil)

	// before the irreversible step: cancelled, steps skipped, the worker leaves it alone
	f := r.create(t, "irrev", "k1", "alice", `{}`)
	until(t, r, e, f.ID, flow.FlowWaiting)
	g, err := flow.Cancel(ctx, r.pool, org, f.ID, "bob")
	if err != nil || g.Status != flow.FlowCancelled {
		t.Fatalf("cancel: %v %+v", err, g)
	}
	for _, s := range g.Steps {
		if s.Status != flow.StepSkipped {
			t.Errorf("step %s is %s after cancel", s.Name, s.Status)
		}
	}
	if did, _ := e.Once(ctx); did {
		t.Error("the engine worked on a cancelled flow")
	}
	if g, err := flow.Cancel(ctx, r.pool, org, f.ID, "bob"); err != nil || g.Status != flow.FlowCancelled {
		t.Errorf("cancelling twice: %v", err)
	}
	if a := r.audit(t, f.ID); a["console.flow.cancelled"] != 1 {
		t.Errorf("cancel events %v", a)
	}
	if _, err := flow.Cancel(ctx, r.pool, "other-org", f.ID, "bob"); !errors.Is(err, flow.ErrNotFound) {
		t.Errorf("cancel in another org: %v", err)
	}

	// after it: refused, and the flow goes on
	hold.Store(true)
	f2 := r.create(t, "irrev", "k2", "alice", `{}`)
	until(t, r, e, f2.ID, flow.FlowWaiting)
	hold.Store(false)
	until(t, r, e, f2.ID, flow.FlowSucceeded) // all three done
	if _, err := flow.Cancel(ctx, r.pool, org, f2.ID, "bob"); !errors.Is(err, flow.ErrFinished) {
		t.Errorf("cancel of a succeeded flow: %v", err)
	}
	hold.Store(true)
	f3 := r.create(t, "irrev", "k3", "alice", `{}`)
	until(t, r, e, f3.ID, flow.FlowWaiting) // at prepare
	hold.Store(false)
	for i := 0; i < 60; i++ { // run until `after` waits (hold is false again only for prepare): set hold before after
		e.Once(ctx)
		g, _ := flow.Get(ctx, r.pool, org, f3.ID)
		if stepStatuses(g)["commit"] == flow.StepDone {
			hold.Store(true)
		}
		if g.Status == flow.FlowWaiting && stepStatuses(g)["after"] == flow.StepWaiting {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	g, _ = flow.Get(ctx, r.pool, org, f3.ID)
	if stepStatuses(g)["commit"] != flow.StepDone || g.Status != flow.FlowWaiting {
		t.Fatalf("setup: %s %v", g.Status, stepStatuses(g))
	}
	if _, err := flow.Cancel(ctx, r.pool, org, f3.ID, "bob"); !errors.Is(err, flow.ErrIrreversible) {
		t.Errorf("cancel after an irreversible step: %v, want ErrIrreversible", err)
	}
	g, _ = flow.Get(ctx, r.pool, org, f3.ID)
	if g.Status != flow.FlowWaiting || stepStatuses(g)["after"] != flow.StepWaiting {
		t.Errorf("the refused cancel changed the flow: %s %v", g.Status, stepStatuses(g))
	}
}

// A cancel that arrives while a step runs wins: the step's result is dropped.
func TestCancelDuringStepDropsTheResult(t *testing.T) {
	r := newRig(t)
	r.reg.Register(flowtest.Kind("slow", flowtest.Step{Name: "a"}, flowtest.Step{Name: "b"}))
	f := r.create(t, "slow", "k", "alice", `{}`)
	e := r.engine(func(e *flow.Engine) {
		e.Hook = func(p string, id uuid.UUID, s string) error {
			if p == flow.HookEffectDone && s == "a" {
				_, err := flow.Cancel(context.Background(), r.pool, org, id, "bob")
				return err
			}
			return nil
		}
	})
	if _, err := e.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	g, _ := flow.Get(context.Background(), r.pool, org, f.ID)
	if g.Status != flow.FlowCancelled || stepStatuses(g)["a"] != flow.StepSkipped {
		t.Errorf("%s %v", g.Status, stepStatuses(g))
	}
	if a := r.audit(t, f.ID); a["console.flow.step/a/done"] != 0 {
		t.Errorf("a dropped result has an audit event: %v", a)
	}
}

// Several workers on one database run each step of each flow once.
func TestManyWorkers(t *testing.T) {
	r := newRig(t)
	var ids []uuid.UUID
	for i := 0; i < 15; i++ {
		ids = append(ids, r.create(t, "noop", "k"+string(rune('a'+i)), "alice", `{}`).ID)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		e := r.engine(nil)
		wg.Add(1)
		go func() { defer wg.Done(); e.Run(ctx) }()
	}
	deadline := time.Now().Add(20 * time.Second)
	for _, id := range ids {
		for {
			f, _ := flow.Get(context.Background(), r.pool, org, id)
			if f.Status == flow.FlowSucceeded {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("flow %s is %s", id, f.Status)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	cancel()
	wg.Wait()
	for _, id := range ids {
		a := r.audit(t, id)
		for _, s := range []string{"prepare", "wait", "finish"} {
			if a["console.flow.step/"+s+"/done"] != 1 {
				t.Errorf("flow %s step %s: %d events", id, s, a["console.flow.step/"+s+"/done"])
			}
		}
	}
}

func TestListPagesAndFilters(t *testing.T) {
	r := newRig(t)
	for i := 0; i < 5; i++ {
		r.create(t, "noop", "k"+string(rune('a'+i)), "alice", `{}`)
	}
	e := r.engine(nil)
	drain(t, e)
	r.create(t, "noop", "kz", "alice", `{"wait_seconds": 60}`)
	var seen []uuid.UUID
	var after *flow.Pos
	for {
		fl, more, err := flow.List(context.Background(), r.pool, flow.ListIn{Org: org, Limit: 4, After: after})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fl {
			seen = append(seen, f.ID)
			if len(f.Steps) != 3 {
				t.Errorf("list item has %d steps", len(f.Steps))
			}
		}
		if !more {
			break
		}
		l := fl[len(fl)-1]
		after = &flow.Pos{Micros: l.CreatedAt.UnixMicro(), ID: l.ID}
	}
	if len(seen) != 6 {
		t.Errorf("paged over %d flows, want 6", len(seen))
	}
	if fl, _, _ := flow.List(context.Background(), r.pool, flow.ListIn{Org: org, Status: flow.FlowSucceeded, Limit: 50}); len(fl) != 5 {
		t.Errorf("succeeded: %d", len(fl))
	}
	if fl, _, _ := flow.List(context.Background(), r.pool, flow.ListIn{Org: "other", Limit: 50}); len(fl) != 0 {
		t.Errorf("another org sees %d", len(fl))
	}
}

func TestMetrics(t *testing.T) {
	r := newRig(t)
	var m flow.Metrics
	m.Use(r.pool)
	r.reg.Register(flowtest.Kind("bad", flowtest.Step{Name: "x", Fn: flowtest.Fail(func() bool { return true })}))
	r.create(t, "noop", "k1", "alice", `{}`)
	r.create(t, "bad", "k2", "alice", `{}`)
	drain(t, r.engine(func(e *flow.Engine) { e.Metrics = &m }))
	var b stringsBuilder
	m.Write(&b)
	for _, want := range []string{`qv_flows{kind="noop",status="succeeded"} 1`, `qv_flows{kind="bad",status="failed"} 1`, `qv_flow_step_failures_total{kind="bad",step="x"} 1`,
		`qv_flow_step_duration_seconds_count{kind="noop",step="prepare"} 1`, `qv_flows_metrics_error 0`} {
		if !contains(b.String(), want) {
			t.Errorf("metrics lack %q:\n%s", want, b.String())
		}
	}
}

func TestRegistry(t *testing.T) {
	if _, ok := flow.NewRegistry(auth.Production).Get("noop"); ok {
		t.Error("noop exists in production")
	}
	if _, ok := flow.NewRegistry("").Get("noop"); ok {
		t.Error("noop exists in an unset environment")
	}
	for _, env := range []auth.Environment{auth.Dev, auth.Test} {
		if _, ok := flow.NewRegistry(env).Get("noop"); !ok {
			t.Errorf("noop is missing in %s", env)
		}
	}
	reg := flow.NewRegistry(auth.Test)
	if err := reg.Register(flowtest.Kind("noop", flowtest.Step{Name: "a"})); err == nil {
		t.Error("a kind registered twice")
	}
	if err := reg.Register(flowtest.Kind("Bad Name", flowtest.Step{Name: "a"})); err == nil {
		t.Error("a bad kind name")
	}
	if err := reg.Register(flowtest.Kind("dup", flowtest.Step{Name: "a"}, flowtest.Step{Name: "a"})); err == nil {
		t.Error("a repeated step name")
	}
	k, _ := reg.Get("noop")
	for _, p := range []string{`{"wait_seconds": -1}`, `{"wait_seconds": 3601}`, `{"nope": 1}`, `[]`, `"x"`} {
		if _, err := k.Validate(json.RawMessage(p)); err == nil {
			t.Errorf("noop params %s accepted", p)
		}
	}
}

type stringsBuilder struct{ b []byte }

func (s *stringsBuilder) Write(p []byte) (int, error) { s.b = append(s.b, p...); return len(p), nil }
func (s *stringsBuilder) String() string              { return string(s.b) }

func contains(s, sub string) bool { return strings.Contains(s, sub) }

// Guard: an irreversible step that does its effect and then waits has started (the engine marks it running before its first look), so cancel is refused.
func TestCancelRefusedWhileAnIrreversibleStepWaits(t *testing.T) {
	r := newRig(t)
	effects := atomic.Int32{}
	r.reg.Register(flowtest.Kind("ceremony", flowtest.Step{Name: "dkg", Irreversible: true, Fn: func(context.Context, *flow.In) (json.RawMessage, error) {
		effects.Add(1) // the irreversible effect, then it waits for its result to show
		return nil, flow.ErrNotYet
	}}, flowtest.Step{Name: "after"}))
	f := r.create(t, "ceremony", "k", "alice", `{}`)
	e := r.engine(nil)
	until(t, r, e, f.ID, flow.FlowWaiting)
	if g, _ := flow.Get(context.Background(), r.pool, org, f.ID); stepStatuses(g)["dkg"] != flow.StepWaiting {
		t.Fatalf("%v", stepStatuses(g))
	}
	if _, err := flow.Cancel(context.Background(), r.pool, org, f.ID, "bob"); !errors.Is(err, flow.ErrIrreversible) {
		t.Fatalf("cancel while the irreversible step waits: %v, want ErrIrreversible", err)
	}
	if g, _ := flow.Get(context.Background(), r.pool, org, f.ID); g.Status != flow.FlowWaiting {
		t.Errorf("the refused cancel changed the flow to %s", g.Status)
	}
	if effects.Load() < 1 {
		t.Error("the effect did not run")
	}
}

// A worker that does not run a flow's kind leaves it alone: not failed, not changed, looked at again later, counted.
func TestUnknownKindIsLeftAlone(t *testing.T) {
	r := newRig(t)
	r.reg.Register(flowtest.Kind("newer", flowtest.Step{Name: "a"}))
	f := r.create(t, "newer", "k", "alice", `{}`)
	var seen atomic.Int32
	old := &flow.Engine{Pool: r.pool, Reg: flow.NewRegistry(auth.Test), Unknown: func(string) { seen.Add(1) }}
	did, err := old.Once(context.Background())
	if err != nil || !did {
		t.Fatalf("%v %v", did, err)
	}
	g, _ := flow.Get(context.Background(), r.pool, org, f.ID)
	if g.Status != flow.FlowRunning || g.Steps[0].Status != flow.StepPending || seen.Load() != 1 {
		t.Errorf("flow %s step %s seen %d", g.Status, g.Steps[0].Status, seen.Load())
	}
	if did, _ := old.Once(context.Background()); did {
		t.Error("the old worker looked again at once (no back-off)")
	}
	// a worker that has the kind takes it when the delay is over
	if _, err := r.pool.Exec(context.Background(), `UPDATE flows SET next_run_at = now()`); err != nil {
		t.Fatal(err)
	}
	until(t, r, r.engine(nil), f.ID, flow.FlowSucceeded)
	if n := r.audit(t, f.ID)["console.flow.failed"]; n != 0 {
		t.Errorf("a failed event for an unknown kind: %d", n)
	}
}

// A stopping worker finishes its step (inside the grace) and gives its leases back, so another worker takes the flow at once; a step that is still running
// when the grace ends is cancelled and its flow is given back as well.
func TestStopGivesLeasesBack(t *testing.T) {
	r := newRig(t)
	started := make(chan struct{}, 1)
	r.reg.Register(flowtest.Kind("slowstep", flowtest.Step{Name: "a", Fn: func(ctx context.Context, _ *flow.In) (json.RawMessage, error) {
		started <- struct{}{}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(300 * time.Millisecond):
			return json.RawMessage(`{}`), nil
		}
	}}, flowtest.Step{Name: "b"}))
	stop := func(name string, grace time.Duration, wantStepDone bool) {
		f := r.create(t, "slowstep", name, "alice", `{}`)
		a := r.engine(func(e *flow.Engine) { e.ID, e.Lease, e.StopGrace = "a-"+name, time.Minute, grace })
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { a.Run(ctx); close(done) }()
		<-started
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Run did not return")
		}
		g, _ := flow.Get(context.Background(), r.pool, org, f.ID)
		if got := stepStatuses(g)["a"] == flow.StepDone; got != wantStepDone {
			t.Errorf("%s: step a done = %v, want %v (%v)", name, got, wantStepDone, stepStatuses(g))
		}
		var owner *string
		if err := r.pool.QueryRow(context.Background(), `SELECT lease_owner FROM flows WHERE id = $1`, f.ID).Scan(&owner); err != nil || owner != nil {
			t.Errorf("%s: the lease is still held by %v (%v)", name, owner, err)
		}
		// another worker takes the flow at once (the first's lease was a minute)
		b := r.engine(func(e *flow.Engine) { e.ID = "b-" + name })
		if did, err := b.Once(context.Background()); err != nil || !did {
			t.Errorf("%s: the other worker found nothing to take: %v %v", name, did, err)
		}
	}
	stop("grace", 5*time.Second, true)
	stop("abort", 50*time.Millisecond, false)
}

// Waiting steps are looked at less and less often, up to a cap.
func TestWaitBackoff(t *testing.T) {
	e := &flow.Engine{WaitPoll: 2 * time.Second, MaxWaitPoll: time.Minute}
	for waited, want := range map[time.Duration]time.Duration{0: 2 * time.Second, 3 * time.Second: 2 * time.Second, 20 * time.Second: 10 * time.Second, time.Hour: time.Minute} {
		if got := e.NextLook(waited); got != want {
			t.Errorf("waited %v: next look in %v, want %v", waited, got, want)
		}
	}
}

// A step is given the database's clock, the one that stamped its start.
func TestStepSeesTheDatabaseClock(t *testing.T) {
	r := newRig(t)
	var skew atomic.Int64
	r.reg.Register(flowtest.Kind("clock", flowtest.Step{Name: "a", Fn: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
		var dbnow time.Time
		if err := in.Q.QueryRow(ctx, `SELECT now()`).Scan(&dbnow); err != nil {
			return nil, err
		}
		skew.Store(int64(dbnow.Sub(in.Now)))
		return nil, nil
	}}))
	until(t, r, r.engine(nil), r.create(t, "clock", "k", "alice", `{}`).ID, flow.FlowSucceeded)
	if d := time.Duration(skew.Load()); d < 0 || d > 2*time.Second {
		t.Errorf("In.Now is %v off the database's now()", d)
	}
}
