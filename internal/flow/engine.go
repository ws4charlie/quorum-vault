package flow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Defaults of the Engine.
const (
	DefaultLease    = 5 * time.Minute
	DefaultPoll     = time.Second
	DefaultWaitPoll = 2 * time.Second
	// DefaultMaxWaitPoll caps how seldom a long-waiting step is looked at: a step looked at every WaitPoll when it starts waiting is looked at about every
	// half of its age after that, up to this.
	DefaultMaxWaitPoll = time.Minute
	DefaultClaimers    = 4
	// UnknownKindBackoff is how long a flow whose kind this worker does not run is left alone (another worker, of a newer version, may run it).
	UnknownKindBackoff = 30 * time.Second
)

// Hook points of Engine.Hook (tests only; nil in production).
const (
	HookClaimed    = "claimed"     // the flow is leased, nothing of the step has run
	HookEffectDone = "effect_done" // the step's function has returned, its row is not written
	HookCommitted  = "committed"   // the step's row, audit event and the next state are committed
)

// Engine runs the flows of a database: it picks a flow that is due, runs its next step and commits that step's row, its audit event and the flow's next
// state in one transaction, then lets go of the flow. Any number of engines (workers) may run on one database.
//
// Crash safety: a flow is leased for Lease while a worker has it. A worker that dies leaves the lease to run out; another then takes the flow and runs the
// step it was in again, which is why steps are idempotent. What a step did is lost only if the step's own effect is (the commit is one transaction). A
// result that arrives after the lease was lost, or after the flow was cancelled, is dropped.
type Engine struct {
	Pool        *pgxpool.Pool
	Reg         *Registry
	Log         *slog.Logger
	Metrics     *Metrics
	ID          string            // names the worker in the lease; empty: a random one
	Lease       time.Duration     // how long a worker may hold a flow; 0: DefaultLease. It must outlast StepTimeout
	StepTimeout time.Duration     // a step's own limit; 0: four fifths of Lease
	Poll        time.Duration     // how often an idle engine looks for work; 0: DefaultPoll
	WaitPoll    time.Duration     // how often a step that has just started to wait is looked at again; 0: DefaultWaitPoll
	MaxWaitPoll time.Duration     // the longest between two looks at a waiting step; 0: DefaultMaxWaitPoll
	Claimers    int               // flows worked on at once by this worker; 0: DefaultClaimers
	StopGrace   time.Duration     // after Run's context ends, how long running steps may take to finish before their context is cancelled; 0: none
	Unknown     func(kind string) // called when a flow of a kind this worker does not run is found (metrics); may be nil
	// Hook, when set, is called at the HookX points; an error it returns ends the call at once with that error and without letting go of the flow, as a
	// crash of the worker would. Tests use it to kill the worker between steps.
	Hook func(point string, flowID uuid.UUID, step string) error

	unknownSeen  sync.Map // kinds already logged as not run by this worker
	mismatchSeen sync.Map // kind/step already logged for flags that differ from the stored ones
}

func (e *Engine) init() {
	if e.Log == nil {
		e.Log = slog.New(slog.DiscardHandler)
	}
	if e.ID == "" {
		e.ID = "worker-" + uuid.NewString()[:8]
	}
	if e.Lease <= 0 {
		e.Lease = DefaultLease
	}
	if e.StepTimeout <= 0 || e.StepTimeout >= e.Lease {
		e.StepTimeout = e.Lease * 4 / 5
	}
	if e.Poll <= 0 {
		e.Poll = DefaultPoll
	}
	if e.WaitPoll <= 0 {
		e.WaitPoll = DefaultWaitPoll
	}
	if e.MaxWaitPoll < e.WaitPoll {
		e.MaxWaitPoll = max(DefaultMaxWaitPoll, e.WaitPoll)
	}
	if e.Claimers <= 0 {
		e.Claimers = DefaultClaimers
	}
}

// Run works, Claimers flows at a time, until ctx ends. It then lets the steps that run finish (up to StopGrace; after that their context is
// cancelled and they are dropped, to be run again by another worker), gives back every lease this worker still holds, and returns. Steps run on a context
// that ctx's end does not cancel, so a stop does not turn a healthy step into a failed one.
func (e *Engine) Run(ctx context.Context) {
	e.init()
	work, abort := context.WithCancel(context.WithoutCancel(ctx))
	defer abort()
	var wg sync.WaitGroup
	for i := 0; i < e.Claimers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				for ctx.Err() == nil {
					did, err := e.once(work, ctx)
					if err != nil {
						if ctx.Err() == nil {
							e.Log.Error("flow engine", "error", err.Error())
						}
						break
					}
					if !did {
						break
					}
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(e.Poll):
				}
			}
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	<-ctx.Done()
	select {
	case <-done:
	case <-time.After(e.StopGrace):
		abort()
		<-done
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := e.ReleaseAll(rctx); err != nil {
		e.Log.Warn("flow engine: leases not given back; they run out", "error", err.Error())
	}
}

// ReleaseAll gives back every lease this worker holds, so another worker takes those flows at once instead of when the leases run out.
func (e *Engine) ReleaseAll(ctx context.Context) error {
	e.init()
	_, err := e.Pool.Exec(ctx, `UPDATE flows SET lease_owner = NULL, lease_until = NULL, updated_at = now() WHERE lease_owner = $1 AND status IN ('running', 'waiting')`, e.ID)
	return err
}

type claimed struct {
	id                     uuid.UUID
	org, kind, requestedBy string
	params                 json.RawMessage
	status                 string
	now                    time.Time // the database's clock at the claim: every time a step sees comes from it
}

type stepState struct {
	name      string
	irrev     bool
	assisted  bool
	status    string
	attempt   int
	startedAt *time.Time
	result    json.RawMessage
}

// Once advances one flow by one step if any is due, and reports whether it found one.
func (e *Engine) Once(ctx context.Context) (bool, error) { return e.once(ctx, ctx) }

// once is Once with the claim under ctx and the step under work (Run's context, which its stop does not cancel).
func (e *Engine) once(work, ctx context.Context) (bool, error) {
	e.init()
	var c claimed
	err := e.Pool.QueryRow(ctx, `UPDATE flows SET lease_owner = $1, lease_until = now() + make_interval(secs => $2), updated_at = now()
		WHERE id = (SELECT id FROM flows WHERE status IN ('running', 'waiting') AND next_run_at <= now() AND (lease_until IS NULL OR lease_until < now())
		            ORDER BY next_run_at, created_at LIMIT 1 FOR UPDATE SKIP LOCKED)
		RETURNING id, org, kind, params, requested_by, status, now()`, e.ID, e.Lease.Seconds()).Scan(&c.id, &c.org, &c.kind, &c.params, &c.requestedBy, &c.status, &c.now)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, e.advance(work, &c)
}

func (e *Engine) hook(point string, id uuid.UUID, step string) error {
	if e.Hook == nil {
		return nil
	}
	return e.Hook(point, id, step)
}

func (e *Engine) advance(ctx context.Context, c *claimed) error {
	rows, err := e.Pool.Query(ctx, `SELECT name, irreversible, assisted, status, attempt, started_at, result FROM flow_steps WHERE flow_id = $1 ORDER BY seq`, c.id)
	if err != nil {
		return err
	}
	var steps []stepState
	results := map[string]json.RawMessage{}
	for rows.Next() {
		var s stepState
		if err := rows.Scan(&s.name, &s.irrev, &s.assisted, &s.status, &s.attempt, &s.startedAt, &s.result); err != nil {
			rows.Close()
			return err
		}
		steps = append(steps, s)
		if s.status == StepDone {
			results[s.name] = s.result
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	cur := -1
	for i, s := range steps {
		if s.status != StepDone && s.status != StepSkipped {
			cur = i
			break
		}
	}
	if err := e.hook(HookClaimed, c.id, ""); err != nil {
		return err
	}
	if cur < 0 { // nothing left to do (every step is done)
		return e.commit(ctx, c, nil, false, outcome{flowDone: true})
	}
	s := steps[cur]
	kind, ok := e.Reg.Get(c.kind)
	var fn Func
	if ok {
		for _, ks := range kind.Steps {
			if ks.Name == s.name {
				fn = ks.Run
				// the core wrote the step's flags when it created the flow; this worker's definition of the same step must agree (a core and a worker with another environment build
				// another step: an assisted step the worker thinks is automatic would be stuck, or the reverse would skip a confirmation). Logged once per step of a kind.
				if ks.Assisted != s.assisted || ks.Irreversible != s.irrev {
					if _, seen := e.mismatchSeen.LoadOrStore(c.kind+"/"+s.name, true); !seen {
						e.Log.Error("ALERT flow step flags differ between the core that created the flow and this worker (another environment?)", "kind", c.kind, "step", s.name, "flow", c.id.String(),
							"stored_assisted", s.assisted, "worker_assisted", ks.Assisted, "stored_irreversible", s.irrev, "worker_irreversible", ks.Irreversible)
					}
				}
			}
		}
	}
	if fn == nil {
		// Not this worker's kind (an older worker during a rollout, or a kind removed): the flow is not failed, which would be wrong for a flow another worker
		// can run. It is let go and looked at again later; logged once per kind, counted every time.
		if _, seen := e.unknownSeen.LoadOrStore(c.kind, true); !seen {
			e.Log.Warn("flow of a kind this worker does not run is left alone", "kind", c.kind, "flow", c.id.String(), "step", s.name)
		}
		if e.Unknown != nil {
			e.Unknown(c.kind)
		}
		return e.release(ctx, c, UnknownKindBackoff)
	}
	attempt, startedAt := s.attempt, time.Time{}
	if s.startedAt != nil {
		startedAt = *s.startedAt
	}
	if s.status != StepWaiting { // a first run, a retry, or a run that a crashed worker left: start it
		attempt, startedAt, err = e.start(ctx, c, s.name)
		if err != nil {
			return err
		}
		if attempt == 0 { // the flow was cancelled or taken over meanwhile
			return nil
		}
	}
	now := c.now // the database's clock at the claim, or at the step's start when that came later (both are database time)
	if startedAt.After(now) {
		now = startedAt
	}
	began := time.Now()
	in := &In{FlowID: c.id, Org: c.org, Kind: c.kind, RequestedBy: c.requestedBy, Params: c.params, Step: s.name, Attempt: attempt,
		StartedAt: startedAt, Now: now, Results: results, Q: e.Pool}
	for _, st := range steps {
		if st.name == s.name && st.status == StepWaiting {
			in.Note = st.result
		}
	}
	res, runErr := e.run(ctx, fn, in)
	if err := e.hook(HookEffectDone, c.id, s.name); err != nil {
		return err
	}
	var o outcome
	switch {
	case runErr == nil:
		if len(res) == 0 {
			res = json.RawMessage(`null`)
		}
		o = outcome{done: res, last: cur == len(steps)-1, events: in.Events}
	case errors.Is(runErr, ErrNotYet):
		o = outcome{notYet: true}
		var nn *notYetNote
		if errors.As(runErr, &nn) {
			o.note = nn.note
		}
	default:
		var se *StepError
		if errors.As(runErr, &se) {
			o = outcome{failed: se}
		} else {
			e.Log.Error("flow step failed", "flow", c.id.String(), "kind", c.kind, "step", s.name, "error", runErr.Error())
			o = outcome{failed: &StepError{Code: "internal", Message: "the step failed"}}
		}
	}
	o.took = time.Since(began)
	if o.notYet && !startedAt.IsZero() {
		o.waited = c.now.Sub(startedAt)
	}
	if err := e.commit(ctx, c, &s, s.status == StepWaiting, o); err != nil {
		return err
	}
	return e.hook(HookCommitted, c.id, s.name)
}

// run calls a step with its own time limit; a panic is a failure of the step, not of the worker.
func (e *Engine) run(ctx context.Context, fn Func, in *In) (res json.RawMessage, err error) {
	ctx, cancel := context.WithTimeout(ctx, e.StepTimeout)
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return fn(ctx, in)
}

// nextLook is when a waiting step is looked at again: WaitPoll at first, then about half the time it has waited, at most MaxWaitPoll. A step that is woken
// is done, and the next one starts again at WaitPoll.
func (e *Engine) nextLook(waited time.Duration) time.Duration {
	return min(max(waited/2, e.WaitPoll), e.MaxWaitPoll)
}

// release lets go of a flow without changing it, to be looked at again after delay.
func (e *Engine) release(ctx context.Context, c *claimed, delay time.Duration) error {
	_, err := e.Pool.Exec(ctx, `UPDATE flows SET lease_owner = NULL, lease_until = NULL, next_run_at = now() + make_interval(secs => $3), updated_at = now() WHERE id = $1 AND lease_owner = $2`, c.id, e.ID, delay.Seconds())
	return err
}

// holds locks the flow and says whether this worker still holds it (not cancelled, not taken over).
func (e *Engine) holds(ctx context.Context, tx pgx.Tx, c *claimed) (bool, error) {
	var status string
	var owner *string
	if err := tx.QueryRow(ctx, `SELECT status, lease_owner FROM flows WHERE id = $1 FOR UPDATE`, c.id).Scan(&status, &owner); err != nil {
		return false, err
	}
	return (status == FlowRunning || status == FlowWaiting) && owner != nil && *owner == e.ID, nil
}

// start marks the step running (one more attempt) and the flow running. It returns attempt 0 when the flow is no longer this worker's.
func (e *Engine) start(ctx context.Context, c *claimed, step string) (int, time.Time, error) {
	tx, err := e.Pool.Begin(ctx)
	if err != nil {
		return 0, time.Time{}, err
	}
	defer tx.Rollback(ctx)
	ok, err := e.holds(ctx, tx, c)
	if err != nil || !ok {
		return 0, time.Time{}, err
	}
	var attempt int
	var started time.Time
	if err := tx.QueryRow(ctx, `UPDATE flow_steps SET status = 'running', attempt = attempt + 1, started_at = COALESCE(started_at, now()), finished_at = NULL
		WHERE flow_id = $1 AND name = $2 AND status IN ('pending', 'running') RETURNING attempt, started_at`, c.id, step).Scan(&attempt, &started); err != nil {
		return 0, time.Time{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE flows SET status = 'running', current_step = $2, updated_at = now() WHERE id = $1`, c.id, step); err != nil {
		return 0, time.Time{}, err
	}
	return attempt, started, tx.Commit(ctx)
}

type outcome struct {
	done     json.RawMessage // the step finished with this result
	last     bool            // and it was the last step
	notYet   bool            // the step waits
	note     json.RawMessage // and says why (NotYetWith): kept as the step's result while it waits
	failed   *StepError      // the step failed
	flowDone bool            // no step was left: the flow succeeds
	events   []Event         // audit events the step asked for (written with a done step)
	waited   time.Duration   // how long the step has waited (for the next look)
	took     time.Duration
}

// commit writes the end of a turn in one transaction: the step's row, the audit event and the flow's next state.
func (e *Engine) commit(ctx context.Context, c *claimed, s *stepState, wasWaiting bool, o outcome) error {
	tx, err := e.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	ok, err := e.holds(ctx, tx, c)
	if err != nil {
		return err
	}
	if !ok {
		e.Log.Warn("flow step result dropped: the flow was cancelled or taken over", "flow", c.id.String(), "kind", c.kind)
		return nil
	}
	stepName := ""
	if s != nil {
		stepName = s.name
	}
	release := `lease_owner = NULL, lease_until = NULL, updated_at = now()`
	fields := func(m map[string]any) map[string]any {
		m["kind"], m["step"] = c.kind, stepName
		return m
	}
	const actor = "system:flow-worker"
	switch {
	case o.flowDone:
		if _, err := tx.Exec(ctx, `UPDATE flows SET status = 'succeeded', current_step = NULL, `+release+` WHERE id = $1`, c.id); err != nil {
			return err
		}
		if err := Audit(ctx, tx, "console.flow.done", c.id, c.requestedBy, actor, map[string]any{"kind": c.kind}); err != nil {
			return err
		}
	case o.done != nil:
		if tag, err := tx.Exec(ctx, `UPDATE flow_steps SET status = 'done', result = $3, finished_at = now(), error_code = NULL, error_msg = NULL
			WHERE flow_id = $1 AND name = $2 AND status IN ('running', 'waiting')`, c.id, stepName, []byte(o.done)); err != nil || tag.RowsAffected() != 1 {
			return fmt.Errorf("flow step %s: not running (%v)", stepName, err)
		}
		if err := Audit(ctx, tx, "console.flow.step", c.id, c.requestedBy, actor, fields(map[string]any{"outcome": "done", "attempt": s.attempt})); err != nil {
			return err
		}
		for _, ev := range o.events {
			if err := Audit(ctx, tx, ev.Type, c.id, c.requestedBy, actor, ev.Fields); err != nil {
				return err
			}
		}
		if o.last {
			if _, err := tx.Exec(ctx, `UPDATE flows SET status = 'succeeded', current_step = NULL, `+release+` WHERE id = $1`, c.id); err != nil {
				return err
			}
			if err := Audit(ctx, tx, "console.flow.done", c.id, c.requestedBy, actor, map[string]any{"kind": c.kind}); err != nil {
				return err
			}
		} else if _, err := tx.Exec(ctx, `UPDATE flows SET status = 'running', next_run_at = now(), `+release+` WHERE id = $1`, c.id); err != nil {
			return err
		}
	case o.notYet:
		if _, err := tx.Exec(ctx, `UPDATE flow_steps SET status = 'waiting', result = CASE WHEN $3::jsonb IS NULL THEN result ELSE $3::jsonb END WHERE flow_id = $1 AND name = $2 AND status IN ('running', 'waiting')`, c.id, stepName, nullIfEmpty(o.note)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE flows SET status = 'waiting', next_run_at = now() + make_interval(secs => $2), `+release+` WHERE id = $1`, c.id, e.nextLook(o.waited).Seconds()); err != nil {
			return err
		}
		if !wasWaiting { // one event when the step starts to wait, not one per look
			if err := Audit(ctx, tx, "console.flow.step", c.id, c.requestedBy, actor, fields(map[string]any{"outcome": "waiting"})); err != nil {
				return err
			}
		}
	case o.failed != nil:
		if stepName != "" {
			if _, err := tx.Exec(ctx, `UPDATE flow_steps SET status = 'failed', finished_at = now(), result = NULL, error_code = $3, error_msg = $4
				WHERE flow_id = $1 AND name = $2 AND status IN ('pending', 'running', 'waiting')`, c.id, stepName, o.failed.Code, o.failed.Message); err != nil {
				return err
			}
			if err := Audit(ctx, tx, "console.flow.step", c.id, c.requestedBy, actor, fields(map[string]any{"outcome": "failed", "error_code": o.failed.Code})); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE flows SET status = 'failed', `+release+` WHERE id = $1`, c.id); err != nil {
			return err
		}
		if err := Audit(ctx, tx, "console.flow.failed", c.id, c.requestedBy, actor, fields(map[string]any{"error_code": o.failed.Code})); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if e.Metrics != nil && s != nil {
		switch {
		case o.done != nil:
			e.Metrics.observe(c.kind, stepName, o.took, false)
		case o.failed != nil:
			e.Metrics.observe(c.kind, stepName, o.took, true)
		}
	}
	return nil
}

func nullIfEmpty(b json.RawMessage) any {
	if len(b) == 0 {
		return nil
	}
	return []byte(b)
}
