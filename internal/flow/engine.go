package flow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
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
	ID          string        // names the worker in the lease; empty: a random one
	Lease       time.Duration // how long a worker may hold a flow; 0: DefaultLease. It must outlast StepTimeout
	StepTimeout time.Duration // a step's own limit; 0: four fifths of Lease
	Poll        time.Duration // how often an idle engine looks for work; 0: DefaultPoll
	WaitPoll    time.Duration // how often a waiting step is looked at again; 0: DefaultWaitPoll
	// Hook, when set, is called at the HookX points; an error it returns ends the call at once with that error and without letting go of the flow, as a
	// crash of the worker would. Tests use it to kill the worker between steps.
	Hook func(point string, flowID uuid.UUID, step string) error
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
}

// Run works until ctx ends.
func (e *Engine) Run(ctx context.Context) {
	e.init()
	for ctx.Err() == nil {
		for {
			did, err := e.Once(ctx)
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
}

type claimed struct {
	id                     uuid.UUID
	org, kind, requestedBy string
	params                 json.RawMessage
	status                 string
}

type stepState struct {
	name      string
	irrev     bool
	status    string
	attempt   int
	startedAt *time.Time
	result    json.RawMessage
}

// Once advances one flow by one step if any is due, and reports whether it found one.
func (e *Engine) Once(ctx context.Context) (bool, error) {
	e.init()
	var c claimed
	err := e.Pool.QueryRow(ctx, `UPDATE flows SET lease_owner = $1, lease_until = now() + make_interval(secs => $2), updated_at = now()
		WHERE id = (SELECT id FROM flows WHERE status IN ('running', 'waiting') AND next_run_at <= now() AND (lease_until IS NULL OR lease_until < now())
		            ORDER BY next_run_at, created_at LIMIT 1 FOR UPDATE SKIP LOCKED)
		RETURNING id, org, kind, params, requested_by, status`, e.ID, e.Lease.Seconds()).Scan(&c.id, &c.org, &c.kind, &c.params, &c.requestedBy, &c.status)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, e.advance(ctx, &c)
}

func (e *Engine) hook(point string, id uuid.UUID, step string) error {
	if e.Hook == nil {
		return nil
	}
	return e.Hook(point, id, step)
}

func (e *Engine) advance(ctx context.Context, c *claimed) error {
	rows, err := e.Pool.Query(ctx, `SELECT name, irreversible, status, attempt, started_at, result FROM flow_steps WHERE flow_id = $1 ORDER BY seq`, c.id)
	if err != nil {
		return err
	}
	var steps []stepState
	results := map[string]json.RawMessage{}
	for rows.Next() {
		var s stepState
		if err := rows.Scan(&s.name, &s.irrev, &s.status, &s.attempt, &s.startedAt, &s.result); err != nil {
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
			}
		}
	}
	if fn == nil {
		return e.commit(ctx, c, &s, s.status == StepWaiting, outcome{failed: &StepError{Code: "unknown_kind", Message: fmt.Sprintf("this worker does not run %q steps of kind %q", s.name, c.kind)}})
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
	began := time.Now()
	res, runErr := e.run(ctx, fn, &In{FlowID: c.id, Org: c.org, Kind: c.kind, RequestedBy: c.requestedBy, Params: c.params, Step: s.name, Attempt: attempt,
		StartedAt: startedAt, Now: time.Now(), Results: results, Q: e.Pool})
	if err := e.hook(HookEffectDone, c.id, s.name); err != nil {
		return err
	}
	var o outcome
	switch {
	case runErr == nil:
		if len(res) == 0 {
			res = json.RawMessage(`null`)
		}
		o = outcome{done: res, last: cur == len(steps)-1}
	case errors.Is(runErr, ErrNotYet):
		o = outcome{notYet: true}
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
	failed   *StepError      // the step failed
	flowDone bool            // no step was left: the flow succeeds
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
		if _, err := tx.Exec(ctx, `UPDATE flow_steps SET status = 'waiting' WHERE flow_id = $1 AND name = $2 AND status IN ('running', 'waiting')`, c.id, stepName); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE flows SET status = 'waiting', next_run_at = now() + make_interval(secs => $2), `+release+` WHERE id = $1`, c.id, e.WaitPoll.Seconds()); err != nil {
			return err
		}
		if !wasWaiting { // one event when the step starts to wait, not one per look
			if err := Audit(ctx, tx, "console.flow.step", c.id, c.requestedBy, actor, fields(map[string]any{"outcome": "waiting"})); err != nil {
				return err
			}
		}
	case o.failed != nil:
		if stepName != "" {
			if _, err := tx.Exec(ctx, `UPDATE flow_steps SET status = 'failed', finished_at = now(), error_code = $3, error_msg = $4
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
