package flow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/outbox"
)

// What the store refuses with. The console API maps each to its stable code.
var (
	ErrNotFound            = errors.New("flow: no such flow")
	ErrStepNotFound        = errors.New("flow: the flow has no such step")
	ErrIdempotencyConflict = errors.New("flow: the Idempotency-Key was used with another request")
	ErrStepNotFailed       = errors.New("flow: only a failed step can be retried")
	ErrFinished            = errors.New("flow: the flow is finished")
	ErrNotRequester        = errors.New("flow: only the person who started the flow, or a console-admin, can cancel it")
	ErrIrreversible        = errors.New("flow: an irreversible step has started, so the flow can no longer be cancelled")
	ErrStepNotAssisted     = errors.New("flow: the step is not an assisted step, so there is nothing to confirm")
	ErrStepNotWaiting      = errors.New("flow: the step is not waiting for a confirmation (it has not started, or it is over)")
)

// Step is one row of flow_steps as the console shows it.
type StepRow struct {
	Seq          int             `json:"seq"`
	Name         string          `json:"name"`
	Status       string          `json:"status"`
	Irreversible bool            `json:"irreversible"`
	Assisted     bool            `json:"assisted"`
	Attempt      int             `json:"attempt"`
	StartedAt    *time.Time      `json:"started_at"`
	FinishedAt   *time.Time      `json:"finished_at"`
	Result       json.RawMessage `json:"result"`
	ErrorCode    *string         `json:"error_code"`
	ErrorMsg     *string         `json:"error_msg"`
}

// Flow is a flow as the console shows it.
type Flow struct {
	ID          uuid.UUID       `json:"id"`
	Org         string          `json:"org"`
	Kind        string          `json:"kind"`
	Params      json.RawMessage `json:"params"`
	RequestedBy string          `json:"requested_by"`
	Status      string          `json:"status"`
	CurrentStep *string         `json:"current_step"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
	Steps       []StepRow       `json:"steps"`
}

// CreateIn is a request to start a flow. Params are what Kind.Validate returned.
type CreateIn struct {
	Org, RequestedBy, Key string
	Kind                  *Kind
	Params                json.RawMessage
}

// Hash is the fingerprint of a request that the idempotency check compares: the kind and the params in canonical form (keys sorted), so the same
// request in another key order or spacing is the same request.
func Hash(kind string, params json.RawMessage) ([]byte, error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(params))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	c, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(append([]byte(kind+"\x00"), c...))
	return h[:], nil
}

// Audit writes a console.flow.* event to the audit outbox inside tx. Every event carries flow_id and requested_by.
func Audit(ctx context.Context, tx pgx.Tx, typ string, flowID uuid.UUID, requestedBy, actor string, fields map[string]any) error {
	p := map[string]any{"type": typ, "id": flowID.String(), "actor": actor, "flow_id": flowID.String(), "requested_by": requestedBy}
	for k, v := range fields {
		p[k] = v
	}
	return outbox.Write(ctx, tx, outbox.TopicAudit, "flow:"+flowID.String(), p)
}

const flowCols = `f.id, f.org, f.kind, f.params, f.requested_by, f.status, f.current_step, f.created_at, f.updated_at`

func scanFlow(row pgx.Row) (*Flow, error) {
	var f Flow
	if err := row.Scan(&f.ID, &f.Org, &f.Kind, &f.Params, &f.RequestedBy, &f.Status, &f.CurrentStep, &f.CreatedAt, &f.UpdatedAt); err != nil {
		return nil, err
	}
	return &f, nil
}

// Create starts a flow: the row, all its steps (pending) and the audit event in one transaction. The same Idempotency-Key from the same caller with the
// same request returns the flow that exists (created is false); with another request it is ErrIdempotencyConflict.
func Create(ctx context.Context, pool *pgxpool.Pool, in CreateIn) (f *Flow, created bool, err error) {
	hash, err := Hash(in.Kind.Name, in.Params)
	if err != nil {
		return nil, false, err
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback(ctx)
	id := uuid.New()
	tag, err := tx.Exec(ctx, `INSERT INTO flows (id, org, kind, params, requested_by, idempotency_key, request_hash) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (requested_by, idempotency_key) DO NOTHING`, id, in.Org, in.Kind.Name, in.Params, in.RequestedBy, in.Key, hash)
	if err != nil {
		return nil, false, err
	}
	if tag.RowsAffected() == 0 { // the key was used: the same request gets the same flow
		var oldID uuid.UUID
		var oldHash []byte
		if err := tx.QueryRow(ctx, `SELECT id, request_hash FROM flows WHERE requested_by = $1 AND idempotency_key = $2`, in.RequestedBy, in.Key).Scan(&oldID, &oldHash); err != nil {
			return nil, false, err
		}
		if !bytes.Equal(oldHash, hash) {
			return nil, false, ErrIdempotencyConflict
		}
		tx.Rollback(ctx)
		f, err = Get(ctx, pool, in.Org, oldID)
		return f, false, err
	}
	for i, s := range in.Kind.Steps {
		if _, err := tx.Exec(ctx, `INSERT INTO flow_steps (flow_id, seq, name, irreversible, assisted) VALUES ($1, $2, $3, $4, $5)`, id, i+1, s.Name, s.Irreversible, s.Assisted); err != nil {
			return nil, false, err
		}
	}
	if err := Audit(ctx, tx, "console.flow.created", id, in.RequestedBy, in.RequestedBy, map[string]any{"kind": in.Kind.Name}); err != nil {
		return nil, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, false, err
	}
	f, err = Get(ctx, pool, in.Org, id)
	return f, true, err
}

const stepCols = `seq, name, status, irreversible, assisted, attempt, started_at, finished_at, result, error_code, error_msg`

func loadSteps(ctx context.Context, q Querier, ids []uuid.UUID) (map[uuid.UUID][]StepRow, error) {
	rows, err := q.Query(ctx, `SELECT flow_id, `+stepCols+` FROM flow_steps WHERE flow_id = ANY($1) ORDER BY flow_id, seq`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID][]StepRow{}
	for rows.Next() {
		var id uuid.UUID
		var s StepRow
		if err := rows.Scan(&id, &s.Seq, &s.Name, &s.Status, &s.Irreversible, &s.Assisted, &s.Attempt, &s.StartedAt, &s.FinishedAt, &s.Result, &s.ErrorCode, &s.ErrorMsg); err != nil {
			return nil, err
		}
		out[id] = append(out[id], s)
	}
	return out, rows.Err()
}

// Get returns a flow of the org with its steps; another org's flow is ErrNotFound.
func Get(ctx context.Context, q Querier, org string, id uuid.UUID) (*Flow, error) {
	f, err := scanFlow(q.QueryRow(ctx, `SELECT `+flowCols+` FROM flows f WHERE f.id = $1 AND f.org = $2`, id, org))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	st, err := loadSteps(ctx, q, []uuid.UUID{id})
	if err != nil {
		return nil, err
	}
	f.Steps = st[id]
	return f, nil
}

// ListIn selects flows: of one org, optionally one status and one kind, newest first, After is the position of the last row of the previous page.
type ListIn struct {
	Org, Status, Kind string
	After             *Pos
	Limit             int
}

// Pos is a place in the list: the creation time (microseconds, what the database keeps) and id of the last flow of a page.
type Pos struct {
	Micros int64     `json:"t"`
	ID     uuid.UUID `json:"i"`
}

// List returns up to Limit flows after in.After and whether there are more.
func List(ctx context.Context, q Querier, in ListIn) ([]Flow, bool, error) {
	args := []any{in.Org}
	where := "f.org = $1"
	add := func(cond string, v any) {
		args = append(args, v)
		where += " AND " + fmt.Sprintf(cond, len(args))
	}
	if in.Status != "" {
		add("f.status = $%d", in.Status)
	}
	if in.Kind != "" {
		add("f.kind = $%d", in.Kind)
	}
	if in.After != nil {
		args = append(args, time.UnixMicro(in.After.Micros).UTC(), in.After.ID)
		where += fmt.Sprintf(" AND (f.created_at, f.id) < ($%d, $%d)", len(args)-1, len(args))
	}
	args = append(args, in.Limit+1)
	rows, err := q.Query(ctx, `SELECT `+flowCols+` FROM flows f WHERE `+where+fmt.Sprintf(` ORDER BY f.created_at DESC, f.id DESC LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, false, err
	}
	var out []Flow
	var ids []uuid.UUID
	for rows.Next() {
		var f Flow
		if err := rows.Scan(&f.ID, &f.Org, &f.Kind, &f.Params, &f.RequestedBy, &f.Status, &f.CurrentStep, &f.CreatedAt, &f.UpdatedAt); err != nil {
			rows.Close()
			return nil, false, err
		}
		out = append(out, f)
		ids = append(ids, f.ID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	more := len(out) > in.Limit
	if more {
		out, ids = out[:in.Limit], ids[:in.Limit]
	}
	st, err := loadSteps(ctx, q, ids)
	if err != nil {
		return nil, false, err
	}
	for i := range out {
		out[i].Steps = st[out[i].ID]
	}
	return out, more, nil
}

// lock reads the flow of the org FOR UPDATE: what an operator's action and the engine's commit both do first, so they never act on the same flow at once.
func lock(ctx context.Context, tx pgx.Tx, org string, id uuid.UUID) (kind, requestedBy, status string, err error) {
	err = tx.QueryRow(ctx, `SELECT kind, requested_by, status FROM flows WHERE id = $1 AND org = $2 FOR UPDATE`, id, org).Scan(&kind, &requestedBy, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return
}

// Retry runs a failed step again: the step goes back to pending, the flow to running, for the worker to pick up. Any other step is ErrStepNotFailed.
func Retry(ctx context.Context, pool *pgxpool.Pool, org string, id uuid.UUID, step, actor string) (*Flow, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	_, requestedBy, status, err := lock(ctx, tx, org, id)
	if err != nil {
		return nil, err
	}
	var st string
	if err := tx.QueryRow(ctx, `SELECT status FROM flow_steps WHERE flow_id = $1 AND name = $2`, id, step).Scan(&st); errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrStepNotFound
	} else if err != nil {
		return nil, err
	}
	if st != StepFailed || status != FlowFailed {
		return nil, ErrStepNotFailed
	}
	if _, err := tx.Exec(ctx, `UPDATE flow_steps SET status = 'pending', started_at = NULL, finished_at = NULL, error_code = NULL, error_msg = NULL WHERE flow_id = $1 AND name = $2`, id, step); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE flows SET status = 'running', current_step = $2, next_run_at = now(), updated_at = now() WHERE id = $1`, id, step); err != nil {
		return nil, err
	}
	if err := Audit(ctx, tx, "console.flow.step_retried", id, requestedBy, actor, map[string]any{"step": step}); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return Get(ctx, pool, org, id)
}

// Cancel stops a flow that is running, waiting or failed: its unfinished steps become skipped. It is refused (ErrIrreversible) once an irreversible step
// has started (any status but pending: the engine marks a step running before its first look, so a step that does its effect and then waits has started) and a succeeded flow is ErrFinished. A flow that is already cancelled is returned as
// it is.
func Cancel(ctx context.Context, pool *pgxpool.Pool, org string, id uuid.UUID, actor string) (*Flow, error) {
	return CancelBy(ctx, pool, nil, org, id, actor, true)
}

// CancelBy is Cancel for a flow whose kind (reg) may withdraw what the flow proposed (Kind.OnCancel): the kind's hook runs in the same transaction, and for such a
// kind only the flow's requester or an admin may cancel (ErrNotRequester). A flow that is already cancelled is returned as it is, whoever asks.
func CancelBy(ctx context.Context, pool *pgxpool.Pool, reg *Registry, org string, id uuid.UUID, actor string, admin bool) (*Flow, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	kind, requestedBy, status, err := lock(ctx, tx, org, id)
	if err != nil {
		return nil, err
	}
	switch status {
	case FlowCancelled:
		tx.Rollback(ctx)
		return Get(ctx, pool, org, id)
	case FlowSucceeded:
		return nil, ErrFinished
	}
	var started string
	err = tx.QueryRow(ctx, `SELECT name FROM flow_steps WHERE flow_id = $1 AND irreversible AND status <> 'pending' ORDER BY seq LIMIT 1`, id).Scan(&started)
	if err == nil {
		return nil, ErrIrreversible
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if reg != nil {
		if k, ok := reg.Get(kind); ok && k.OnCancel != nil {
			if actor != requestedBy && !admin {
				return nil, ErrNotRequester
			}
			if err := k.OnCancel(ctx, tx, CancelCtx{FlowID: id, Org: org, RequestedBy: requestedBy, Actor: actor, Admin: admin}); err != nil {
				return nil, err
			}
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE flow_steps SET status = 'skipped', finished_at = now() WHERE flow_id = $1 AND status IN ('pending', 'running', 'waiting', 'failed')`, id); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE flows SET status = 'cancelled', updated_at = now() WHERE id = $1`, id); err != nil {
		return nil, err
	}
	if err := Audit(ctx, tx, "console.flow.cancelled", id, requestedBy, actor, nil); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return Get(ctx, pool, org, id)
}

// Confirm records that actor (a console-admin: the console's route holds that) confirms the assisted step of a flow. Only a step that declares itself assisted and is waiting
// can be confirmed (a pending step has shown nothing yet to confirm; a done one needs nothing); the same confirmation again changes nothing. The audit event
// console.flow.step_confirmed (flow_id, requested_by, step, actor) is written in the same transaction, and the flow is looked at again at once.
// ConfirmBy is the only way to confirm: the registry (reg) is REQUIRED, because the kind's Step.OnConfirm (run in the same transaction, before the confirmation is recorded) is what a
// confirmation authorizes; a confirmation that skipped it would record an admin's word without the core's checks (a nil registry is refused).
func ConfirmBy(ctx context.Context, pool *pgxpool.Pool, reg *Registry, org string, id uuid.UUID, step, actor string) (*Flow, error) {
	if reg == nil {
		return nil, errors.New("flow: confirming needs the kind registry (the kind's OnConfirm decides what the confirmation authorizes)")
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	kind, requestedBy, status, err := lock(ctx, tx, org, id)
	if err != nil {
		return nil, err
	}
	var st string
	var assisted bool
	if err := tx.QueryRow(ctx, `SELECT status, assisted FROM flow_steps WHERE flow_id = $1 AND name = $2`, id, step).Scan(&st, &assisted); errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrStepNotFound
	} else if err != nil {
		return nil, err
	}
	switch {
	case !assisted:
		return nil, ErrStepNotAssisted
	case status != FlowRunning && status != FlowWaiting:
		return nil, ErrStepNotWaiting
	case st != StepWaiting && st != StepRunning:
		return nil, ErrStepNotWaiting
	}
	var already bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM flow_confirmations WHERE flow_id = $1 AND step = $2)`, id, step).Scan(&already); err != nil {
		return nil, err
	}
	if !already { // the first confirmation does what it authorizes; the same again changes nothing
		if k, ok := reg.Get(kind); ok {
			for _, ks := range k.Steps {
				if ks.Name != step || ks.OnConfirm == nil {
					continue
				}
				var params json.RawMessage
				if err := tx.QueryRow(ctx, `SELECT params FROM flows WHERE id = $1`, id).Scan(&params); err != nil {
					return nil, err
				}
				if err := ks.OnConfirm(ctx, tx, ConfirmCtx{FlowID: id, Org: org, RequestedBy: requestedBy, Actor: actor, Step: step, Params: params}); err != nil {
					return nil, err
				}
			}
		}
	}
	tag, err := tx.Exec(ctx, `INSERT INTO flow_confirmations (flow_id, step, confirmed_by) VALUES ($1, $2, $3) ON CONFLICT (flow_id, step) DO NOTHING`, id, step, actor)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 1 {
		if err := Audit(ctx, tx, "console.flow.step_confirmed", id, requestedBy, actor, map[string]any{"step": step}); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE flows SET next_run_at = now() WHERE id = $1`, id); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return Get(ctx, pool, org, id)
}

// Confirmed is who confirmed the step of the flow and when; ok is false when nobody has.
type Confirmed struct {
	By string
	At time.Time
}

// Confirmation reads the confirmation of an assisted step (for the step's own Run: in.Q, in.FlowID, in.Step).
func Confirmation(ctx context.Context, q Querier, flowID uuid.UUID, step string) (c Confirmed, ok bool, err error) {
	err = q.QueryRow(ctx, `SELECT confirmed_by, confirmed_at FROM flow_confirmations WHERE flow_id = $1 AND step = $2`, flowID, step).Scan(&c.By, &c.At)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, false, nil
	}
	return c, err == nil, err
}
