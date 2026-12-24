// Package flow is the flow engine of the operator console: a flow is a resumable, ordered list of steps (a "kind" says which) that the worker runs and
// the console reads (POST/GET /console/v1/flows). The database row is the record; the engine keeps nothing else, so a crash, a restart or a second worker
// loses and repeats nothing that matters.
//
// Engine choice: a polling worker on the business database, not Temporal. A flow moves on data in tables (an approval quorum, a balance seen, a timer), a
// waiting step is a function that reads that data, and every step ends in one transaction that holds its row, its audit event and the next state; that
// is all a flow needs, and it is testable against the database alone (a crash is a lease that runs out), where a Temporal workflow would add a second
// source of truth that the console would still have to mirror into rows it can list.
//
// Flow statuses: running | waiting | succeeded | failed | cancelled. Step statuses: pending | running | waiting | done | failed | skipped.
// Moves: running -> waiting | succeeded | failed | cancelled; waiting -> running | failed | cancelled; failed -> running (retry of a failed step) | cancelled.
// succeeded and cancelled are final (a database trigger holds that).
package flow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/auth"
)

// Flow statuses.
const (
	FlowRunning   = "running"
	FlowWaiting   = "waiting"
	FlowSucceeded = "succeeded"
	FlowFailed    = "failed"
	FlowCancelled = "cancelled"
)

// Step statuses.
const (
	StepPending = "pending"
	StepRunning = "running"
	StepWaiting = "waiting"
	StepDone    = "done"
	StepFailed  = "failed"
	StepSkipped = "skipped"
)

// ErrNotYet is what a step returns while the data it waits for is not there yet. The step becomes (or stays) waiting and the engine calls it again a few
// seconds later; it must have no effect while it returns this. This is the engine's "wake on condition": a step that waits for an approval quorum, a
// balance or a posted CSR reads that from the database through In.Q and returns ErrNotYet until it is true.
var ErrNotYet = errors.New("flow: the condition is not met yet")

// notYetNote is ErrNotYet with a note: what the step waits for, stored as the step's result while it waits (a done step overwrites it).
type notYetNote struct{ note json.RawMessage }

func (*notYetNote) Error() string        { return ErrNotYet.Error() }
func (*notYetNote) Is(target error) bool { return target == ErrNotYet }

// NotYetWith is ErrNotYet that also says why: the engine stores note (JSON, no secret) in the waiting step's result, for the console to show.
func NotYetWith(note json.RawMessage) error { return &notYetNote{note: note} }

// StepError is a failure of a step with a stable code and a message fit for the console. Any other error a step returns is logged and shown as code
// "internal".
type StepError struct{ Code, Message string }

func (e *StepError) Error() string { return e.Code + ": " + e.Message }

// Querier is what a step may read with (a pool or a transaction).
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// In is what a step is given.
type In struct {
	FlowID      uuid.UUID
	Org         string
	Kind        string
	RequestedBy string
	Params      json.RawMessage
	Step        string
	Attempt     int       // 1 for the first run; counts runs of the step, not calls while it waits
	StartedAt   time.Time // when the step first started (kept while it waits: a timer counts from here)
	Now         time.Time
	Note        json.RawMessage            // the note this step stored while it waited (NotYetWith), nil on its first look: a step keeps facts about its own wait here
	Results     map[string]json.RawMessage // the stored results of the steps already done, by name
	Q           Querier                    // read-only use: the engine, not the step, writes the flow's rows
	// Events are audit events the step asks for with In.Audit: the engine writes them in the transaction that stores the step's result (done), so an event and
	// the step it describes stand or fall together. A step that waits or fails writes none.
	Events []Event
}

// Event is an audit event a step asks for.
type Event struct {
	Type   string
	Fields map[string]any // never a secret: the audit trail is read by many people
}

// Audit asks for an audit event of type typ (with the flow's id and requester added) to be written when the step is committed as done.
func (in *In) Audit(typ string, fields map[string]any) {
	in.Events = append(in.Events, Event{Type: typ, Fields: fields})
}

// Func runs one step. The rule for every step of every kind: it is idempotent, and it honours ctx (it stops when ctx ends: the step's time limit, or a worker
// that is stopping past its grace). A step can run twice, because a worker can lose its lease (it was slow, partitioned or killed) while the step's effect on
// the outside (a ceremony, an IdP call, a transfer) is already done, and the next worker runs the step again: the effect must be keyed by (In.FlowID, In.Step)
// so the second run finds the first one's result. There is no lease heartbeat: a step must finish inside the engine's StepTimeout (four fifths of the lease);
// a step that may take longer is two steps, the second waiting (ErrNotYet) for the first's result in the database. It must be idempotent: after a crash the engine runs it again, and a step that reaches outside the database (a ceremony, an IdP call)
// keys that effect by (In.FlowID, In.Step) so a second run finds the first one's result. It returns the result to store (JSON, no secret), ErrNotYet to
// wait, or an error to fail.
type Func func(ctx context.Context, in *In) (json.RawMessage, error)

// Step is one step of a kind.
type Step struct {
	Name         string
	Irreversible bool // once it has started, the flow can no longer be cancelled
	// Assisted marks a step that waits for a console-admin to confirm that something was done outside the Vault (POST .../steps/{name}/confirm). The step reads the
	// confirmation with Confirmation and must still verify what it can: the confirmation says an admin said so.
	Assisted bool
	// OnConfirm, for an assisted step, runs in the CORE's transaction that records a console-admin's confirmation (ConfirmBy), before the confirmation row is written: what the
	// confirmation authorizes is done there, by the core, from the core's own records (V13b: the registration of the Gate's client and wallet), never by the worker from step results.
	// An error aborts the confirmation; a *ConfirmError says why, with a stable code the console shows (409).
	OnConfirm func(ctx context.Context, tx pgx.Tx, c ConfirmCtx) error
	Run       Func
}

// ConfirmCtx is what OnConfirm is given.
type ConfirmCtx struct {
	FlowID      uuid.UUID
	Org         string
	RequestedBy string
	Actor       string // the console-admin who confirms
	Step        string
	Params      json.RawMessage
}

// ConfirmError is a confirmation the core refused, with a stable code and a message fit for the console (HTTP 409).
type ConfirmError struct{ Code, Message string }

func (e *ConfirmError) Error() string { return e.Code + ": " + e.Message }

// ParamError says which field of the params is wrong.
type ParamError struct{ Field, Message string }

func (e *ParamError) Error() string { return e.Field + ": " + e.Message }

// Kind is a kind of flow: how its params are checked and its ordered steps.
type Kind struct {
	Name string
	// Validate checks the params and returns them in canonical form (what is stored, and what the idempotency check compares); a *ParamError names the field.
	Validate func(params json.RawMessage) (json.RawMessage, error)
	Steps    []Step
	// OnCancel, when set, runs inside the cancel transaction of a flow of this kind (after the checks, before the flow is marked cancelled): what the flow
	// proposed to the outside world and can still withdraw is withdrawn there, atomically with the cancel. An error aborts the cancel (ErrIrreversible: a
	// withdrawal that is no longer possible).
	OnCancel func(ctx context.Context, tx pgx.Tx, c CancelCtx) error
}

// CancelCtx is what OnCancel is given.
type CancelCtx struct {
	FlowID      uuid.UUID
	Org         string
	RequestedBy string
	Actor       string // who cancels
	Admin       bool   // the actor is a console-admin
}

var reName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// Registry is the kinds a process runs.
type Registry struct{ kinds map[string]*Kind }

// NewRegistry has the kinds every environment runs (none yet) and, in dev and test only, the test kind noop. Later kinds are added here.
func NewRegistry(env auth.Environment) *Registry {
	r := &Registry{kinds: map[string]*Kind{}}
	if env == auth.Dev || env == auth.Test {
		r.mustRegister(noopKind())
	}
	return r
}

func (r *Registry) mustRegister(k Kind) {
	if err := r.Register(k); err != nil {
		panic(err)
	}
}

// Register adds a kind. A kind needs a name, a validator and at least one step; names (kind, step) are lowercase words; a step name is used once.
func (r *Registry) Register(k Kind) error {
	if !reName.MatchString(k.Name) {
		return fmt.Errorf("flow: kind name %q is not a lowercase word", k.Name)
	}
	if _, dup := r.kinds[k.Name]; dup {
		return fmt.Errorf("flow: kind %q is registered twice", k.Name)
	}
	if k.Validate == nil || len(k.Steps) == 0 {
		return fmt.Errorf("flow: kind %q needs a validator and at least one step", k.Name)
	}
	seen := map[string]bool{}
	for _, s := range k.Steps {
		if !reName.MatchString(s.Name) || s.Run == nil || seen[s.Name] {
			return fmt.Errorf("flow: kind %q has a bad or repeated step %q", k.Name, s.Name)
		}
		seen[s.Name] = true
	}
	r.kinds[k.Name] = &k
	return nil
}

// Get returns a kind.
func (r *Registry) Get(name string) (*Kind, bool) { k, ok := r.kinds[name]; return k, ok }

// Names lists the kinds, sorted.
func (r *Registry) Names() []string {
	var out []string
	for n := range r.kinds {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
