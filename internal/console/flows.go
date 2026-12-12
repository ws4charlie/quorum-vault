package console

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"

	"github.com/google/uuid"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/flow"
)

// Flows are the console's resumable multi-step actions (internal/flow runs them in the worker). The API only records a flow and reads it back: it creates
// one with its steps, lists and shows them, retries a failed step and cancels. Nothing in a request waits for a step; the console polls GET /flows/{id}.

// Codes of the flow routes (409 unless said).
const (
	CodeStepNotFailed    = "step_not_failed"   // only a failed step is retried
	CodeFlowFinished     = "flow_finished"     // the flow has succeeded: nothing to cancel
	CodeFlowIrreversible = "flow_irreversible" // an irreversible step has started: the flow cannot be cancelled any more
	CodeStepNotAssisted  = "step_not_assisted" // only an assisted step is confirmed
	CodeStepNotWaiting   = "step_not_waiting"  // the assisted step has not started waiting, or it is over
)

var (
	reIdemKey    = regexp.MustCompile(`^[A-Za-z0-9._:~=-]{1,128}$`)
	reFlowKind   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
	reFlowStep   = reFlowKind
	flowStatuses = map[string]bool{flow.FlowRunning: true, flow.FlowWaiting: true, flow.FlowSucceeded: true, flow.FlowFailed: true, flow.FlowCancelled: true}
)

const maxFlowBody = 64 << 10

var flowWriters = []auth.Role{auth.ConsoleOperator, auth.ConsoleAdmin}

// flowID reads the {id} of the path; a value that is not a lowercase UUID is a 400 on "id" (it cannot name any flow).
func flowID(r *http.Request) (uuid.UUID, *Error) {
	s := r.PathValue("id")
	id, err := uuid.Parse(s)
	if err != nil || id.String() != s {
		return uuid.UUID{}, BadRequest("id", "id is a flow id (a lowercase UUID)")
	}
	return id, nil
}

func (a *API) flowError(w http.ResponseWriter, what string, err error) {
	var ce *flow.ConfirmError
	switch {
	case errors.As(err, &ce):
		WriteError(w, &Error{Status: http.StatusConflict, Code: ce.Code, Message: ce.Message})
	case errors.Is(err, flow.ErrNotFound):
		WriteError(w, &Error{Status: http.StatusNotFound, Code: CodeNotFound, Message: "no such flow"})
	case errors.Is(err, flow.ErrStepNotFound):
		WriteError(w, &Error{Status: http.StatusNotFound, Code: CodeNotFound, Message: "the flow has no such step"})
	case errors.Is(err, flow.ErrIdempotencyConflict):
		WriteError(w, &Error{Status: http.StatusConflict, Code: CodeIdempotencyConflict, Message: "this Idempotency-Key was already used with another request"})
	case errors.Is(err, flow.ErrStepNotFailed):
		WriteError(w, &Error{Status: http.StatusConflict, Code: CodeStepNotFailed, Message: "only a failed step of a failed flow can be retried"})
	case errors.Is(err, flow.ErrStepNotAssisted):
		WriteError(w, &Error{Status: http.StatusConflict, Code: CodeStepNotAssisted, Message: "this step is not an assisted step: there is nothing to confirm"})
	case errors.Is(err, flow.ErrStepNotWaiting):
		WriteError(w, &Error{Status: http.StatusConflict, Code: CodeStepNotWaiting, Message: "the step is not waiting for a confirmation: it has not started, or it is over"})
	case errors.Is(err, flow.ErrFinished):
		WriteError(w, &Error{Status: http.StatusConflict, Code: CodeFlowFinished, Message: "the flow has succeeded"})
	case errors.Is(err, flow.ErrNotRequester):
		WriteError(w, &Error{Status: http.StatusForbidden, Code: CodeForbidden, Message: "only the person who started this flow, or a console-admin, can cancel it"})
	case errors.Is(err, flow.ErrIrreversible):
		WriteError(w, &Error{Status: http.StatusConflict, Code: CodeFlowIrreversible, Message: "an irreversible step of this flow has started, so it can no longer be cancelled"})
	default:
		a.internal(w, what, err)
	}
}

// kindRoles are the kinds whose START needs a narrower role than the route's (console-operator or console-admin): one entry per kind, so the human can relax a rule in one place.
// gate_cert (a certificate for a registered Gate, V12) is for console-admin only. V13's onboarding flow is another kind and calls the issue step itself, so it is not blocked.
var kindRoles = map[string][]auth.Role{"gate_cert": {auth.ConsoleAdmin}, "gate_onboarding": {auth.ConsoleAdmin}, "hot_shard": {auth.ConsoleAdmin}}

// createFlow is POST /console/v1/flows. The same Idempotency-Key from the same person with the same body returns the flow it made (200 instead of 201);
// with another body it is 409 idempotency_conflict.
func (a *API) createFlow(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	key := r.Header.Get("Idempotency-Key")
	if !reIdemKey.MatchString(key) {
		WriteError(w, BadRequest("Idempotency-Key", "the Idempotency-Key header is required: 1-128 of [A-Za-z0-9._:~=-]"))
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFlowBody))
	if err != nil {
		WriteError(w, BadRequest("body", "the body must be JSON of at most 64 KiB"))
		return
	}
	var body struct {
		Kind   string          `json:"kind"`
		Params json.RawMessage `json:"params"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || dec.More() {
		WriteError(w, BadRequest("body", `the body must be {"kind": ..., "params": {...}}`))
		return
	}
	if body.Params == nil {
		body.Params = json.RawMessage(`{}`)
	}
	if !reFlowKind.MatchString(body.Kind) {
		WriteError(w, BadRequest("kind", "kind is required: a lowercase word"))
		return
	}
	k, ok := a.d.Flows.Get(body.Kind)
	if !ok {
		WriteError(w, BadRequest("kind", "unknown kind "+body.Kind+" (it may not be available in this environment)"))
		return
	}
	if need, ok := kindRoles[body.Kind]; ok {
		has := false
		for _, r := range need {
			has = has || p.Has(r)
		}
		if !has {
			WriteError(w, &Error{Status: http.StatusForbidden, Code: CodeForbidden, Message: "starting a " + body.Kind + " flow needs the role console-admin"})
			return
		}
	}
	params, err := k.Validate(body.Params)
	if err != nil {
		var pe *flow.ParamError
		if errors.As(err, &pe) {
			WriteError(w, BadRequest(pe.Field, pe.Message))
			return
		}
		WriteError(w, BadRequest("params", "invalid params"))
		return
	}
	f, created, err := flow.Create(r.Context(), a.d.Pool, flow.CreateIn{Org: a.cfg.Org, RequestedBy: p.Sub, Key: key, Kind: k, Params: params})
	if err != nil {
		a.flowError(w, "create flow", err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	WriteJSON(w, status, f)
}

type flowCursor struct {
	T      int64     `json:"t"`
	ID     uuid.UUID `json:"i"`
	Status string    `json:"s"`
	Kind   string    `json:"k"`
}

// listFlows is GET /console/v1/flows, newest first.
func (a *API) listFlows(w http.ResponseWriter, r *http.Request) {
	q, e := Query(r, true, "status", "kind")
	if e != nil {
		WriteError(w, e)
		return
	}
	pg, e := ParsePage(q)
	if e != nil {
		WriteError(w, e)
		return
	}
	in := flow.ListIn{Org: a.cfg.Org, Status: q["status"], Kind: q["kind"], Limit: pg.Limit}
	if _, ok := q["status"]; ok && !flowStatuses[in.Status] {
		WriteError(w, BadRequest("status", "status is one of running, waiting, succeeded, failed, cancelled"))
		return
	}
	if _, ok := q["kind"]; ok && !reFlowKind.MatchString(in.Kind) {
		WriteError(w, BadRequest("kind", "kind is a lowercase word"))
		return
	}
	if pg.Cursor != "" {
		var c flowCursor
		if e := DecodeCursor(pg.Cursor, &c); e != nil {
			WriteError(w, e)
			return
		}
		if c.Status != in.Status || c.Kind != in.Kind {
			WriteError(w, BadRequest("cursor", "the cursor was made for other filters"))
			return
		}
		in.After = &flow.Pos{Micros: c.T, ID: c.ID}
	}
	fl, more, err := flow.List(r.Context(), a.d.Pool, in)
	if err != nil {
		a.internal(w, "list flows", err)
		return
	}
	var next *string
	if more && len(fl) > 0 {
		last := fl[len(fl)-1]
		c, err := EncodeCursor(flowCursor{T: last.CreatedAt.UnixMicro(), ID: last.ID, Status: in.Status, Kind: in.Kind})
		if err != nil {
			a.internal(w, "flow cursor", err)
			return
		}
		next = &c
	}
	if fl == nil {
		fl = []flow.Flow{}
	}
	WriteJSON(w, http.StatusOK, map[string]any{"flows": fl, "next_cursor": next})
}

// getFlow is GET /console/v1/flows/{id}.
func (a *API) getFlow(w http.ResponseWriter, r *http.Request) {
	if _, e := Query(r, false); e != nil {
		WriteError(w, e)
		return
	}
	id, e := flowID(r)
	if e != nil {
		WriteError(w, e)
		return
	}
	f, err := flow.Get(r.Context(), a.d.Pool, a.cfg.Org, id)
	if err != nil {
		a.flowError(w, "get flow", err)
		return
	}
	WriteJSON(w, http.StatusOK, f)
}

// retryFlowStep is POST /console/v1/flows/{id}/steps/{name}/retry.
func (a *API) retryFlowStep(w http.ResponseWriter, r *http.Request) {
	id, e := flowID(r)
	if e != nil {
		WriteError(w, e)
		return
	}
	step := r.PathValue("name")
	if !reFlowStep.MatchString(step) {
		WriteError(w, BadRequest("name", "name is a step name (a lowercase word)"))
		return
	}
	f, err := flow.Retry(r.Context(), a.d.Pool, a.cfg.Org, id, step, principal(r).Sub)
	if err != nil {
		a.flowError(w, "retry flow step", err)
		return
	}
	WriteJSON(w, http.StatusOK, f)
}

// confirmFlowStep is POST /console/v1/flows/{id}/steps/{name}/confirm: a console-admin says that what an assisted step waits for was done outside the Vault. The step
// verifies what it can afterwards; this only records who said it (and audits it).
func (a *API) confirmFlowStep(w http.ResponseWriter, r *http.Request) {
	id, e := flowID(r)
	if e != nil {
		WriteError(w, e)
		return
	}
	step := r.PathValue("name")
	if !reFlowStep.MatchString(step) {
		WriteError(w, BadRequest("name", "name is a step name (a lowercase word)"))
		return
	}
	f, err := flow.ConfirmBy(r.Context(), a.d.Pool, a.d.Flows, a.cfg.Org, id, step, principal(r).Sub)
	if err != nil {
		a.flowError(w, "confirm flow step", err)
		return
	}
	WriteJSON(w, http.StatusOK, f)
}

// cancelFlow is POST /console/v1/flows/{id}/cancel.
func (a *API) cancelFlow(w http.ResponseWriter, r *http.Request) {
	id, e := flowID(r)
	if e != nil {
		WriteError(w, e)
		return
	}
	f, err := flow.CancelBy(r.Context(), a.d.Pool, a.d.Flows, a.cfg.Org, id, principal(r).Sub, principal(r).Has(auth.ConsoleAdmin))
	if err != nil {
		a.flowError(w, "cancel flow", err)
		return
	}
	WriteJSON(w, http.StatusOK, f)
}

func principal(r *http.Request) *auth.Principal {
	p, _ := auth.FromContext(r.Context()) // handle always stores it
	return p
}
