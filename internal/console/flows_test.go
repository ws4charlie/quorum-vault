package console

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/flow/flowtest"
)

var (
	admin    = []string{"console-admin"}
	approver = []string{"console-approver"}
)

type flowRig struct {
	*rig
	pool  *pgxpool.Pool
	reg   *flow.Registry
	fails atomic.Int32
	hold  atomic.Bool
}

func newFlowRig(t *testing.T, env auth.Environment) *flowRig {
	t.Helper()
	pool := dbtest.New(t)
	is := authtest.New(tIss, tAud)
	base := is.Config()
	base.RejectAudiences = []string{Audience}
	cauth, err := NewAuthenticator(base, auth.Test)
	if err != nil {
		t.Fatal(err)
	}
	fr := &flowRig{pool: pool, reg: flow.NewRegistry(env)}
	gate := func(context.Context, *flow.In) (json.RawMessage, error) {
		if fr.hold.Load() {
			return nil, flow.ErrNotYet
		}
		return json.RawMessage(`{}`), nil
	}
	for _, k := range []flow.Kind{
		flowtest.Kind("flaky", flowtest.Step{Name: "a"}, flowtest.Step{Name: "b", Fn: flowtest.Fail(func() bool { return fr.fails.Add(-1) >= 0 })}, flowtest.Step{Name: "c"}),
		flowtest.Kind("irrev", flowtest.Step{Name: "a"}, flowtest.Step{Name: "point", Irreversible: true}, flowtest.Step{Name: "after", Fn: gate}),
		flowtest.Kind("assist", flowtest.Step{Name: "a"}, flowtest.Step{Name: "ask", Assisted: true, Fn: flowtest.UntilConfirmed()}, flowtest.Step{Name: "after"}),
	} {
		if err := fr.reg.Register(k); err != nil {
			t.Fatal(err)
		}
	}
	a, err := New(Config{Org: tOrg, ApprovalOrigin: tApproval, Limits: Limits{ReadsPerMin: 100000, WritesPerMin: 100000}}, Deps{Authn: cauth, Pool: pool, ChainID: chain, Env: env, Flows: fr.reg})
	if err != nil {
		t.Fatal(err)
	}
	fr.rig = &rig{is: is, api: a, h: a.Handler()}
	return fr
}

func (g *flowRig) post(path, token, key, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	g.h.ServeHTTP(w, r)
	return w
}

func (g *flowRig) engine() *flow.Engine {
	return &flow.Engine{Pool: g.pool, Reg: g.reg, Poll: 10 * time.Millisecond, WaitPoll: 10 * time.Millisecond}
}

// run lets an engine work until the flow has the status.
func (g *flowRig) run(t *testing.T, e *flow.Engine, id, status string) flow.Flow {
	t.Helper()
	var f flow.Flow
	for i := 0; i < 300; i++ {
		if _, err := e.Once(context.Background()); err != nil {
			t.Fatal(err)
		}
		w := g.get(g.h, "/console/v1/flows/"+id, g.consoleToken("v", viewer, nil))
		f = flow.Flow{}
		if err := json.Unmarshal(w.Body.Bytes(), &f); err != nil || w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		if f.Status == status {
			return f
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("flow is %s, want %s", f.Status, status)
	return f
}

func decodeFlow(t *testing.T, w *httptest.ResponseRecorder) flow.Flow {
	t.Helper()
	var f flow.Flow
	if err := json.Unmarshal(w.Body.Bytes(), &f); err != nil {
		t.Fatalf("%v: %s", err, w.Body.String())
	}
	return f
}

func errCode(t *testing.T, w *httptest.ResponseRecorder, status int, code string) map[string]string {
	t.Helper()
	var e map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &e)
	if w.Code != status || e["error"] != code {
		t.Errorf("got %d %s, want %d %s", w.Code, w.Body.String(), status, code)
	}
	return e
}

// Guard: who may do what. Everyone reads; only an operator or an admin creates, retries and cancels.
func TestFlowRoles(t *testing.T) {
	g := newFlowRig(t, auth.Test)
	const id = "11111111-1111-4111-8111-111111111111"
	for name, roles := range map[string][]string{"viewer": viewer, "approver": approver} {
		tok := g.consoleToken("u", roles, nil)
		errCode(t, g.post("/console/v1/flows", tok, "k", `{"kind":"noop"}`), 403, CodeForbidden)
		errCode(t, g.post("/console/v1/flows/"+id+"/cancel", tok, "", ``), 403, CodeForbidden)
		errCode(t, g.post("/console/v1/flows/"+id+"/steps/a/retry", tok, "", ``), 403, CodeForbidden)
		for _, p := range []string{"/console/v1/flows", "/console/v1/flows/" + id} {
			if w := g.get(g.h, p, tok); w.Code != 200 && w.Code != 404 {
				t.Errorf("%s reads %s: %d", name, p, w.Code)
			}
		}
	}
	for _, roles := range [][]string{operator, admin} {
		if w := g.post("/console/v1/flows", g.consoleToken("u", roles, nil), "k-"+roles[0], `{"kind":"noop"}`); w.Code != 201 {
			t.Errorf("%v create: %d %s", roles, w.Code, w.Body.String())
		}
	}
	errCode(t, g.post("/console/v1/flows", "", "k", `{"kind":"noop"}`), 401, CodeUnauthorized)
	errCode(t, g.post("/console/v1/flows", g.consoleToken("u", operator, func(s *authtest.Spec) { s.Claims["org"] = "other" }), "k", `{"kind":"noop"}`), 403, CodeOrgMismatch)
	errCode(t, g.post("/console/v1/flows", g.is.Token(authtest.Spec{Sub: "u", Roles: []string{"operator"}, Claims: map[string]any{"org": tOrg}}), "k", `{"kind":"noop"}`), 401, CodeUnauthorized) // a /v2 token
}

// Guard: noop exists in dev and test only; production (and an unset environment) refuses it as an unknown kind.
func TestNoopRefusedInProduction(t *testing.T) {
	for _, env := range []auth.Environment{auth.Production, ""} {
		g := newFlowRig(t, env)
		w := g.post("/console/v1/flows", g.consoleToken("u", operator, nil), "k", `{"kind":"noop"}`)
		if e := errCode(t, w, 400, CodeInvalidRequest); e["field"] != "kind" {
			t.Errorf("env %q: field %q", env, e["field"])
		}
		var n int
		if err := g.pool.QueryRow(context.Background(), `SELECT count(*) FROM flows`).Scan(&n); err != nil || n != 0 {
			t.Errorf("env %q: %d flows written", env, n)
		}
	}
	g := newFlowRig(t, auth.Dev)
	if w := g.post("/console/v1/flows", g.consoleToken("u", operator, nil), "k", `{"kind":"noop"}`); w.Code != 201 {
		t.Errorf("dev: %d %s", w.Code, w.Body.String())
	}
}

func TestCreateFlowValidation(t *testing.T) {
	g := newFlowRig(t, auth.Test)
	tok := g.consoleToken("u", operator, nil)
	for name, c := range map[string]struct{ key, body, field string }{
		"no key":        {"", `{"kind":"noop"}`, "Idempotency-Key"},
		"bad key":       {"has space", `{"kind":"noop"}`, "Idempotency-Key"},
		"long key":      {strings.Repeat("k", 129), `{"kind":"noop"}`, "Idempotency-Key"},
		"not json":      {"k", `nope`, "body"},
		"unknown field": {"k", `{"kind":"noop","x":1}`, "body"},
		"two objects":   {"k", `{"kind":"noop"}{}`, "body"},
		"no kind":       {"k", `{}`, "kind"},
		"bad kind":      {"k", `{"kind":"No Op"}`, "kind"},
		"unknown kind":  {"k", `{"kind":"gate_onboarding"}`, "kind"},
		"bad params":    {"k", `{"kind":"noop","params":{"wait_seconds":-1}}`, "params.wait_seconds"},
		"params array":  {"k", `{"kind":"noop","params":[]}`, "params"},
		"too big":       {"k", `{"kind":"noop","params":{"x":"` + strings.Repeat("a", 70000) + `"}}`, "body"},
	} {
		t.Run(name, func(t *testing.T) {
			if e := errCode(t, g.post("/console/v1/flows", tok, c.key, c.body), 400, CodeInvalidRequest); e["field"] != c.field {
				t.Errorf("field %q, want %q", e["field"], c.field)
			}
		})
	}
	var n int
	if err := g.pool.QueryRow(context.Background(), `SELECT count(*) FROM flows`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d flows written by refused requests", n)
	}
}

// Guard: same key and body, same flow (200); another body, 409 idempotency_conflict; the key is the caller's own.
func TestFlowIdempotency(t *testing.T) {
	g := newFlowRig(t, auth.Test)
	alice, bob := g.consoleToken("alice", operator, nil), g.consoleToken("bob", operator, nil)
	w := g.post("/console/v1/flows", alice, "key-1", `{"kind":"noop","params":{"wait_seconds":3}}`)
	if w.Code != 201 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	f := decodeFlow(t, w)
	if f.Status != flow.FlowRunning || f.RequestedBy != "alice" || f.Org != tOrg || f.Kind != "noop" || len(f.Steps) != 3 || f.Steps[0].Name != "prepare" {
		t.Errorf("created flow %+v", f)
	}
	w = g.post("/console/v1/flows", alice, "key-1", `{ "params": {"wait_seconds": 3}, "kind": "noop" }`)
	if w.Code != 200 || decodeFlow(t, w).ID != f.ID {
		t.Errorf("same key and body: %d %s", w.Code, w.Body.String())
	}
	errCode(t, g.post("/console/v1/flows", alice, "key-1", `{"kind":"noop","params":{"wait_seconds":4}}`), 409, CodeIdempotencyConflict)
	errCode(t, g.post("/console/v1/flows", alice, "key-1", `{"kind":"noop"}`), 409, CodeIdempotencyConflict)
	if w := g.post("/console/v1/flows", bob, "key-1", `{"kind":"noop","params":{"wait_seconds":4}}`); w.Code != 201 || decodeFlow(t, w).ID == f.ID {
		t.Errorf("another person with the same key: %d", w.Code)
	}
}

// The flow the API created runs in the worker and the console sees it succeed.
func TestNoopFlowSucceedsThroughTheAPI(t *testing.T) {
	g := newFlowRig(t, auth.Test)
	f := decodeFlow(t, g.post("/console/v1/flows", g.consoleToken("alice", operator, nil), "k", `{"kind":"noop"}`))
	f = g.run(t, g.engine(), f.ID.String(), flow.FlowSucceeded)
	for _, s := range f.Steps {
		if s.Status != flow.StepDone {
			t.Errorf("step %+v", s)
		}
	}
	var n int
	if err := g.pool.QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE topic = 'qv.audit' AND payload->>'flow_id' = $1 AND payload->>'requested_by' = 'alice'`, f.ID.String()).Scan(&n); err != nil || n != 5 {
		t.Errorf("%d audit events carry flow_id and requested_by, want 5 (%v)", n, err)
	}
}

func TestListFlows(t *testing.T) {
	g := newFlowRig(t, auth.Test)
	tok := g.consoleToken("u", operator, nil)
	for i := 0; i < 5; i++ {
		kind := "noop"
		if i%2 == 1 {
			kind = "flaky"
		}
		if w := g.post("/console/v1/flows", tok, "k"+string(rune('a'+i)), `{"kind":"`+kind+`"}`); w.Code != 201 {
			t.Fatal(w.Body.String())
		}
	}
	g.fails.Store(1000)
	e := g.engine()
	for i := 0; i < 20; i++ {
		e.Once(context.Background())
	}
	list := func(q string) (flowPage, int, string) {
		w := g.get(g.h, "/console/v1/flows"+q, g.consoleToken("v", viewer, nil))
		var p flowPage
		if w.Code == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
				t.Fatal(err)
			}
		}
		return p, w.Code, w.Body.String()
	}
	p, code, body := list("")
	if code != 200 || len(p.Flows) != 5 || p.Next != nil {
		t.Fatalf("%d %s", code, body)
	}
	var seen []string
	q := "?limit=2"
	for pages := 0; pages < 5; pages++ {
		p, code, body = list(q)
		if code != 200 {
			t.Fatal(body)
		}
		for _, f := range p.Flows {
			seen = append(seen, f.ID.String())
		}
		if p.Next == nil {
			break
		}
		q = "?limit=2&cursor=" + *p.Next
	}
	if len(seen) != 5 {
		t.Errorf("paged over %d flows: %v", len(seen), seen)
	}
	if p, _, _ = list("?status=failed"); len(p.Flows) != 2 {
		t.Errorf("failed: %d", len(p.Flows))
	}
	if p, _, _ = list("?kind=noop&status=succeeded"); len(p.Flows) != 3 {
		t.Errorf("noop succeeded: %d", len(p.Flows))
	}
	for _, bad := range []string{"?status=nope", "?kind=No%20Op", "?limit=0", "?limit=201", "?cursor=zzz", "?x=1", "?status=failed&status=running"} {
		if _, code, body := list(bad); code != 400 {
			t.Errorf("%s: %d %s", bad, code, body)
		}
	}
	p, _, _ = list("?limit=2&status=failed") // a cursor is bound to its filters
	if p.Next != nil {
		t.Fatal("a page of 2 of 2 has a next cursor")
	}
	p, _, _ = list("?limit=2")
	if _, code, body := list("?limit=2&status=failed&cursor=" + *p.Next); code != 400 || !strings.Contains(body, "cursor") {
		t.Errorf("a cursor with other filters: %d %s", code, body)
	}
	if p, _, _ = list("?status=cancelled"); p.Flows == nil || len(p.Flows) != 0 {
		t.Errorf("an empty list is [] : %v", p.Flows)
	}
}

type flowPage struct {
	Flows []flow.Flow `json:"flows"`
	Next  *string     `json:"next_cursor"`
}

// Guard: a flow of another org is not found, by get, retry or cancel, and is not in the list.
func TestFlowOrgScoping(t *testing.T) {
	g := newFlowRig(t, auth.Test)
	const id = "22222222-2222-4222-8222-222222222222"
	if _, err := g.pool.Exec(context.Background(), `INSERT INTO flows (id, org, kind, params, requested_by, idempotency_key, request_hash, status) VALUES ($1, 'other-org', 'flaky', '{}', 'u', 'k', '\x00', 'failed')`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := g.pool.Exec(context.Background(), `INSERT INTO flow_steps (flow_id, seq, name, status) VALUES ($1, 1, 'b', 'failed')`, id); err != nil {
		t.Fatal(err)
	}
	tok := g.consoleToken("u", admin, nil)
	errCode(t, g.get(g.h, "/console/v1/flows/"+id, tok), 404, CodeNotFound)
	errCode(t, g.post("/console/v1/flows/"+id+"/cancel", tok, "", ``), 404, CodeNotFound)
	errCode(t, g.post("/console/v1/flows/"+id+"/steps/b/retry", tok, "", ``), 404, CodeNotFound)
	if w := g.get(g.h, "/console/v1/flows", tok); !strings.Contains(w.Body.String(), `"flows":[]`) {
		t.Errorf("list shows another org's flow: %s", w.Body.String())
	}
	var status string
	if err := g.pool.QueryRow(context.Background(), `SELECT status FROM flows WHERE id = $1`, id).Scan(&status); err != nil || status != "failed" {
		t.Errorf("the other org's flow is %s (%v)", status, err)
	}
	for _, bad := range []string{"nope", "11111111-1111-4111-8111-11111111111", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"} {
		if e := errCode(t, g.get(g.h, "/console/v1/flows/"+bad, tok), 400, CodeInvalidRequest); e["field"] != "id" {
			t.Errorf("field %q", e["field"])
		}
	}
}

// Guard: retry only a failed step.
func TestRetryRoute(t *testing.T) {
	g := newFlowRig(t, auth.Test)
	tok := g.consoleToken("u", operator, nil)
	g.fails.Store(1)
	f := decodeFlow(t, g.post("/console/v1/flows", tok, "k", `{"kind":"flaky"}`))
	base := "/console/v1/flows/" + f.ID.String()
	errCode(t, g.post(base+"/steps/b/retry", tok, "", ``), 409, CodeStepNotFailed) // nothing has failed
	e := g.engine()
	f = g.run(t, e, f.ID.String(), flow.FlowFailed)
	if f.Steps[1].Status != flow.StepFailed || *f.Steps[1].ErrorCode != "boom" || f.CurrentStep == nil || *f.CurrentStep != "b" {
		t.Fatalf("%+v", f)
	}
	errCode(t, g.post(base+"/steps/a/retry", tok, "", ``), 409, CodeStepNotFailed) // a done step
	errCode(t, g.post(base+"/steps/c/retry", tok, "", ``), 409, CodeStepNotFailed) // a pending one
	errCode(t, g.post(base+"/steps/zzz/retry", tok, "", ``), 404, CodeNotFound)
	if e := errCode(t, g.post(base+"/steps/Bad-Name/retry", tok, "", ``), 400, CodeInvalidRequest); e["field"] != "name" {
		t.Errorf("field %q", e["field"])
	}
	w := g.post(base+"/steps/b/retry", tok, "", ``)
	if g2 := decodeFlow(t, w); w.Code != 200 || g2.Status != flow.FlowRunning || g2.Steps[1].Status != flow.StepPending {
		t.Fatalf("retry: %d %s", w.Code, w.Body.String())
	}
	f = g.run(t, e, f.ID.String(), flow.FlowSucceeded)
	if f.Steps[1].Attempt != 2 {
		t.Errorf("attempt %d", f.Steps[1].Attempt)
	}
	errCode(t, g.post(base+"/steps/b/retry", tok, "", ``), 409, CodeStepNotFailed)
}

// Guard: cancel is refused after an irreversible step, with its own code.
func TestCancelRoute(t *testing.T) {
	g := newFlowRig(t, auth.Test)
	tok := g.consoleToken("u", operator, nil)
	e := g.engine()
	g.hold.Store(true)
	// cancelled while waiting before... the irreversible step: allowed
	g.reg.Register(flowtest.Kind("early", flowtest.Step{Name: "a", Fn: func(context.Context, *flow.In) (json.RawMessage, error) { return nil, flow.ErrNotYet }}, flowtest.Step{Name: "point", Irreversible: true}))
	f := decodeFlow(t, g.post("/console/v1/flows", tok, "k0", `{"kind":"early"}`))
	g.run(t, e, f.ID.String(), flow.FlowWaiting)
	w := g.post("/console/v1/flows/"+f.ID.String()+"/cancel", tok, "", ``)
	if c := decodeFlow(t, w); w.Code != 200 || c.Status != flow.FlowCancelled || c.Steps[0].Status != flow.StepSkipped {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	// after the irreversible step: refused
	f = decodeFlow(t, g.post("/console/v1/flows", tok, "k1", `{"kind":"irrev"}`))
	g.run(t, e, f.ID.String(), flow.FlowWaiting)
	e2 := errCode(t, g.post("/console/v1/flows/"+f.ID.String()+"/cancel", tok, "", ``), 409, CodeFlowIrreversible)
	if e2["message"] == "" {
		t.Error("no message")
	}
	if got := g.run(t, e, f.ID.String(), flow.FlowWaiting); got.Steps[1].Status != flow.StepDone {
		t.Errorf("%+v", got.Steps)
	}
	g.hold.Store(false)
	g.run(t, e, f.ID.String(), flow.FlowSucceeded)
	errCode(t, g.post("/console/v1/flows/"+f.ID.String()+"/cancel", tok, "", ``), 409, CodeFlowFinished)
}

// V9.1 fix1: for a kind that withdraws what it proposed (OnCancel), only the flow's requester or a console-admin may cancel it, through the HTTP route.
func TestCancelRouteOfAKindThatWithdraws(t *testing.T) {
	g := newFlowRig(t, auth.Test)
	k := flowtest.Kind("withdraws", flowtest.Step{Name: "a", Fn: func(context.Context, *flow.In) (json.RawMessage, error) { return nil, flow.ErrNotYet }})
	withdrawn := 0
	k.OnCancel = func(context.Context, pgx.Tx, flow.CancelCtx) error { withdrawn++; return nil }
	if err := g.reg.Register(k); err != nil {
		t.Fatal(err)
	}
	owner := g.consoleToken("owner", operator, nil)
	other := g.consoleToken("other", operator, nil)
	adm := g.consoleToken("root", admin, nil)
	e := g.engine()
	g.hold.Store(true)
	defer g.hold.Store(false)
	f := decodeFlow(t, g.post("/console/v1/flows", owner, "kw1", `{"kind":"withdraws"}`))
	g.run(t, e, f.ID.String(), flow.FlowWaiting)
	path := "/console/v1/flows/" + f.ID.String() + "/cancel"
	errCode(t, g.post(path, other, "", ``), 403, CodeForbidden) // another operator
	if g2 := decodeFlow(t, g.get(g.h, "/console/v1/flows/"+f.ID.String(), owner)); g2.Status == flow.FlowCancelled || withdrawn != 0 {
		t.Fatalf("a refused cancel changed something: %s, withdrawn %d", g2.Status, withdrawn)
	}
	if w := g.post(path, adm, "", ``); w.Code != 200 || decodeFlow(t, w).Status != flow.FlowCancelled || withdrawn != 1 { // the admin override
		t.Fatalf("admin cancel: %d %s (withdrawn %d)", w.Code, w.Body.String(), withdrawn)
	}
	// the requester cancels their own
	f2 := decodeFlow(t, g.post("/console/v1/flows", owner, "kw2", `{"kind":"withdraws"}`))
	g.run(t, e, f2.ID.String(), flow.FlowWaiting)
	if w := g.post("/console/v1/flows/"+f2.ID.String()+"/cancel", owner, "", ``); w.Code != 200 || withdrawn != 2 {
		t.Fatalf("requester cancel: %d %s (withdrawn %d)", w.Code, w.Body.String(), withdrawn)
	}
}

// Guard (V12 fix1, lead's decision): starting a gate_cert flow needs console-admin; an operator is refused (403) before anything is created, an admin is not; every other kind keeps the
// route's roles. The rule is one entry (kindRoles).
func TestGateCertNeedsConsoleAdmin(t *testing.T) {
	g := newFlowRig(t, auth.Test)
	k := flowtest.Kind("gate_cert", flowtest.Step{Name: "a"})
	if err := g.reg.Register(k); err != nil {
		t.Fatal(err)
	}
	op := g.consoleToken("op", operator, nil)
	adm := g.consoleToken("root", admin, nil)
	errCode(t, g.post("/console/v1/flows", op, "gc1", `{"kind":"gate_cert"}`), 403, CodeForbidden)
	if w := g.post("/console/v1/flows", adm, "gc2", `{"kind":"gate_cert"}`); w.Code != 201 {
		t.Fatalf("an admin: %d %s", w.Code, w.Body.String())
	}
	// another kind is still open to an operator
	if err := g.reg.Register(flowtest.Kind("other", flowtest.Step{Name: "a"})); err != nil {
		t.Fatal(err)
	}
	if w := g.post("/console/v1/flows", op, "gc3", `{"kind":"other"}`); w.Code != 201 {
		t.Fatalf("an operator on another kind: %d %s", w.Code, w.Body.String())
	}
	if n := len(kindRoles); n != 3 { // gate_cert, gate_onboarding and hot_shard
		t.Errorf("%d kind rules: one entry per kind", n)
	}
	// gate_onboarding (V13b) is console-admin too
	if err := g.reg.Register(flowtest.Kind("gate_onboarding", flowtest.Step{Name: "a"})); err != nil {
		t.Fatal(err)
	}
	errCode(t, g.post("/console/v1/flows", op, "go1", `{"kind":"gate_onboarding"}`), 403, CodeForbidden)
	if w := g.post("/console/v1/flows", adm, "go2", `{"kind":"gate_onboarding"}`); w.Code != 201 {
		t.Fatalf("an admin starts gate_onboarding: %d %s", w.Code, w.Body.String())
	}
	// hot_shard (V14c) is console-admin too
	if err := g.reg.Register(flowtest.Kind("hot_shard", flowtest.Step{Name: "a"})); err != nil {
		t.Fatal(err)
	}
	errCode(t, g.post("/console/v1/flows", op, "hs1", `{"kind":"hot_shard"}`), 403, CodeForbidden)
	if w := g.post("/console/v1/flows", adm, "hs2", `{"kind":"hot_shard"}`); w.Code != 201 {
		t.Fatalf("an admin starts hot_shard: %d %s", w.Code, w.Body.String())
	}
}

// Guard: POST /flows/{id}/steps/{name}/confirm. Only a console-admin (an operator, an approver and a viewer are 403); only an assisted step (409 step_not_assisted); only while it waits
// (409 step_not_waiting before and after); the confirmation is audited with flow_id, requested_by, step and who; the step goes on and the flow finishes.
func TestConfirmRoute(t *testing.T) {
	g := newFlowRig(t, auth.Test)
	op, adm := g.consoleToken("op", operator, nil), g.consoleToken("root", admin, nil)
	f := decodeFlow(t, g.post("/console/v1/flows", op, "as1", `{"kind":"assist"}`))
	base := "/console/v1/flows/" + f.ID.String()
	for name, roles := range map[string][]string{"viewer": viewer, "approver": approver, "operator": operator} {
		errCode(t, g.post(base+"/steps/ask/confirm", g.consoleToken("u", roles, nil), "", ``), 403, CodeForbidden)
		_ = name
	}
	errCode(t, g.post(base+"/steps/ask/confirm", "", "", ``), 401, CodeUnauthorized)
	errCode(t, g.post(base+"/steps/ask/confirm", adm, "", ``), 409, CodeStepNotWaiting) // not started: nothing to confirm yet
	errCode(t, g.post(base+"/steps/a/confirm", adm, "", ``), 409, CodeStepNotAssisted)
	errCode(t, g.post(base+"/steps/zzz/confirm", adm, "", ``), 404, CodeNotFound)
	if e := errCode(t, g.post(base+"/steps/Bad-Name/confirm", adm, "", ``), 400, CodeInvalidRequest); e["field"] != "name" {
		t.Errorf("field %q", e["field"])
	}
	e := g.engine()
	for i := 0; i < 50; i++ { // the step waits
		e.Once(context.Background())
		var g2 flow.Flow
		json.Unmarshal(g.get(g.h, "/console/v1/flows/"+f.ID.String(), adm).Body.Bytes(), &g2)
		if len(g2.Steps) > 1 && g2.Steps[1].Status == flow.StepWaiting {
			if !g2.Steps[1].Assisted {
				t.Fatal("the flow does not show the step as assisted")
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	w := g.post(base+"/steps/ask/confirm", adm, "", ``)
	if w.Code != 200 {
		t.Fatalf("confirm: %d %s", w.Code, w.Body.String())
	}
	if w2 := g.post(base+"/steps/ask/confirm", adm, "", ``); w2.Code != 200 { // the same again changes nothing
		t.Errorf("confirm again: %d", w2.Code)
	}
	var n int
	g.pool.QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE payload->>'type' = 'console.flow.step_confirmed' AND payload->>'flow_id' = $1 AND payload->>'step' = 'ask' AND payload->>'requested_by' = 'op' AND payload->>'actor' = 'root'`, f.ID.String()).Scan(&n)
	if n != 1 {
		t.Errorf("%d audit events of the confirmation, want 1", n)
	}
	g.run(t, e, f.ID.String(), flow.FlowSucceeded)
	errCode(t, g.post(base+"/steps/ask/confirm", adm, "", ``), 409, CodeStepNotWaiting) // over
}
