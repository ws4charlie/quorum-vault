package consoleflows

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/pki"
	"github.com/ws4charlie/quorum-vault/internal/pki/pkitest"
)

const (
	org      = "org-1"
	walletID = "11111111-1111-4111-8111-111111111111"
)

type rig struct {
	pool *pgxpool.Pool
	svc  *custody.Service
	reg  *flow.Registry
	e    *flow.Engine
}

func newRig(t *testing.T) *rig {
	t.Helper()
	gateway.RegisterChangeKinds()
	pool := dbtest.New(t)
	cfg := &custody.Config{Chain: "eth", Tiers: map[string][]custody.Tier{"USDC": {{Min: big.NewInt(0), Approvals: 1}}}}
	svc := custody.New(pool, cfg, nil, nil)
	svc.ChangeCfg = custody.ChangeSettings{Org: org, Production: true, TTL: time.Hour, GateSettingApprovals: 2}
	reg := flow.NewRegistry(auth.Production)
	if err := reg.Register(GateSetting(svc)); err != nil {
		t.Fatal(err)
	}
	return &rig{pool: pool, svc: svc, reg: reg, e: &flow.Engine{Pool: pool, Reg: reg, Poll: 10 * time.Millisecond, WaitPoll: 10 * time.Millisecond}}
}

const settingJSON = `{"setting": {"audience": "qv-test", "keys": [{"kid": "gate-1", "public_key": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}], "wallets": [{"wallet_id": "` + walletID + `", "partition": "qv-us/evm-kind/USDC/hot/omnibus/2", "limits": {"USDC": {"per_payment": "100", "per_hour": "500", "per_day": "1000"}}}]}}`

func (r *rig) start(t *testing.T, by, key string) *flow.Flow {
	t.Helper()
	k, _ := r.reg.Get("gate_setting")
	p, err := k.Validate(json.RawMessage(settingJSON))
	if err != nil {
		t.Fatal(err)
	}
	f, _, err := flow.Create(context.Background(), r.pool, flow.CreateIn{Org: org, RequestedBy: by, Key: key, Kind: k, Params: p})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// run lets the engine work until the flow's status or current step shows what the test waits for.
func (r *rig) until(t *testing.T, id uuid.UUID, ok func(*flow.Flow) bool) *flow.Flow {
	t.Helper()
	var f *flow.Flow
	for i := 0; i < 300; i++ {
		if _, err := r.e.Once(context.Background()); err != nil {
			t.Fatal(err)
		}
		var err error
		if f, err = flow.Get(context.Background(), r.pool, org, id); err != nil {
			t.Fatal(err)
		}
		if ok(f) {
			return f
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("flow %s stayed %s at %v", id, f.Status, f.CurrentStep)
	return nil
}

func waitingAt(step string) func(*flow.Flow) bool {
	return func(f *flow.Flow) bool {
		for _, s := range f.Steps {
			if s.Name == step && s.Status == flow.StepWaiting {
				return true
			}
		}
		return false
	}
}

func status(s string) func(*flow.Flow) bool { return func(f *flow.Flow) bool { return f.Status == s } }

func (r *rig) changeOf(t *testing.T, f *flow.Flow) custody.Change {
	t.Helper()
	var p struct {
		ChangeID string `json:"change_id"`
	}
	json.Unmarshal(f.Steps[0].Result, &p)
	c, err := r.svc.GetChange(context.Background(), p.ChangeID)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (r *rig) approve(t *testing.T, id string, actors ...string) {
	t.Helper()
	for _, a := range actors {
		if _, err := r.svc.AddChangeApproval(context.Background(), id, custody.ChangeApproval{Actor: a, Signature: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
}

func (r *rig) zone(t *testing.T, version int64, names ...string) {
	t.Helper()
	for _, n := range names {
		if _, err := r.pool.Exec(context.Background(), `INSERT INTO zone_status (name, heartbeat, setting_version) VALUES ($1, now(), $2) ON CONFLICT (name) DO UPDATE SET setting_version = $2`, n, version); err != nil {
			t.Fatal(err)
		}
	}
}

func (r *rig) audit(t *testing.T, typ, change string) int {
	t.Helper()
	var n int
	if err := r.pool.QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE topic = 'qv.audit' AND payload->>'type' = $1 AND payload->>'change' = $2`, typ, change).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The whole flow: propose, the operators' approvals (needs two, not the withdrawal tiers), then the zone: it is applied only when the gateway handed it over and the
// gateway and both cosigners report the version.
func TestGateSettingFlowEndToEnd(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	f := r.start(t, "carol", "k1")
	f = r.until(t, f.ID, waitingAt("await_approval"))
	c := r.changeOf(t, f)
	if c.Kind != "gate_setting" || c.RequestedBy != "carol" || c.Status != custody.ChangePending {
		t.Fatalf("change %+v", c)
	}
	var pl gateway.GatePayload
	if err := json.Unmarshal(c.Payload, &pl); err != nil || pl.Version != 1 || len(pl.Setting.Wallets) != 1 {
		t.Fatalf("payload %s %v", c.Payload, err)
	}
	// one approval is not enough (the zone needs two operators); the requester cannot approve
	r.approve(t, c.ID, "eve")
	if _, err := r.svc.AddChangeApproval(ctx, c.ID, custody.ChangeApproval{Actor: "carol", Signature: make([]byte, 64)}); !errors.Is(err, custody.ErrSelfApproval) {
		t.Errorf("the requester approved: %v", err)
	}
	if got, _ := r.svc.GetChange(ctx, c.ID); got.Status != custody.ChangePending {
		t.Fatalf("one operator approved: %s", got.Status)
	}
	r.approve(t, c.ID, "alice")
	f = r.until(t, f.ID, waitingAt("await_apply"))
	// the flow cannot be cancelled once the operators approved
	if _, err := flow.Cancel(ctx, r.pool, org, f.ID, "carol"); !errors.Is(err, flow.ErrIrreversible) {
		t.Errorf("cancel after approval: %v", err)
	}
	// nothing is applied on the business side's word: not before the gateway handed it over ...
	r.zone(t, 1, "gateway", "cosigner-b", "cosigner-c")
	r.until(t, f.ID, waitingAt("await_apply"))
	if got, _ := r.svc.GetChange(ctx, c.ID); got.Status != custody.ChangeApproved {
		t.Fatalf("applied although the gateway has not handed it over: %s", got.Status)
	}
	// ... the gateway hands it over (its marker), but a cosigner is still on the old version ...
	if _, err := r.pool.Exec(ctx, `SELECT zone_gate_change_mark($1::uuid, true, NULL)`, c.ID); err != nil {
		t.Fatal(err)
	}
	r.zone(t, 0, "cosigner-c")
	for i := 0; i < 15; i++ {
		r.e.Once(ctx)
		time.Sleep(10 * time.Millisecond)
	}
	if got, _ := r.svc.GetChange(ctx, c.ID); got.Status != custody.ChangeApproved {
		t.Fatalf("applied while a cosigner reports an older version: %s", got.Status)
	}
	// ... and when every checker reports the version it is applied and the flow finishes
	r.zone(t, 1, "cosigner-c")
	f = r.until(t, f.ID, status(flow.FlowSucceeded))
	if got, _ := r.svc.GetChange(ctx, c.ID); got.Status != custody.ChangeApplied {
		t.Fatalf("change %s after the flow succeeded", got.Status)
	}
	if n := r.audit(t, "console.change.applied", c.ID); n != 1 {
		t.Errorf("%d applied events", n)
	}
	var res struct{ Version int64 }
	json.Unmarshal(f.Steps[3].Result, &res)
	if res.Version != 1 {
		t.Errorf("finish result %s", f.Steps[3].Result)
	}
}

// A change the zone refused fails the flow with the zone's reason, and the business audit says so once.
func TestGateSettingFlowZoneRefusal(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	f := r.until(t, r.start(t, "carol", "k2").ID, waitingAt("await_approval"))
	c := r.changeOf(t, f)
	r.approve(t, c.ID, "eve", "alice")
	r.until(t, f.ID, waitingAt("await_apply"))
	if _, err := r.pool.Exec(ctx, `SELECT zone_gate_change_mark($1::uuid, false, 'fewer than min_operators')`, c.ID); err != nil {
		t.Fatal(err)
	}
	f = r.until(t, f.ID, status(flow.FlowFailed))
	last := f.Steps[2]
	if last.ErrorCode == nil || *last.ErrorCode != "apply_refused" || last.ErrorMsg == nil || !strings.Contains(*last.ErrorMsg, "min_operators") {
		t.Fatalf("step %+v", last)
	}
	if n := r.audit(t, "console.change.apply_failed", c.ID); n != 1 {
		t.Errorf("%d apply_failed events", n)
	}
	// retrying the step does not apply it either, and does not repeat the event
	if _, err := flow.Retry(ctx, r.pool, org, f.ID, "await_apply", "carol"); err != nil {
		t.Fatal(err)
	}
	r.until(t, f.ID, status(flow.FlowFailed))
	if n := r.audit(t, "console.change.apply_failed", c.ID); n != 1 {
		t.Errorf("%d apply_failed events after a retry", n)
	}
	if got, _ := r.svc.GetChange(ctx, c.ID); got.Status == custody.ChangeApplied {
		t.Error("a refused change was applied")
	}
}

// A change that is rejected or expires before the operators approve it fails the flow; propose is idempotent (a second run finds its change).
func TestGateSettingFlowRejectedAndIdempotentPropose(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	f := r.until(t, r.start(t, "carol", "k3").ID, waitingAt("await_approval"))
	c := r.changeOf(t, f)
	if _, err := r.svc.RejectChange(ctx, c.ID, "eve", "not now"); err != nil {
		t.Fatal(err)
	}
	f = r.until(t, f.ID, status(flow.FlowFailed))
	if code := f.Steps[1].ErrorCode; code == nil || *code != "change_rejected" {
		t.Errorf("step %+v", f.Steps[1])
	}
	// propose again for the same flow (as after a crash): the same change, not a second one
	res, err := propose(ctx, r.svc, &flow.In{FlowID: f.ID, RequestedBy: "carol", Params: f.Params})
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		ChangeID string `json:"change_id"`
	}
	json.Unmarshal(res, &p)
	if p.ChangeID != c.ID {
		t.Errorf("propose made another change: %s vs %s", p.ChangeID, c.ID)
	}
	// an invalid setting is refused at the API (params) before any flow exists
	k, _ := r.reg.Get("gate_setting")
	for name, params := range map[string]string{
		"no setting":    `{}`,
		"unknown field": `{"setting": {"audience": "a", "keys": [{"kid": "g", "public_key": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}], "wallets": []}, "x": 1}`,
		"bad wallet id": `{"setting": {"audience": "a", "keys": [{"kid": "g", "public_key": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}], "wallets": [{"wallet_id": "nope", "partition": "p"}]}}`,
		"no audience":   `{"setting": {"audience": "", "wallets": []}}`,
		"a bad key":     `{"setting": {"audience": "a", "keys": [{"kid": "k", "public_key": "short"}], "wallets": []}}`,
		"a bad limit":   `{"setting": {"audience": "a", "keys": [{"kid": "g", "public_key": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}], "wallets": [{"wallet_id": "` + walletID + `", "partition": "p", "limits": {"USDC": {"per_payment": "-1", "per_hour": "1", "per_day": "1"}}}]}}`,
	} {
		if _, err := k.Validate(json.RawMessage(params)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// V9.1: cancelling a gate_setting flow before approval withdraws its change request, atomically with the cancel.
func TestCancelWithdrawsThePendingChange(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	f := r.until(t, r.start(t, "carol", "c1").ID, waitingAt("await_approval"))
	c := r.changeOf(t, f)
	if c.Status != custody.ChangePending {
		t.Fatalf("change %s", c.Status)
	}
	if _, err := flow.CancelBy(ctx, r.pool, r.reg, org, f.ID, "carol", false); err != nil {
		t.Fatal(err)
	}
	got, err := r.svc.GetChange(ctx, c.ID)
	if err != nil || got.Status != custody.ChangeCancelled {
		t.Fatalf("change after the cancel: %+v %v", got.Status, err)
	}
	// an approval is refused as for any settled change
	if _, err := r.svc.AddChangeApproval(ctx, c.ID, custody.ChangeApproval{Actor: "bob", Signature: make([]byte, 64)}); !errors.Is(err, custody.ErrChangeNotPending) {
		t.Errorf("approval of the cancelled change: %v", err)
	}
	if n := r.audit(t, "change.cancelled", c.ID); n != 1 {
		t.Errorf("change.cancelled events: %d", n)
	}
	var flowID, by string
	if err := r.pool.QueryRow(ctx, `SELECT payload->>'flow_id', payload->>'requested_by' FROM outbox WHERE topic='qv.audit' AND payload->>'type'='change.cancelled' AND payload->>'change_id'=$1`, c.ID).Scan(&flowID, &by); err != nil || flowID != f.ID.String() || by != "carol" {
		t.Errorf("the event: flow_id=%q requested_by=%q (%v)", flowID, by, err)
	}
	f2, _ := flow.Get(ctx, r.pool, org, f.ID)
	if f2.Status != flow.FlowCancelled {
		t.Errorf("flow %s", f2.Status)
	}
}

// Someone other than the requester (not an admin) cannot cancel: the flow and its change stay as they are. An admin can.
func TestCancelByAnotherPersonIsRefused(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	f := r.until(t, r.start(t, "carol", "c2").ID, waitingAt("await_approval"))
	c := r.changeOf(t, f)
	if _, err := flow.CancelBy(ctx, r.pool, r.reg, org, f.ID, "mallory", false); !errors.Is(err, flow.ErrNotRequester) {
		t.Fatalf("cancel by another operator: %v", err)
	}
	if got, _ := r.svc.GetChange(ctx, c.ID); got.Status != custody.ChangePending {
		t.Errorf("the change is %s after a refused cancel", got.Status)
	}
	if f2, _ := flow.Get(ctx, r.pool, org, f.ID); f2.Status == flow.FlowCancelled {
		t.Error("the flow was cancelled by another operator")
	}
	if _, err := flow.CancelBy(ctx, r.pool, r.reg, org, f.ID, "root", true); err != nil {
		t.Fatalf("cancel by an admin: %v", err)
	}
	if got, _ := r.svc.GetChange(ctx, c.ID); got.Status != custody.ChangeCancelled {
		t.Errorf("the change is %s after the admin's cancel", got.Status)
	}
}

// An approved change is not withdrawn: the cancel is refused and nothing changes.
func TestCancelAfterApprovalIsRefused(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	f := r.until(t, r.start(t, "carol", "c3").ID, waitingAt("await_approval"))
	c := r.changeOf(t, f)
	r.approve(t, c.ID, "alice", "bob")
	if _, err := flow.CancelBy(ctx, r.pool, r.reg, org, f.ID, "carol", false); !errors.Is(err, flow.ErrIrreversible) {
		t.Fatalf("cancel after approval: %v", err)
	}
	if got, _ := r.svc.GetChange(ctx, c.ID); got.Status != custody.ChangeApproved {
		t.Errorf("the change is %s", got.Status)
	}
	if f2, _ := flow.Get(ctx, r.pool, org, f.ID); f2.Status == flow.FlowCancelled {
		t.Error("the flow was cancelled")
	}
	if n := r.audit(t, "change.cancelled", c.ID); n != 0 {
		t.Errorf("change.cancelled events: %d", n)
	}
}

// A change that has expired is left as it is (expired); the flow still cancels.
func TestCancelWhenTheChangeAlreadyExpired(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	f := r.until(t, r.start(t, "carol", "c4").ID, waitingAt("await_approval"))
	c := r.changeOf(t, f)
	r.svc.Now = func() time.Time { return time.Now().Add(3 * time.Hour) } // past the change's expiry
	if _, err := flow.CancelBy(ctx, r.pool, r.reg, org, f.ID, "carol", false); err != nil {
		t.Fatal(err)
	}
	if f2, _ := flow.Get(ctx, r.pool, org, f.ID); f2.Status != flow.FlowCancelled {
		t.Errorf("flow %s", f2.Status)
	}
	got, _ := r.svc.GetChange(ctx, c.ID)
	if got.Status != custody.ChangeExpired {
		t.Errorf("the change is %s, want expired", got.Status)
	}
	if n := r.audit(t, "change.cancelled", c.ID); n != 0 {
		t.Errorf("change.cancelled events: %d", n)
	}
}

func (r *rig) changesOfFlow(t *testing.T, f *flow.Flow) []string {
	t.Helper()
	rows, err := r.pool.Query(context.Background(), `SELECT status FROM change_requests WHERE idempotency_key = $1`, "flow-"+f.ID.String())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

// V9.1 fix1, the cancel comes first: the flow is cancelled before propose stores its change; propose then stores nothing.
func TestProposeAfterTheFlowWasCancelledStoresNothing(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	f := r.start(t, "carol", "race-a")
	if _, err := flow.CancelBy(ctx, r.pool, r.reg, org, f.ID, "carol", false); err != nil {
		t.Fatal(err)
	}
	if _, err := propose(ctx, r.svc, &flow.In{FlowID: f.ID, RequestedBy: "carol", Params: f.Params}); !errors.Is(err, ErrFlowNotActive) {
		t.Fatalf("propose of a cancelled flow: %v", err)
	}
	if got := r.changesOfFlow(t, f); len(got) != 0 {
		t.Errorf("a cancelled flow has changes: %v", got)
	}
}

// V9.1 fix1, the cancel lands while propose is between its check and its insert: the cancel waits for propose's transaction, then finds the change and withdraws it.
// No pending change is left behind.
func TestCancelDuringProposeWithdrawsTheChange(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	f := r.start(t, "carol", "race-b")
	reached, release := make(chan struct{}), make(chan struct{})
	proposeHook = func() { close(reached); <-release }
	t.Cleanup(func() { proposeHook = nil })
	proposed := make(chan error, 1)
	go func() {
		_, err := propose(ctx, r.svc, &flow.In{FlowID: f.ID, RequestedBy: "carol", Params: f.Params})
		proposed <- err
	}()
	select {
	case <-reached: // propose holds the flow row and has not inserted yet
	case err := <-proposed:
		t.Fatalf("propose never took the flow's lock before inserting (%v)", err)
	case <-time.After(10 * time.Second):
		t.Fatal("propose did not reach its lock")
	}
	cancelled := make(chan error, 1)
	go func() {
		_, err := flow.CancelBy(ctx, r.pool, r.reg, org, f.ID, "carol", false)
		cancelled <- err
	}()
	select {
	case err := <-cancelled:
		t.Fatalf("the cancel did not wait for propose's transaction: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	if err := <-proposed; err != nil {
		t.Fatalf("propose: %v", err)
	}
	if err := <-cancelled; err != nil {
		t.Fatalf("cancel: %v", err)
	}
	got := r.changesOfFlow(t, f)
	if len(got) != 1 || got[0] != custody.ChangeCancelled {
		t.Errorf("changes of the cancelled flow: %v, want one cancelled", got)
	}
}

// roleRig is the rig with the services' real database roles, as production runs them: the core (qv_core) records approvals and cancels, the worker
// (qv_worker) runs the flow's steps. The superuser pool (r.pool) only seeds what the zone would write (zone_status) and reads what a test checks.
type roleRig struct {
	*rig
	core, worker *pgxpool.Pool
	wsvc         *custody.Service
}

func newRoleRig(t *testing.T) *roleRig {
	t.Helper()
	gateway.RegisterChangeKinds()
	pool := dbtest.New(t)
	rolePool := func(cert, role string) *pgxpool.Pool {
		p, err := pgxpool.New(context.Background(), pkitest.WithCert(dbtest.ServiceDSN(t, dbtest.DSN(pool), role), pki.ZoneBusiness, cert, pki.ZoneBusiness))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		return p
	}
	core, worker := rolePool("core", dbtest.RoleCore), rolePool("worker", dbtest.RoleWorker)
	cfg := &custody.Config{Chain: "eth", Tiers: map[string][]custody.Tier{"USDC": {{Min: big.NewInt(0), Approvals: 1}}}}
	svc, wsvc := custody.New(core, cfg, nil, nil), custody.New(worker, cfg, nil, nil)
	for _, x := range []*custody.Service{svc, wsvc} {
		x.ChangeCfg = custody.ChangeSettings{Org: org, Production: true, TTL: time.Hour, GateSettingApprovals: 2}
	}
	reg := flow.NewRegistry(auth.Production)
	if err := reg.Register(GateSetting(wsvc)); err != nil {
		t.Fatal(err)
	}
	r := &rig{pool: pool, svc: svc, reg: reg, e: &flow.Engine{Pool: worker, Reg: reg, Poll: 10 * time.Millisecond, WaitPoll: 10 * time.Millisecond}}
	return &roleRig{rig: r, core: core, worker: worker, wsvc: wsvc}
}

func (r *roleRig) withdrawals(t *testing.T, id string) int {
	t.Helper()
	var n int
	if err := r.pool.QueryRow(context.Background(), `SELECT count(*) FROM gate_change_withdrawals WHERE change_id = $1`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The kind gate-change race (H-gate-change-race): the zone reports version 1, the flow proposes version 2, then a setting is applied OUTSIDE the console (gate.sh's
// qv-approvers gate-apply) and the gateway reports version 2 before the operators sign. Before the fix the change took both approvals and the gateway burnt it
// (ErrGateVersionStale: "version 2, the zone holds 2"). Now the change is withdrawn (by the approval in the core, or by await_approval in the worker) and the
// flow fails with setting_superseded. Everything runs under the services' own roles.
func TestGateSettingSupersededBeforeApproval(t *testing.T) {
	ctx := context.Background()
	// setup proposes version 2 over a zone at 1; superseded moves the gateway to 2 (the cosigners' reports still lag)
	setup := func(t *testing.T, key string, superseded bool) (*roleRig, *flow.Flow, custody.Change) {
		r := newRoleRig(t)
		r.zone(t, 1, "gateway", "cosigner-b", "cosigner-c")
		f := r.until(t, r.start(t, "carol", key).ID, waitingAt("await_approval"))
		c := r.changeOf(t, f)
		var pl gateway.GatePayload
		if err := json.Unmarshal(c.Payload, &pl); err != nil || pl.Version != 2 {
			t.Fatalf("payload %s %v", c.Payload, err)
		}
		if superseded {
			r.zone(t, 2, "gateway")
		}
		return r, f, c
	}
	stepCode := func(t *testing.T, f *flow.Flow, want string) {
		t.Helper()
		if st := f.Steps[1]; st.ErrorCode == nil || *st.ErrorCode != want {
			t.Fatalf("await_approval %+v, want error %s", st, want)
		}
	}
	t.Run("approval (core)", func(t *testing.T) {
		r, f, c := setup(t, "k-sup-1", true)
		got, err := r.svc.AddChangeApproval(ctx, c.ID, custody.ChangeApproval{Actor: "eve", Signature: make([]byte, 64)})
		if !errors.Is(err, custody.ErrGateChangeSuperseded) {
			t.Fatalf("approval of a superseded change: %v (status %s)", err, got.Status)
		}
		got, _ = r.svc.GetChange(ctx, c.ID)
		if got.Status != custody.ChangeCancelled || len(got.Approvals) != 0 {
			t.Fatalf("change %s with %d approvals", got.Status, len(got.Approvals))
		}
		if r.audit(t, "change.cancelled", c.ID) != 1 || r.withdrawals(t, c.ID) != 1 {
			t.Errorf("%d change.cancelled events, %d withdrawal rows", r.audit(t, "change.cancelled", c.ID), r.withdrawals(t, c.ID))
		}
		if _, err := r.svc.AddChangeApproval(ctx, c.ID, custody.ChangeApproval{Actor: "alice", Signature: make([]byte, 64)}); !errors.Is(err, custody.ErrChangeNotPending) {
			t.Errorf("a second approval: %v", err)
		}
		// the worker's next poll finds the change cancelled by the approval and reads why: setting_superseded, not change_cancelled
		stepCode(t, r.until(t, f.ID, status(flow.FlowFailed)), "setting_superseded")
	})
	t.Run("await_approval (worker)", func(t *testing.T) {
		r, f, c := setup(t, "k-sup-2", true)
		stepCode(t, r.until(t, f.ID, status(flow.FlowFailed)), "setting_superseded")
		if got, _ := r.svc.GetChange(ctx, c.ID); got.Status != custody.ChangeCancelled {
			t.Fatalf("change %s", got.Status)
		}
		if r.audit(t, "change.cancelled", c.ID) != 1 || r.withdrawals(t, c.ID) != 1 {
			t.Errorf("%d change.cancelled events, %d withdrawal rows", r.audit(t, "change.cancelled", c.ID), r.withdrawals(t, c.ID))
		}
	})
	t.Run("a plain cancel stays change_cancelled and gets no record", func(t *testing.T) {
		// the requester cancels; the zone passes the version afterwards: the function acts only on pending changes
		r, f, c := setup(t, "k-sup-3", false)
		if _, err := r.svc.CancelChange(ctx, c.ID, "carol"); err != nil {
			t.Fatal(err)
		}
		r.zone(t, 2, "gateway")
		for _, p := range []*pgxpool.Pool{r.core, r.worker} {
			var zv *int64
			if err := p.QueryRow(ctx, `SELECT withdraw_superseded_gate_change($1::uuid)`, c.ID).Scan(&zv); err != nil || zv != nil {
				t.Fatalf("on a cancelled change: %v %v", zv, err)
			}
		}
		stepCode(t, r.until(t, f.ID, status(flow.FlowFailed)), "change_cancelled")
		if n := r.withdrawals(t, c.ID); n != 0 {
			t.Errorf("%d withdrawal rows for a change its requester cancelled", n)
		}
	})
	t.Run("no service writes the record directly", func(t *testing.T) {
		// a change the requester cancelled and the zone then passed: the trigger alone would accept a row for it; the roles may not insert at all
		r, _, c := setup(t, "k-sup-4", false)
		if _, err := r.svc.CancelChange(ctx, c.ID, "carol"); err != nil {
			t.Fatal(err)
		}
		r.zone(t, 2, "gateway")
		for name, p := range map[string]*pgxpool.Pool{"core": r.core, "worker": r.worker} {
			_, err := p.Exec(ctx, `INSERT INTO gate_change_withdrawals (change_id, reason, zone_version) VALUES ($1, 'superseded', 2)`, c.ID)
			var pe *pgconn.PgError
			if !errors.As(err, &pe) || pe.Code != "42501" {
				t.Errorf("%s inserted a withdrawal: %v", name, err)
			}
		}
		if n := r.withdrawals(t, c.ID); n != 0 {
			t.Errorf("%d withdrawal rows", n)
		}
	})
	t.Run("not superseded or not gate_setting: nothing changes", func(t *testing.T) {
		r, _, c := setup(t, "k-sup-5", false)
		r.zone(t, 5, "cosigner-b") // a cosigner ahead counts for nothing: the gateway's row is the measure
		// another kind of change, pending, with a "version" the gateway passes
		dev := custody.New(r.core, &custody.Config{Chain: "eth"}, nil, nil)
		dev.ChangeCfg = custody.ChangeSettings{Org: org, Production: false, TTL: time.Hour}
		other, _, err := dev.CreateChange(ctx, custody.ChangeRequest{Kind: "noop", Payload: []byte(`{"note":"x"}`), RequestedBy: "carol", IdempotencyKey: "k-noop"})
		if err != nil {
			t.Fatal(err)
		}
		for name, p := range map[string]*pgxpool.Pool{"core": r.core, "worker": r.worker} {
			for _, id := range []string{c.ID, other.ID, uuid.NewString()} {
				var zv *int64
				if err := p.QueryRow(ctx, `SELECT withdraw_superseded_gate_change($1::uuid)`, id).Scan(&zv); err != nil || zv != nil {
					t.Fatalf("%s on %s: %v %v", name, id, zv, err)
				}
			}
		}
		for _, id := range []string{c.ID, other.ID} {
			if got, _ := r.svc.GetChange(ctx, id); got.Status != custody.ChangePending || r.withdrawals(t, id) != 0 {
				t.Errorf("change %s is %s with %d withdrawal rows", id, got.Status, r.withdrawals(t, id))
			}
		}
		r.approve(t, c.ID, "eve") // the core records it: not superseded
		if got, _ := r.svc.GetChange(ctx, c.ID); got.Status != custody.ChangePending || len(got.Approvals) != 1 {
			t.Fatalf("change %s with %d approvals", got.Status, len(got.Approvals))
		}
	})
}

// Guard: withdraw_superseded_gate_change runs as its owner, and zone_status is FORCE ROW LEVEL SECURITY, so the owner reads the gateway's row only through a
// policy of its own. Where the owner is a superuser (compose, these tests) the policy is never needed and the tests above cannot miss it; where it is a plain
// role (CloudNativePG's initdb owner in kind and production) the function would see no gateway row and never withdraw. So the policy is checked here.
func TestSupersededWithdrawalOwnerReadsTheGatewayRow(t *testing.T) {
	pool := dbtest.New(t)
	var n int
	err := pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_policies p JOIN pg_proc f ON f.proname = 'withdraw_superseded_gate_change'
		WHERE p.tablename = 'zone_status' AND p.cmd IN ('SELECT', 'ALL') AND pg_get_userbyid(f.proowner) = ANY (p.roles) AND p.qual LIKE '%''gateway''::text%' AND p.qual NOT LIKE '%LIKE%'`).Scan(&n)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("%d read policies on zone_status's gateway row for the owner of withdraw_superseded_gate_change, want 1", n)
	}
}
