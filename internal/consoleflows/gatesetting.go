// Package consoleflows has the flow kinds of the console that need the rest of the Vault: they are registered by the programs that run or accept them
// (qv-worker runs the steps, qv-core only checks params), on top of the engine of internal/flow.
package consoleflows

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
)

// Kind gate_setting: change the Gate setting from the console (V9).
//
//	params  {"setting": <the whole next setting, as the zone parses it: audience, keys, retired, skew_seconds, max_ttl_seconds, wallets>}
//	propose         records the change request (kind gate_setting, version = one above what the signing zone reports) for the zone operators; idempotent (keyed
//	                by the flow). Reversible: nothing has left the business side.
//	await_approval  waits for the operators' approvals (recorded by the core as for any change); a rejected, cancelled or expired change fails the step. A pending
//	                change whose version the gateway already reports in force (a setting applied outside the console after the proposal) is withdrawn and fails
//	                the step with setting_superseded, before the operators sign a change the zone would refuse as stale.
//	await_apply     waits until the signing zone has the setting: the gateway applied it and forwarded it, and the gateway and every cosigner report its version.
//	                Then the change is marked applied. A change the zone refused (its reason is on the change) fails the step. IRREVERSIBLE: once the operators have
//	                approved, the flow cannot be cancelled from the console.
//	finish          nothing left to do; the result says which version is in force.
//
// Cancelling the flow before approval WITHDRAWS the change request (V9.1): in the cancel's own transaction a pending change becomes cancelled (audit
// change.cancelled with change_id, flow_id, requested_by), so no operator can approve it any more (the core answers 409 "no longer awaiting approval"). Who
// may cancel: the flow's requester, or a console-admin (anyone else: 403). A change the operators have approved is not withdrawn and the cancel is refused
// (409 flow_irreversible), as it is once await_apply has started; a change already rejected, expired or cancelled is left as it is and the flow cancels.

// Params is the params of the kind.
type Params struct {
	Setting gateway.GateSettingFile `json:"setting"`
}

// GateSetting is the kind. svc is the custody service of the program that runs the steps (the worker's); the core registers the same kind only to check params.
func GateSetting(svc *custody.Service) flow.Kind {
	return flow.Kind{
		Name: "gate_setting",
		Validate: func(raw json.RawMessage) (json.RawMessage, error) {
			var p Params
			if err := strictParams(raw, &p); err != nil {
				return nil, &flow.ParamError{Field: "params", Message: `params must be {"setting": {...}}: ` + err.Error()}
			}
			pj, _ := json.Marshal(gateway.GatePayload{Version: 1, Setting: p.Setting})
			if err := gateway.ValidateGatePayload(pj); err != nil {
				return nil, &flow.ParamError{Field: "params.setting", Message: err.Error()}
			}
			return json.Marshal(p)
		},
		OnCancel: func(ctx context.Context, tx pgx.Tx, c flow.CancelCtx) error {
			err := svc.WithdrawFlowChange(ctx, tx, c.RequestedBy, "flow-"+c.FlowID.String(), c.FlowID.String(), c.Actor)
			if errors.Is(err, custody.ErrChangeApproved) {
				return flow.ErrIrreversible // the operators have approved it: no longer withdrawable
			}
			return err
		},
		Steps: []flow.Step{
			{Name: "propose", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) { return propose(ctx, svc, in) }},
			{Name: "await_approval", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) { return awaitApproval(ctx, svc, in) }},
			{Name: "await_apply", Irreversible: true, Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) { return awaitApply(ctx, svc, in) }},
			{Name: "finish", Run: func(_ context.Context, in *flow.In) (json.RawMessage, error) {
				var r struct {
					Version int64 `json:"version"`
				}
				_ = json.Unmarshal(in.Results["propose"], &r)
				return json.Marshal(map[string]any{"version": r.Version, "in_force": true})
			}},
		},
	}
}

func strictParams(raw json.RawMessage, v any) error {
	dec := json.NewDecoder(bytesReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func changeKey(in *flow.In) string { return "flow-" + in.FlowID.String() }

type proposed struct {
	ChangeID string `json:"change_id"`
	Version  int64  `json:"version"`
	Hash     string `json:"hash"`
}

// settingWiring says how the gate_setting steps are named and keyed in the flow that holds them (the kind gate_setting: propose / await_approval / await_apply and the change key
// flow-<id>; gate_onboarding holds them under its own names with a suffix on the key) and where the next setting comes from (the kind: its params; the onboarding: the setting in force
// with the new Gate added).
type settingWiring struct {
	propose, approval, apply string
	keySuffix                string
	// reproposeMax is how many times the flow re-proposes after its change was cancelled as superseded (a manual change applied first), under the key suffix -rN; 0: never (the kind gate_setting
	// fails with setting_superseded and the operator starts again from the current draft).
	reproposeMax int
	next         func(ctx context.Context, in *flow.In) (gateway.GateSettingFile, error)
}

func (w settingWiring) key(in *flow.In) string { return changeKey(in) + w.keySuffix }

// keyN is the key of the n-th proposal: n = 0 is the first (key), n >= 1 a re-proposal (key-rN).
func (w settingWiring) keyN(in *flow.In, n int) string {
	if n == 0 {
		return w.key(in)
	}
	return w.key(in) + "-r" + strconv.Itoa(n)
}

// latest is the newest proposal of the flow (its highest n) and whether there is one: a re-run after a crash finds the same change.
func (w settingWiring) latest(ctx context.Context, svc *custody.Service, in *flow.In) (c custody.Change, n int, found bool, err error) {
	for i := 0; i <= w.reproposeMax; i++ {
		ci, e := svc.ChangeByKey(ctx, in.RequestedBy, w.keyN(in, i))
		if errors.Is(e, custody.ErrNotFound) {
			break
		}
		if e != nil {
			return c, 0, false, e
		}
		c, n, found = ci, i, true
	}
	return c, n, found, nil
}

// supersededNow says whether the change was cancelled because the zone passed its version, withdrawing it first when it is still pending and the zone has passed it.
func supersededNow(ctx context.Context, svc *custody.Service, c custody.Change) (bool, error) {
	switch c.EffectiveStatus(time.Now()) {
	case custody.ChangePending:
		return svc.WithdrawGateChangeIfSuperseded(ctx, c.ID)
	case custody.ChangeCancelled:
		return svc.GateChangeSuperseded(ctx, c.ID)
	}
	return false, nil
}

func defaultSettingWiring() settingWiring {
	return settingWiring{propose: "propose", approval: "await_approval", apply: "await_apply", next: func(_ context.Context, in *flow.In) (gateway.GateSettingFile, error) {
		var p Params
		err := json.Unmarshal(in.Params, &p)
		return p.Setting, err
	}}
}

func propose(ctx context.Context, svc *custody.Service, in *flow.In) (json.RawMessage, error) {
	return proposeW(ctx, svc, in, defaultSettingWiring())
}

func proposeW(ctx context.Context, svc *custody.Service, in *flow.In, w settingWiring) (json.RawMessage, error) {
	ctx = custody.WithActor(ctx, in.RequestedBy)
	n := 0
	if w.reproposeMax == 0 {
		if c, err := svc.ChangeByKey(ctx, in.RequestedBy, w.key(in)); err == nil { // a second run (after a crash): the change is already there
			var p gateway.GatePayload
			_ = json.Unmarshal(c.Payload, &p)
			return json.Marshal(proposed{ChangeID: c.ID, Version: p.Version, Hash: hex.EncodeToString(c.Hash[:])})
		} else if !errors.Is(err, custody.ErrNotFound) {
			return nil, err
		}
	} else {
		c, last, found, err := w.latest(ctx, svc, in)
		if err != nil {
			return nil, err
		}
		if found {
			sup, err := supersededNow(ctx, svc, c)
			if err != nil {
				return nil, err
			}
			if !sup { // live (or ended another way, which the await steps report): this is the change
				var p gateway.GatePayload
				_ = json.Unmarshal(c.Payload, &p)
				return json.Marshal(proposed{ChangeID: c.ID, Version: p.Version, Hash: hex.EncodeToString(c.Hash[:])})
			}
			if last >= w.reproposeMax {
				var p gateway.GatePayload
				_ = json.Unmarshal(c.Payload, &p)
				return nil, supersededError(p.Version)
			}
			n = last + 1 // re-propose on the new base
		}
	}
	setting, err := w.next(ctx, in)
	if err != nil {
		return nil, err
	}
	v, err := svc.NextGateVersion(ctx)
	if err != nil {
		return nil, err
	}
	payload, _ := json.Marshal(gateway.GatePayload{Version: v, Setting: setting})
	c, _, err := svc.CreateChange(ctx, custody.ChangeRequest{Kind: gateway.ChangeKindGateSetting, Payload: payload, RequestedBy: in.RequestedBy, IdempotencyKey: w.keyN(in, n),
		Guard: func(ctx context.Context, tx pgx.Tx) error { return flowStillActive(ctx, tx, in.FlowID) }})
	var ic *custody.InvalidChange
	if errors.As(err, &ic) {
		return nil, &flow.StepError{Code: "invalid_setting", Message: ic.Msg}
	}
	if err != nil {
		return nil, err
	}
	return json.Marshal(proposed{ChangeID: c.ID, Version: v, Hash: hex.EncodeToString(c.Hash[:])})
}

// withLatestProposal is what the await steps of a flow that re-proposes run first: it runs the propose step again (it returns the live change as it is, or re-proposes when the zone passed
// it) and hands the await step an In whose propose result is that change.
func withLatestProposal(ctx context.Context, svc *custody.Service, in *flow.In, w settingWiring) (*flow.In, error) {
	raw, err := proposeW(ctx, svc, in, w)
	if err != nil {
		return nil, err
	}
	c := *in
	c.Results = make(map[string]json.RawMessage, len(in.Results))
	for k, v := range in.Results {
		c.Results[k] = v
	}
	c.Results[w.propose] = raw
	return &c, nil
}

// proposeHook is a test hook: it runs inside propose's transaction after the flow row is locked and before the change is inserted.
var proposeHook func()

// ErrFlowNotActive is what propose returns when its flow was cancelled (or ended) while it ran: nothing is stored.
var ErrFlowNotActive = errors.New("consoleflows: the flow is no longer running, so its change is not proposed")

// flowStillActive takes the flow row FOR SHARE and checks it is running or waiting, in the transaction that inserts the change. Cancel takes the same row FOR UPDATE, so the
// two serialize: a cancel that comes first makes this fail (no change), one that comes after finds the change and withdraws it. Without the lock a cancel could run between
// "no change yet" and the insert and leave a cancelled flow with a pending change.
func flowStillActive(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	var st string
	if err := tx.QueryRow(ctx, `SELECT status FROM flows WHERE id = $1 FOR SHARE`, id).Scan(&st); err != nil {
		return err
	}
	if proposeHook != nil {
		proposeHook()
	}
	if st != flow.FlowRunning && st != flow.FlowWaiting {
		return ErrFlowNotActive
	}
	return nil
}

func proposal(in *flow.In) (proposed, error) { return proposalOf(in, "propose") }

func proposalOf(in *flow.In, step string) (proposed, error) {
	var p proposed
	if err := json.Unmarshal(in.Results[step], &p); err != nil || p.ChangeID == "" {
		return p, fmt.Errorf("the %s step has no change", step)
	}
	return p, nil
}

func awaitApproval(ctx context.Context, svc *custody.Service, in *flow.In) (json.RawMessage, error) {
	return awaitApprovalW(ctx, svc, in, "propose")
}

func awaitApprovalW(ctx context.Context, svc *custody.Service, in *flow.In, proposeStep string) (json.RawMessage, error) {
	p, err := proposalOf(in, proposeStep)
	if err != nil {
		return nil, err
	}
	c, err := svc.GetChange(ctx, p.ChangeID)
	if err != nil {
		return nil, err
	}
	if c.EffectiveStatus(time.Now()) == custody.ChangePending && c.Kind == gateway.ChangeKindGateSetting {
		withdrawn, err := svc.WithdrawGateChangeIfSuperseded(ctx, p.ChangeID)
		if err != nil {
			return nil, err
		}
		if withdrawn {
			return nil, supersededError(p.Version)
		}
	}
	if c.EffectiveStatus(time.Now()) == custody.ChangeCancelled && c.Kind == gateway.ChangeKindGateSetting {
		// withdrawn by an operator's approval (409 superseded on the approval route): the database recorded why
		sup, err := svc.GateChangeSuperseded(ctx, p.ChangeID)
		if err != nil {
			return nil, err
		}
		if sup {
			return nil, supersededError(p.Version)
		}
	}
	switch st := c.EffectiveStatus(time.Now()); st {
	case custody.ChangeApproved, custody.ChangeApplied:
		return json.Marshal(map[string]any{"change_id": p.ChangeID, "approvals": len(c.Approvals)})
	case custody.ChangeRejected, custody.ChangeCancelled, custody.ChangeExpired:
		return nil, &flow.StepError{Code: "change_" + st, Message: "the change request was " + st + " before enough operators approved it"}
	}
	return nil, flow.ErrNotYet
}

func supersededError(version int64) error {
	return &flow.StepError{Code: "setting_superseded", Message: fmt.Sprintf("the signing zone already holds gate setting version %d or a newer one (applied outside this flow after it proposed), so the change was withdrawn before the operators signed it; start a new change from the current draft", version)}
}

func awaitApply(ctx context.Context, svc *custody.Service, in *flow.In) (json.RawMessage, error) {
	return awaitApplyW(ctx, svc, in, "propose")
}

func awaitApplyW(ctx context.Context, svc *custody.Service, in *flow.In, proposeStep string) (json.RawMessage, error) {
	p, err := proposalOf(in, proposeStep)
	if err != nil {
		return nil, err
	}
	g, err := svc.GateProgress(ctx, p.ChangeID)
	if err != nil {
		return nil, err
	}
	if g.ApplyError != nil {
		if nerr := svc.NoteGateChangeApplyFailed(ctx, p.ChangeID, *g.ApplyError); nerr != nil {
			return nil, nerr
		}
		return nil, &flow.StepError{Code: "apply_refused", Message: "the signing zone refused the change: " + *g.ApplyError}
	}
	if g.Status == custody.ChangeApplied {
		return json.Marshal(map[string]any{"change_id": p.ChangeID, "version": p.Version})
	}
	if !g.HandedOver || !g.InForce {
		return nil, flow.ErrNotYet
	}
	if err := svc.MarkGateChangeApplied(ctx, p.ChangeID); err != nil {
		if errors.Is(err, custody.ErrNotYet) {
			return nil, flow.ErrNotYet
		}
		return nil, err
	}
	return json.Marshal(map[string]any{"change_id": p.ChangeID, "version": p.Version})
}
