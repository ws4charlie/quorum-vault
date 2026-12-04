package consoleflows

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/ceremony"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/flow"
)

// Kind dkg (V13a): a new key made by the parties, authorized by the party admins' offline signatures, run by the ceremony runner in the signing zone.
//
//	params  {"scheme": "ecdsa-2of3" | "ed25519-2of3" | "hd", "curve": "secp256k1" | "ed25519" (hd only), "window_seconds": 60..86400 (default one hour)}
//	propose         the core's change of kind dkg_authorization: the keyset id (minted from the flow's id: unique, never reused), the scheme and curve, the parties' admin domain, the
//	                request window and a nonce. The admins sign the v2 request message these make (`qv-party-admin sign`) and upload their signatures to POST /v2/changes/{id}/party-signatures.
//	await_approval  waits until M distinct configured admin keys have signed (the core's count; the runner and the parties check again). Fails when the change is rejected, cancelled or
//	                expired, or the request window passes first (the parties would refuse the file: make a new flow).
//	await_ceremony  waits for the runner's marker. IRREVERSIBLE (the signatures are collected and the ceremony may be running). A refusal of the runner or a failed ceremony fails the step
//	                with its reason; a success marks the change applied and the step's result is the keyset, public key, generation and addresses.
//	finish          nothing left to do.
//
// The flow carries public data only. No share, seed or signing key is in the flow, the change, the audit trail or a log.

// DKGParams are the params of the kind.
type DKGParams struct {
	Scheme        string `json:"scheme"`
	Curve         string `json:"curve,omitempty"`
	WindowSeconds int    `json:"window_seconds,omitempty"`
}

// ValidateDKGParams checks the params and returns them in canonical form.
func ValidateDKGParams(raw json.RawMessage) (json.RawMessage, error) {
	var p DKGParams
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, &flow.ParamError{Field: "params", Message: "params must be {scheme, curve, window_seconds}: " + err.Error()}
	}
	if _, _, err := (ceremony.Payload{Scheme: p.Scheme, Curve: p.Curve}).Enums(); err != nil {
		return nil, &flow.ParamError{Field: "params.scheme", Message: err.Error()}
	}
	if p.WindowSeconds != 0 && (p.WindowSeconds < int(ceremony.MinWindow/time.Second) || p.WindowSeconds > int(ceremony.MaxWindow/time.Second)) {
		return nil, &flow.ParamError{Field: "params.window_seconds", Message: "window_seconds is from 60 to 86400"}
	}
	return json.Marshal(p)
}

type dkgProposed struct {
	ChangeID           string `json:"change_id"`
	KeysetID           string `json:"keyset_id"`
	ExpiresUnix        int64  `json:"request_expires_unix"`
	SignaturesRequired int    `json:"signatures_required"`
}

// dkgWiring says how the DKG steps are named and keyed in the flow that holds them: the kind dkg uses propose / await_approval / await_ceremony and the change key flow-<id>; the
// onboarding flow (gate_onboarding) holds them under its own names with a suffix on the key, so the flow's other changes do not collide with it.
type dkgWiring struct {
	propose, approval, ceremony string
	keySuffix                   string
	params                      func(in *flow.In) (DKGParams, error)
}

func (w dkgWiring) key(in *flow.In) string { return changeKey(in) + w.keySuffix }

func (w dkgWiring) proposal(in *flow.In) (dkgProposed, error) {
	var p dkgProposed
	if err := json.Unmarshal(in.Results[w.propose], &p); err != nil || p.ChangeID == "" {
		return p, errors.New("the " + w.propose + " step has no change")
	}
	return p, nil
}

// dkgPayloadIsExpected: the payload of a change found by the flow's key is what the flow would have proposed.
func dkgPayloadIsExpected(p ceremony.Payload, in *flow.In, fp DKGParams, d custody.DKGSettings) bool {
	window := time.Hour
	if fp.WindowSeconds != 0 {
		window = time.Duration(fp.WindowSeconds) * time.Second
	}
	if d.MaxWindow > 0 && window > d.MaxWindow {
		window = d.MaxWindow
	}
	return p.KeysetID == ceremony.MintKeysetID(in.FlowID.String()) && p.Scheme == fp.Scheme && p.Curve == fp.Curve && p.Domain == d.Domain &&
		p.ExpiresUnix-p.IssuedUnix == int64(window/time.Second)
}

// dkgOwnParams reads the params of the kind dkg.
func dkgOwnParams(in *flow.In) (DKGParams, error) {
	var fp DKGParams
	err := json.Unmarshal(in.Params, &fp)
	return fp, err
}

// dkgSteps are the three steps of the DKG as the flow w holds them: propose the change, await the party admins' signatures, await the ceremony (IRREVERSIBLE).
func dkgSteps(svc *custody.Service, w dkgWiring) []flow.Step {
	return []flow.Step{
		{Name: w.propose, Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			if svc == nil || !svc.ChangeCfg.DKG.Enabled() {
				return nil, &flow.StepError{Code: "dkg_not_configured", Message: "this Vault has no party admin set configured for DKG authorizations"}
			}
			ctx = custody.WithActor(ctx, in.RequestedBy)
			if c, err := svc.ChangeByKey(ctx, in.RequestedBy, w.key(in)); err == nil { // a second run: the change is already there
				p, perr := ceremony.ParsePayload(c.Payload)
				// a change found by key is adopted only if it is the one this flow would make: someone with the core's reach could have seeded it first (same requester and key) with other
				// parameters. Keyset, scheme, curve and domain are recomputed; the window must be the one asked for (the nonce and the issue time are random and are not compared).
				fp, ferr := w.params(in)
				if perr != nil || ferr != nil || !dkgPayloadIsExpected(p, in, fp, svc.ChangeCfg.DKG) {
					slog.Error("ALERT dkg_propose found a change with this flow's key that is not the one the flow would make", "flow", in.FlowID.String(), "change", c.ID, "requested_by", in.RequestedBy)
					return nil, &flow.StepError{Code: "dkg_preseeded", Message: "a change with this flow's key already exists with other parameters than the flow's: it is not adopted"}
				}
				return json.Marshal(dkgProposed{ChangeID: c.ID, KeysetID: p.KeysetID, ExpiresUnix: p.ExpiresUnix, SignaturesRequired: svc.ChangeApprovalsRequiredFor(ceremony.ChangeKind)})
			} else if !errors.Is(err, custody.ErrNotFound) {
				return nil, err
			}
			fp, err := w.params(in)
			if err != nil {
				return nil, err
			}
			d := svc.ChangeCfg.DKG
			window := time.Hour
			if fp.WindowSeconds != 0 {
				window = time.Duration(fp.WindowSeconds) * time.Second
			}
			if d.MaxWindow > 0 && window > d.MaxWindow {
				window = d.MaxWindow
				if fp.WindowSeconds != 0 {
					return nil, &flow.StepError{Code: "window_too_long", Message: "the parties accept a request valid for " + d.MaxWindow.String() + " at most (their admin_max_validity_seconds): ask for a shorter window"}
				}
			}
			p, err := ceremony.NewPayload(ceremony.MintKeysetID(in.FlowID.String()), fp.Scheme, fp.Curve, d.Domain, svc.Now(), window, func(b []byte) error { _, e := rand.Read(b); return e })
			if err != nil {
				return nil, &flow.StepError{Code: "invalid_request", Message: err.Error()}
			}
			raw, _ := json.Marshal(p)
			c, _, err := svc.CreateChange(ctx, custody.ChangeRequest{Kind: ceremony.ChangeKind, Payload: raw, RequestedBy: in.RequestedBy, IdempotencyKey: w.key(in),
				Guard: func(ctx context.Context, tx pgx.Tx) error { return flowStillActive(ctx, tx, in.FlowID) }})
			var ic *custody.InvalidChange
			if errors.As(err, &ic) {
				return nil, &flow.StepError{Code: "invalid_request", Message: ic.Msg}
			}
			if err != nil {
				return nil, err
			}
			return json.Marshal(dkgProposed{ChangeID: c.ID, KeysetID: p.KeysetID, ExpiresUnix: p.ExpiresUnix, SignaturesRequired: svc.ChangeApprovalsRequiredFor(ceremony.ChangeKind)})
		}},
		{Name: w.approval, Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			pr, err := w.proposal(in)
			if err != nil {
				return nil, err
			}
			c, err := svc.GetChange(ctx, pr.ChangeID)
			if err != nil {
				return nil, err
			}
			switch st := c.EffectiveStatus(svc.Now()); st {
			case custody.ChangeApproved, custody.ChangeApplied:
				return json.Marshal(map[string]any{"change_id": pr.ChangeID, "signatures": len(ceremony.SignaturesOf(mustJSON(c.Approvals)))})
			case custody.ChangeRejected, custody.ChangeCancelled, custody.ChangeExpired:
				return nil, &flow.StepError{Code: "change_" + st, Message: "the change request was " + st + " before enough admins signed it"}
			}
			if svc.Now().Unix() > pr.ExpiresUnix {
				return nil, &flow.StepError{Code: "request_window_passed", Message: "the request window ended before enough admins signed: the parties would refuse the file; start a new flow"}
			}
			return nil, flow.ErrNotYet
		}},
		{Name: w.ceremony, Irreversible: true, Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			pr, err := w.proposal(in)
			if err != nil {
				return nil, err
			}
			o, err := svc.DKGOutcomeOf(ctx, pr.ChangeID)
			if err != nil {
				return nil, err
			}
			switch {
			case o.Error != "":
				_ = svc.NoteGateChangeApplyFailed(ctx, pr.ChangeID, o.Error)
				return nil, &flow.StepError{Code: "ceremony_refused", Message: o.Error}
			case o.AppliedAt == nil:
				return nil, flow.ErrNotYet
			}
			if err := svc.MarkDKGChangeApplied(ctx, pr.ChangeID); err != nil {
				return nil, err
			}
			var res ceremony.Result
			if err := json.Unmarshal(o.Result, &res); err != nil {
				return nil, err
			}
			return json.Marshal(res)
		}},
	}
}

// DKG is the kind dkg. svc is the custody service of the program that runs the steps (the worker's); the core registers the kind only to check params (svc nil).
func DKG(svc *custody.Service) flow.Kind {
	w := dkgWiring{propose: "propose", approval: "await_approval", ceremony: "await_ceremony", params: dkgOwnParams}
	steps := append(dkgSteps(svc, w), flow.Step{Name: "finish", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
		var res ceremony.Result
		if err := json.Unmarshal(in.Results["await_ceremony"], &res); err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"keyset_id": res.KeysetID, "public_key": res.PublicKey, "addresses": res.Addresses, "generation": res.Generation})
	}})
	return flow.Kind{Name: "dkg", Validate: ValidateDKGParams, Steps: steps, OnCancel: func(ctx context.Context, tx pgx.Tx, c flow.CancelCtx) error {
		err := svc.WithdrawFlowChange(ctx, tx, c.RequestedBy, "flow-"+c.FlowID.String(), c.FlowID.String(), c.Actor)
		if errors.Is(err, custody.ErrChangeApproved) {
			return flow.ErrIrreversible
		}
		return err
	}}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
