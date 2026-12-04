package consoleflows

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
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

// DKG is the kind dkg. svc is the custody service of the program that runs the steps (the worker's); the core registers the kind only to check params (svc nil).
func DKG(svc *custody.Service) flow.Kind {
	return flow.Kind{Name: "dkg", Validate: ValidateDKGParams, Steps: []flow.Step{
		{Name: "propose", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			if svc == nil || !svc.ChangeCfg.DKG.Enabled() {
				return nil, &flow.StepError{Code: "dkg_not_configured", Message: "this Vault has no party admin set configured for DKG authorizations"}
			}
			ctx = custody.WithActor(ctx, in.RequestedBy)
			if c, err := svc.ChangeByKey(ctx, in.RequestedBy, changeKey(in)); err == nil { // a second run: the change is already there
				p, _ := ceremony.ParsePayload(c.Payload)
				return json.Marshal(dkgProposed{ChangeID: c.ID, KeysetID: p.KeysetID, ExpiresUnix: p.ExpiresUnix, SignaturesRequired: svc.ChangeApprovalsRequiredFor(ceremony.ChangeKind)})
			} else if !errors.Is(err, custody.ErrNotFound) {
				return nil, err
			}
			var fp DKGParams
			if err := json.Unmarshal(in.Params, &fp); err != nil {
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
			c, _, err := svc.CreateChange(ctx, custody.ChangeRequest{Kind: ceremony.ChangeKind, Payload: raw, RequestedBy: in.RequestedBy, IdempotencyKey: changeKey(in),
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
		{Name: "await_approval", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			pr, err := dkgProposal(in)
			if err != nil {
				return nil, err
			}
			c, err := svc.GetChange(ctx, pr.ChangeID)
			if err != nil {
				return nil, err
			}
			switch st := c.EffectiveStatus(time.Now()); st {
			case custody.ChangeApproved, custody.ChangeApplied:
				return json.Marshal(map[string]any{"change_id": pr.ChangeID, "signatures": len(ceremony.SignaturesOf(mustJSON(c.Approvals)))})
			case custody.ChangeRejected, custody.ChangeCancelled, custody.ChangeExpired:
				return nil, &flow.StepError{Code: "change_" + st, Message: "the change request was " + st + " before enough admins signed it"}
			}
			if time.Now().Unix() > pr.ExpiresUnix {
				return nil, &flow.StepError{Code: "request_window_passed", Message: "the request window ended before enough admins signed: the parties would refuse the file; start a new flow"}
			}
			return nil, flow.ErrNotYet
		}},
		{Name: "await_ceremony", Irreversible: true, Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			pr, err := dkgProposal(in)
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
		{Name: "finish", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
			var res ceremony.Result
			if err := json.Unmarshal(in.Results["await_ceremony"], &res); err != nil {
				return nil, err
			}
			return json.Marshal(map[string]any{"keyset_id": res.KeysetID, "public_key": res.PublicKey, "addresses": res.Addresses, "generation": res.Generation})
		}},
	}, OnCancel: func(ctx context.Context, tx pgx.Tx, c flow.CancelCtx) error {
		err := svc.WithdrawFlowChange(ctx, tx, c.RequestedBy, "flow-"+c.FlowID.String(), c.FlowID.String(), c.Actor)
		if errors.Is(err, custody.ErrChangeApproved) {
			return flow.ErrIrreversible
		}
		return err
	}}
}

func dkgProposal(in *flow.In) (dkgProposed, error) {
	var p dkgProposed
	if err := json.Unmarshal(in.Results["propose"], &p); err != nil || p.ChangeID == "" {
		return p, errors.New("the propose step has no change")
	}
	return p, nil
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
