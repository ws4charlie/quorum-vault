package consoleflows

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/idp"
)

// Kind gate_client (dev and test only, until V13's gate_onboarding flow uses its step): make a Gate's OAuth client in the IdP and deliver its secret.
//
//	params  {"slug": "<1-32 of [a-z0-9-]>", "delivery": {"mode": "k8s_secret"} | {"mode": "sealed", "sealed_public_key": "<base64 X25519 public key>"}}
//	ensure_gate_client  makes (or converges) the client agentgate-<slug> with client credentials only and the one role gate, then delivers its secret (C8).
//
// The step is exported (EnsureGateClientStep) for V13's flow to reuse. It is idempotent: a second run finds the client as the first left it (the secret is the
// client's own, read back), and rewrites the delivery with the same values. It stores in the flow record only {client_id, roles, delivery: {mode, delivered, at,
// target}} and, for sealed delivery, the ciphertext. The secret appears nowhere else (tests grep the record, the audit and the logs).

// GateClientParams are the params of the kind.
type GateClientParams struct {
	Slug     string `json:"slug"`
	Delivery struct {
		Mode            string `json:"mode"`
		SealedPublicKey string `json:"sealed_public_key,omitempty"`
	} `json:"delivery"`
}

var reGateSlug = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// ValidateGateClientParams checks the params and returns them in canonical form.
func ValidateGateClientParams(raw json.RawMessage) (json.RawMessage, error) {
	var p GateClientParams
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, &flow.ParamError{Field: "params", Message: "params must be {slug, delivery: {mode, sealed_public_key}}: " + err.Error()}
	}
	if !reGateSlug.MatchString(p.Slug) {
		return nil, &flow.ParamError{Field: "params.slug", Message: "slug is 1-32 characters of [a-z0-9-]"}
	}
	switch p.Delivery.Mode {
	case idp.ModeK8sSecret:
		if p.Delivery.SealedPublicKey != "" {
			return nil, &flow.ParamError{Field: "params.delivery.sealed_public_key", Message: "a sealing key goes with mode sealed only"}
		}
	case idp.ModeSealed:
		if _, err := idp.ParsePublicKey(p.Delivery.SealedPublicKey); err != nil {
			return nil, &flow.ParamError{Field: "params.delivery.sealed_public_key", Message: "the sealing key must be an X25519 public key (32 bytes) in base64"}
		}
	default:
		return nil, &flow.ParamError{Field: "params.delivery.mode", Message: "mode is k8s_secret or sealed"}
	}
	return json.Marshal(p)
}

// IDPDeps is what the step needs: the adapter, the delivery and the audience the core expects.
type IDPDeps struct {
	Adapter  idp.Adapter
	Deliver  idp.Deliverer
	Audience string        // the core's audience (QV_OIDC_AUDIENCE)
	MaxWait  time.Duration // how long a transient IdP failure is waited out before the step fails (default 10 minutes)
}

// EnsureGateClientResult is the step's stored result.
type EnsureGateClientResult struct {
	ClientID string   `json:"client_id"`
	Roles    []string `json:"roles"`
	Delivery struct {
		Mode      string `json:"mode"`
		Delivered bool   `json:"delivered"`
		At        string `json:"at"`
		Target    string `json:"target"`
		Sealed    string `json:"sealed,omitempty"` // sealed mode: the ciphertext, which only Gate's private key opens
	} `json:"delivery"`
}

// EnsureGateClientStep is the reusable step.
func EnsureGateClientStep(d *IDPDeps) flow.Step {
	return flow.Step{Name: "ensure_gate_client", Run: func(ctx context.Context, in *flow.In) (json.RawMessage, error) {
		if d == nil || d.Adapter == nil || d.Deliver == nil {
			return nil, &flow.StepError{Code: "idp_not_configured", Message: "this worker has no identity-provider adapter configured"}
		}
		var p GateClientParams
		if err := json.Unmarshal(in.Params, &p); err != nil {
			return nil, err
		}
		maxWait := d.MaxWait
		if maxWait == 0 {
			maxWait = 10 * time.Minute
		}
		fail := func(err error) (json.RawMessage, error) {
			var rf *idp.RefusedError
			var ae *idp.APIError
			switch {
			case errors.Is(err, idp.ErrTransient):
				if in.Now.After(in.StartedAt.Add(maxWait)) {
					return nil, &flow.StepError{Code: "idp_unavailable", Message: "the identity provider could not be reached for " + maxWait.String()}
				}
				return nil, flow.ErrNotYet // the engine looks again later, with growing pauses
			case errors.As(err, &rf):
				return nil, &flow.StepError{Code: "idp_refused", Message: rf.Reason}
			case errors.As(err, &ae):
				return nil, &flow.StepError{Code: "idp_error", Message: ae.Error()}
			case errors.Is(err, idp.ErrInvalid):
				return nil, &flow.StepError{Code: "invalid", Message: err.Error()}
			}
			return nil, err
		}
		req := idp.DeliveryRequest{Mode: p.Delivery.Mode}
		if p.Delivery.Mode == idp.ModeSealed {
			var perr error
			if req.SealKey, perr = idp.ParsePublicKey(p.Delivery.SealedPublicKey); perr != nil {
				return fail(perr)
			}
		}
		// The client is made for this flow and this delivery target; a client that exists is adopted only if this adapter made it, and only for the same target (a second flow
		// cannot have a live client's secret sent to a key or Secret of its own).
		ref, secret, err := d.Adapter.EnsureGateClient(ctx, idp.GateClientSpec{Slug: p.Slug, Audience: d.Audience, Owner: in.FlowID.String(), DeliveryTag: d.Deliver.Tag(req)})
		if err != nil {
			return fail(err)
		}
		got, err := d.Deliver.Deliver(ctx, ref.ClientID, secret, req)
		if err != nil {
			return fail(err)
		}
		in.Audit("idp.client_ensured", map[string]any{"client_id": ref.ClientID, "roles": ref.Roles, "mode": got.Mode, "created": ref.Created, "changed": ref.Changed})
		in.Audit("idp.secret_delivered", map[string]any{"client_id": ref.ClientID, "mode": got.Mode, "target": got.Target})
		var out EnsureGateClientResult
		out.ClientID, out.Roles = ref.ClientID, ref.Roles
		out.Delivery.Mode, out.Delivery.Delivered, out.Delivery.At, out.Delivery.Target, out.Delivery.Sealed = got.Mode, true, got.At.Format(time.RFC3339), got.Target, got.Sealed
		return json.Marshal(out)
	}}
}

// GateClient is the dev/test kind gate_client. d is nil in the core, which only checks params.
func GateClient(d *IDPDeps) flow.Kind {
	return flow.Kind{Name: "gate_client", Validate: ValidateGateClientParams, Steps: []flow.Step{EnsureGateClientStep(d)}}
}
