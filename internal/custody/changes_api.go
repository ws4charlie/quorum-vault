package custody

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// approvalBody is the body of an approval: the approver's name as in the token, and either an Ed25519 signature (hex) or a WebAuthn assertion (unpadded base64url),
// over the hash of what is approved (a withdrawal's intent, a change's statement).
type approvalBody struct {
	Actor     string         `json:"actor"`
	Signature string         `json:"signature"`
	WebAuthn  *assertionBody `json:"webauthn"`
}

type assertionBody struct {
	CredentialID      string `json:"credential_id"`      // base64url
	AuthenticatorData string `json:"authenticator_data"` // base64url
	ClientDataJSON    string `json:"client_data_json"`   // base64url
	Signature         string `json:"signature"`          // base64url
}

func (b *assertionBody) assertion() (signjob.WebAuthnAssertion, error) {
	var as signjob.WebAuthnAssertion
	for _, f := range []struct {
		name string
		in   string
		out  *[]byte
	}{{"credential_id", b.CredentialID, &as.CredentialID}, {"authenticator_data", b.AuthenticatorData, &as.AuthenticatorData},
		{"client_data_json", b.ClientDataJSON, &as.ClientDataJSON}, {"signature", b.Signature, &as.Signature}} {
		var err error
		if *f.out, err = base64.RawURLEncoding.DecodeString(f.in); err != nil {
			return as, fmt.Errorf("%w: webauthn.%s is not unpadded base64url", ErrInvalid, f.name)
		}
	}
	return as, nil
}

// failChange answers a refusal of a change route. Unlike the older routes the body carries a stable code beside the text: {"error": "<code>", "message": "..."}.
func (a *API) failChange(w http.ResponseWriter, err error) {
	status, code, msg := http.StatusInternalServerError, "internal", "internal error"
	switch {
	case errors.Is(err, ErrSelfApproval):
		status, code, msg = http.StatusForbidden, "self_approval", "the requester of a change cannot approve it"
	case errors.Is(err, ErrSameIdentity):
		status, code, msg = http.StatusForbidden, "same_identity", err.Error()
	case errors.Is(err, ErrChangeExpired):
		status, code, msg = http.StatusConflict, "expired", "the change request has expired"
	case errors.Is(err, ErrGateChangeSuperseded):
		status, code, msg = http.StatusConflict, "superseded", "the signing zone already holds this gate setting version or a newer one, so the change was withdrawn; propose a new one"
	case errors.Is(err, ErrChangeNotPending):
		status, code, msg = http.StatusConflict, "not_pending", "the change request is no longer awaiting approval"
	case errors.Is(err, ErrNotFound):
		status, code, msg = http.StatusNotFound, "not_found", "no such change request"
	case errors.Is(err, ErrInvalid):
		status, code, msg = http.StatusBadRequest, "invalid_request", err.Error()
	default:
		a.log.Error("change request failed", "error", err.Error())
	}
	writeJSON(w, status, map[string]string{"error": code, "message": msg})
}

// changeOrgOK keeps a token of another org out of the change routes: one Vault serves one org, and a token that names an org (the console's do; the page's client
// may too) must name this one. A token with no org claim is judged by its roles alone, as on every other /v2 route.
func (a *API) changeOrgOK(w http.ResponseWriter, r *http.Request) bool {
	p, ok := auth.FromContext(r.Context())
	if ok && p.Org != "" && a.svc.ChangeCfg.Org != "" && p.Org != a.svc.ChangeCfg.Org {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "org_mismatch", "message": "the token's org is not the org of this Vault"})
		return false
	}
	return true
}

type changeApprovalOut struct {
	Approver string `json:"approver"`
	At       string `json:"at"`
	Scheme   string `json:"scheme"`
}

// ChangeApprovals lists who approved, without the assertions.
func ChangeApprovals(c Change) []changeApprovalOut {
	out := make([]changeApprovalOut, 0, len(c.Approvals))
	for _, ap := range c.Approvals {
		out = append(out, changeApprovalOut{Approver: ap.Actor, At: ap.At.UTC().Format(time.RFC3339), Scheme: ap.Scheme})
	}
	return out
}

// changeIntent is the statement an approver signs over: canonical (standard base64) and its hash (hex), as withdrawals give theirs, and what the page shows
// beside it. The page recomputes the hash from the canonical bytes and reads the fields from them, never from the JSON next to them.
func (a *API) changeIntent(w http.ResponseWriter, r *http.Request) {
	if !a.changeOrgOK(w, r) {
		return
	}
	c, err := a.svc.GetChange(r.Context(), r.PathValue("id"))
	if err != nil {
		a.failChange(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": c.ID, "kind": c.Kind, "canonical": base64.StdEncoding.EncodeToString(c.Canonical), "hash": hex.EncodeToString(c.Hash[:]),
		"summary": change.Summarize(c.Kind, c.Payload), "requested_by": c.RequestedBy, "expires_at": c.ExpiresAt.Format(time.RFC3339),
		"status": c.EffectiveStatus(a.svc.Now()), "approvals_required": a.svc.ChangeApprovalsRequiredFor(c.Kind), "approvals": ChangeApprovals(c),
	})
}

func (a *API) changeApprove(w http.ResponseWriter, r *http.Request) {
	if !a.changeOrgOK(w, r) {
		return
	}
	actor, ok := a.actor(w, r)
	if !ok {
		return
	}
	var body approvalBody
	if err := decode(r, &body); err != nil {
		a.failChange(w, err)
		return
	}
	if body.Actor != actor {
		a.failChange(w, fmt.Errorf("%w: body actor %q differs from the token subject %q", ErrInvalid, body.Actor, actor))
		return
	}
	if (body.Signature == "") == (body.WebAuthn == nil) {
		a.failChange(w, fmt.Errorf("%w: give exactly one of signature (Ed25519) or webauthn (an assertion)", ErrInvalid))
		return
	}
	ap := ChangeApproval{Actor: actor}
	if body.WebAuthn == nil {
		sig, err := hex.DecodeString(body.Signature)
		if err != nil || len(sig) != ed25519.SignatureSize {
			a.failChange(w, fmt.Errorf("%w: signature must be %d bytes of hex", ErrInvalid, ed25519.SignatureSize))
			return
		}
		ap.Signature = sig
	} else {
		as, err := body.WebAuthn.assertion()
		if err != nil {
			a.failChange(w, err)
			return
		}
		ap.WebAuthn = &as
	}
	c, err := a.svc.AddChangeApproval(r.Context(), r.PathValue("id"), ap)
	if err != nil {
		a.failChange(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"change": c.ID, "status": c.EffectiveStatus(a.svc.Now()), "approvals": len(c.Approvals), "approvals_required": a.svc.ChangeApprovalsRequiredFor(c.Kind)})
}

func (a *API) changeReject(w http.ResponseWriter, r *http.Request) {
	if !a.changeOrgOK(w, r) {
		return
	}
	actor, ok := a.actor(w, r)
	if !ok {
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		a.failChange(w, err)
		return
	}
	c, err := a.svc.RejectChange(r.Context(), r.PathValue("id"), actor, body.Reason)
	if err != nil {
		a.failChange(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"change": c.ID, "status": c.Status, "rejected_by": actor})
}
