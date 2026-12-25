package custody

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/ws4charlie/quorum-vault/internal/audit"
	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/coldsign"
	"github.com/ws4charlie/quorum-vault/internal/gatecred"
	"github.com/ws4charlie/quorum-vault/internal/ledger"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

// Orchestrator starts and wakes the withdrawal workflow. internal/workflow
// implements it; the API treats both calls as best effort because the
// reconciler workflow starts any open withdrawal that has no workflow, and the
// workflow re-reads approvals from the database on a timer.
type Orchestrator interface {
	StartWithdrawal(ctx context.Context, id string) error
	SignalWithdrawal(ctx context.Context, id string) error
}

// API is the /v2 HTTP handler. Every route sits behind authn: a verified bearer token names the caller (its sub is the actor), and
// routeRules says which roles a route needs and whether it needs a fresh login.
type API struct {
	svc   *Service
	orch  Orchestrator
	log   *slog.Logger
	authn *auth.Authenticator
	gates *GateClientTracker // the Gate clients' certificates, noted off the request's path (gateclients.go)
}

// NewAPI returns the handler. orch may be nil (tests). A nil authn answers 401 to everything.
func NewAPI(svc *Service, orch Orchestrator, log *slog.Logger, authn *auth.Authenticator) *API {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	var gates *GateClientTracker
	if svc != nil {
		gates = NewGateClientTracker(svc.Pool, log)
	}
	return &API{svc: svc, orch: orch, log: log, authn: authn, gates: gates}
}

// Handler returns the routed handler.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	a.handle(mux, "POST /v2/customers", a.createCustomer)
	a.handle(mux, "POST /v2/customers/{id}/deposit-addresses", a.depositAddress)
	a.handle(mux, "GET /v2/customers/{id}/balances", a.balances)
	a.handle(mux, "POST /v2/withdrawals", a.requestWithdrawal)
	a.handle(mux, "GET /v2/withdrawals/{id}", a.getWithdrawal)
	a.handle(mux, "POST /v2/withdrawals/{id}/approvals", a.approve)
	a.handle(mux, "POST /v2/withdrawals/{id}/rejections", a.reject)
	a.handle(mux, "GET /v2/withdrawals/{id}/intent", a.intent)
	a.handle(mux, "POST /v2/withdrawals/{id}/cpfp", a.startCPFP)
	a.handle(mux, "GET /v2/batches/{id}", a.getBatch)
	a.handle(mux, "POST /v2/batches/{id}/cancel", a.cancelBatch)
	a.handle(mux, "GET /v2/reconcile", a.reconcile)
	a.handle(mux, "POST /v2/btc/utxos/{outpoint}/resolve", a.resolveBTCOutput)
	a.handle(mux, "POST /v2/btc/claims/{intent}/release", a.releaseBTCClaim)
	a.handle(mux, "POST /v2/btc/writeoffs", a.requestBTCWriteoff)
	a.handle(mux, "POST /v2/parked/{owner_kind}/{id}/{action}", a.requestParkedRelease)
	a.handle(mux, "POST /v2/btc/reorg/rollback", a.rollbackReorg)
	a.handle(mux, "GET /v2/refills", a.listRefills)
	a.handle(mux, "GET /v2/refills/{id}", a.getRefill)
	a.handle(mux, "POST /v2/refills/{id}/export", a.exportRefill)
	a.handle(mux, "POST /v2/refills/{id}/import", a.importRefill)
	a.handle(mux, "POST /v2/cold/fundings", a.fundCold)
	a.handle(mux, "POST /v2/cold/spends", a.spendCold)
	a.handle(mux, "POST /v2/cold/actions", a.requestAction)
	a.handle(mux, "POST /v2/cold/moves", a.requestColdMove)
	a.handle(mux, "POST /v2/refills/{id}/rebuild", a.rebuildColdMove)
	a.handle(mux, "POST /v2/cold-move/export", a.exportColdMoveSOL)
	a.handle(mux, "POST /v2/cold-move/submit", a.submitColdMoveSOL)
	a.handle(mux, "POST /v2/refills/{id}/close", a.closeRefill)
	a.handle(mux, "POST /v2/cold-setup/export", a.exportColdSetup)
	a.handle(mux, "POST /v2/cold-setup/submit", a.submitColdSetup)
	a.handle(mux, "POST /v2/cold-nonces/retire", a.retireColdNonce)
	a.handle(mux, "POST /v2/cold-close/export", a.exportColdClose)
	a.handle(mux, "POST /v2/cold-close/submit", a.submitColdSetup)
	a.handle(mux, "POST /v2/guardian/freezes", a.guardianFreeze)
	a.handle(mux, "GET /v2/audit/verify", a.auditVerify)
	a.handle(mux, "GET /v2/keysets", a.listKeysets)
	a.handle(mux, "POST /v2/keysets/candidates", a.registerKeysetCandidate)
	a.handle(mux, "POST /v2/keysets/activations", a.activateKeyset)
	a.handle(mux, "POST /v2/keysets/drains", a.startDrainingKeyset)
	a.handle(mux, "POST /v2/keysets/retirements", a.retireKeyset)
	a.handle(mux, "POST /v2/keysets/compromises", a.compromiseKeyset)
	a.handle(mux, "POST /v2/gate/signatures", a.gateSign)
	a.handle(mux, "GET /v2/changes/{id}/intent", a.changeIntent)
	a.handle(mux, "POST /v2/changes/{id}/approvals", a.changeApprove)
	a.handle(mux, "POST /v2/changes/{id}/rejections", a.changeReject)
	a.handle(mux, "POST /v2/changes/{id}/party-signatures", a.changePartySignature)
	a.handle(mux, "GET /v2/changes/{id}/party-request", a.changePartyRequest)
	return approvalCORS(mux)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *API) fail(w http.ResponseWriter, err error) {
	code, msg := http.StatusInternalServerError, "internal error"
	switch {
	case errors.Is(err, ErrInvalid):
		code, msg = http.StatusBadRequest, err.Error()
	case errors.Is(err, ErrNotFound):
		code, msg = http.StatusNotFound, err.Error()
	case errors.Is(err, ledger.ErrInsufficientFunds):
		code, msg = http.StatusConflict, "insufficient funds"
	case errors.Is(err, ErrIdempotencyConflict):
		code, msg = http.StatusConflict, err.Error()
	case errors.Is(err, ErrSelfApproval):
		code, msg = http.StatusForbidden, err.Error()
	case errors.Is(err, ErrGateRegistry):
		a.log.Error("request failed", "error", err.Error())
		code, msg = http.StatusServiceUnavailable, "the Gate registry cannot be read; call again"
	case errors.Is(err, ErrResendNodeUnavailable):
		code, msg = http.StatusServiceUnavailable, err.Error()
	case errors.Is(err, ErrResendUnproven):
		code, msg = http.StatusConflict, err.Error()
	case errors.Is(err, ErrNotPending), errors.Is(err, ErrBatchLocked), errors.Is(err, ErrReorgRefused):
		code, msg = http.StatusConflict, err.Error()
	default:
		a.log.Error("request failed", "error", err.Error())
	}
	writeJSON(w, code, map[string]string{"error": msg})
}

func (a *API) actor(w http.ResponseWriter, r *http.Request) (string, bool) {
	// handle has already verified the caller; the actor is the token's sub.
	if p, ok := auth.FromContext(r.Context()); ok {
		return p.Sub, true
	}
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
	return "", false
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return nil
}

func (a *API) createCustomer(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.actor(w, r)
	if !ok {
		return
	}
	var body struct {
		ID      string `json:"id"`
		USState string `json:"us_state"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	if body.ID == "" {
		// Without an ID, the Idempotency-Key makes the request repeatable.
		if k := r.Header.Get("Idempotency-Key"); k != "" {
			body.ID = "c-" + uuid.NewSHA1(uuid.NameSpaceOID, []byte(actor+"\x00"+k)).String()
		} else {
			body.ID = "c-" + uuid.NewString()
		}
	}
	c, created, err := a.svc.CreateCustomer(r.Context(), actor, body.ID, body.USState)
	if err != nil {
		a.fail(w, err)
		return
	}
	code := http.StatusOK
	if created {
		code = http.StatusCreated
	}
	writeJSON(w, code, c)
}

func (a *API) depositAddress(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.actor(w, r)
	if !ok {
		return
	}
	var body struct {
		Chain string `json:"chain"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	d, err := a.svc.EnsureDepositAddress(r.Context(), actor, r.PathValue("id"), body.Chain)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (a *API) balances(w http.ResponseWriter, r *http.Request) {
	b, err := a.svc.Balances(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"customer": r.PathValue("id"), "balances": b})
}

func (a *API) requestWithdrawal(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.actor(w, r)
	if !ok {
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if key == "" || len(key) > 128 {
		a.fail(w, fmt.Errorf("%w: Idempotency-Key header is required", ErrInvalid))
		return
	}
	var body struct {
		Customer string `json:"customer"`
		Asset    string `json:"asset"`
		To       string `json:"to"`
		Amount   string `json:"amount"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	amt, okAmt := new(big.Int).SetString(body.Amount, 10)
	if !okAmt || amt.String() != body.Amount {
		a.fail(w, fmt.Errorf("%w: amount must be a canonical decimal string of base units", ErrInvalid))
		return
	}
	wd, created, err := a.svc.RequestWithdrawal(r.Context(), WithdrawalRequest{
		Actor: actor, IdempotencyKey: key, Customer: body.Customer, Asset: body.Asset, To: body.To, Amount: amt})
	if err != nil {
		a.fail(w, err)
		return
	}
	// The hold is committed. Starting the workflow is best effort: a crash here
	// is repaired by the reconciler workflow, which starts every open withdrawal.
	if a.orch != nil && wd.Status == WdRequested {
		if err := a.orch.StartWithdrawal(r.Context(), wd.ID); err != nil {
			a.log.Warn("could not start the withdrawal workflow; the reconciler will", "withdrawal", wd.ID, "error", err.Error())
		}
	}
	code := http.StatusOK
	if created {
		code = http.StatusCreated
	}
	writeJSON(w, code, wd)
}

func (a *API) getWithdrawal(w http.ResponseWriter, r *http.Request) {
	wd, err := a.svc.GetWithdrawal(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, wd)
}

func (a *API) approve(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.actor(w, r)
	if !ok {
		return
	}
	var body approvalBody
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	if body.Actor != actor {
		a.fail(w, fmt.Errorf("%w: body actor %q differs from the token subject %q", ErrInvalid, body.Actor, actor))
		return
	}
	if (body.Signature == "") == (body.WebAuthn == nil) {
		a.fail(w, fmt.Errorf("%w: give exactly one of signature (Ed25519) or webauthn (an assertion)", ErrInvalid))
		return
	}
	id := r.PathValue("id")
	var n int
	var err error
	if body.WebAuthn == nil {
		var sig []byte
		if sig, err = hex.DecodeString(body.Signature); err != nil {
			a.fail(w, fmt.Errorf("%w: signature is not hex", ErrInvalid))
			return
		}
		n, err = a.svc.AddApproval(r.Context(), id, actor, sig)
	} else {
		var as signjob.WebAuthnAssertion
		if as, err = body.WebAuthn.assertion(); err != nil {
			a.fail(w, err)
			return
		}
		n, err = a.svc.AddWebAuthnApproval(r.Context(), id, actor, as)
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	if a.orch != nil {
		if err := a.orch.SignalWithdrawal(r.Context(), id); err != nil {
			a.log.Warn("could not signal the withdrawal workflow; it re-reads approvals on a timer", "withdrawal", id, "error", err.Error())
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"withdrawal": id, "approvals": n})
}

func (a *API) intent(w http.ResponseWriter, r *http.Request) {
	wd, err := a.svc.GetWithdrawal(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, err)
		return
	}
	in := a.svc.IntentOf(wd)
	h := in.Hash()
	need, _ := a.svc.Cfg.Required(wd.Asset, wd.Amount)
	writeJSON(w, http.StatusOK, map[string]any{"intent": in, "hash": hex.EncodeToString(h[:]), "canonical": hex.EncodeToString(in.Canonical()),
		"approvals_required": need})
}

// reconcileResponse is the reconcile report with, beside it, the credited funds that sit on deposit addresses and why (UnsweptDeposits): an operator who sees
// credited funds at deposit addresses reads here whether they wait for a cheaper fee or something is stuck. They are not a difference, and the checks above
// do not depend on them.
type reconcileResponse struct {
	Report
	Unswept      *UnsweptReport `json:"unswept,omitempty"`
	UnsweptError string         `json:"unswept_error,omitempty"`
}

func (a *API) reconcile(w http.ResponseWriter, r *http.Request) {
	rep, err := a.svc.Reconcile(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	out := reconcileResponse{Report: rep}
	if u, uerr := a.svc.UnsweptDeposits(r.Context()); uerr != nil {
		a.log.Error("unswept deposits could not be read", "error", uerr.Error())
		out.UnsweptError = "could not be read"
	} else {
		out.Unswept = &u
	}
	writeJSON(w, http.StatusOK, out)
}

// rejecter is implemented by orchestrators that can deliver a human rejection.
type rejecter interface {
	RejectWithdrawal(ctx context.Context, id, reason string) error
}

func (a *API) reject(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.actor(w, r)
	if !ok {
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	id := r.PathValue("id")
	wd, err := a.svc.GetWithdrawal(r.Context(), id)
	if err != nil {
		a.fail(w, err)
		return
	}
	// A withdrawal in the batch queue is cancelled here, at once: out of the queue, or with its unsigned batch discarded; refused (409) once its batch is signed.
	if queued, err := a.svc.InBatchQueue(r.Context(), id); err != nil {
		a.fail(w, err)
		return
	} else if queued && wd.Status != WdConfirmed && wd.Status != WdFailed {
		// Resent from a cancelled batch: the chain must prove that batch did not pay it, before anything is recorded (PC0).
		if err := a.svc.CheckResendVoid(r.Context(), id); err != nil {
			a.fail(w, err)
			return
		}
		if err := a.svc.RecordRejection(r.Context(), id, actor, body.Reason); err != nil {
			a.fail(w, err)
			return
		}
		// checked above, before the rejection was recorded: not again (PC0-fix1 P3-1)
		if err := a.svc.cancelWithdrawal(r.Context(), id, actor+": "+body.Reason, a.log); err != nil {
			a.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"withdrawal": id, "rejected_by": actor, "cancelled": true})
		return
	}
	if wd.Status != WdRequested && wd.Status != WdApproved {
		a.fail(w, ErrNotPending)
		return
	}
	rj, ok := a.orch.(rejecter)
	if !ok {
		a.fail(w, fmt.Errorf("%w: rejections are not available", ErrInvalid))
		return
	}
	if err := a.svc.RecordRejection(r.Context(), id, actor, body.Reason); err != nil {
		a.fail(w, err)
		return
	}
	// Signal-with-start: delivered even if the workflow has not started yet.
	if err := rj.RejectWithdrawal(r.Context(), id, actor+": "+body.Reason); err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"withdrawal": id, "rejected_by": actor})
}

// ---- refills (cold to hot) ----

func refillJSON(r Refill) map[string]any {
	return map[string]any{"id": r.ID, "asset": r.Asset, "partition": r.PartitionID, "cold_address": r.ColdAddress, "to": r.To, "amount": r.Amount.String(),
		"kind": r.Kind, "param": r.Param, "status": r.Status, "revision": r.Revision, "request_hash": r.RequestHash, "tx_hash": r.TxHash, "failure_reason": r.Reason}
}

func (a *API) listRefills(w http.ResponseWriter, r *http.Request) {
	rs, err := a.svc.ListRefills(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rs))
	for _, x := range rs {
		out = append(out, refillJSON(x))
	}
	writeJSON(w, http.StatusOK, map[string]any{"refills": out})
}

func (a *API) getRefill(w http.ResponseWriter, r *http.Request) {
	x, err := a.svc.GetRefill(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, refillJSON(x))
}

// exportRefill returns the request file for the offline ceremony (nonce and fees read from the node now).
func (a *API) exportRefill(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.actor(w, r); !ok {
		return
	}
	if a.svc.Cfg.Family == FamilyBTC {
		f, err := a.svc.ExportBTCRefill(r.Context(), r.PathValue("id"))
		if err != nil {
			a.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, f)
		return
	}
	if a.svc.Cfg.Family == FamilySOL {
		f, err := a.svc.ExportSOLRefill(r.Context(), r.PathValue("id"))
		if err != nil {
			a.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, f)
		return
	}
	f, err := a.svc.ExportRefill(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, f)
}

// importRefill takes the signed file that came back from the ceremony.
func (a *API) importRefill(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.actor(w, r); !ok {
		return
	}
	if a.svc.Cfg.Family == FamilyBTC {
		var bs coldsign.BTCSigned
		if err := decode(r, &bs); err != nil {
			a.fail(w, err)
			return
		}
		x, err := a.svc.ImportBTCRefill(r.Context(), r.PathValue("id"), bs)
		if err != nil {
			a.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, refillJSON(x))
		return
	}
	if a.svc.Cfg.Family == FamilySOL {
		var ss coldsign.SOLSigned
		if err := decode(r, &ss); err != nil {
			a.fail(w, err)
			return
		}
		x, err := a.svc.ImportSOLRefill(r.Context(), r.PathValue("id"), ss)
		if err != nil {
			a.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, refillJSON(x))
		return
	}
	var signed coldsign.Signed
	if err := decode(r, &signed); err != nil {
		a.fail(w, err)
		return
	}
	x, err := a.svc.ImportRefill(r.Context(), r.PathValue("id"), signed)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, refillJSON(x))
}

// exportColdSetup returns the request file of the one-time setup of a pool's cold address (Solana): the nonce accounts and token accounts it lacks.
func (a *API) exportColdSetup(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.actor(w, r); !ok {
		return
	}
	var body struct {
		Pool string `json:"pool"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	f, need, err := a.svc.ExportColdSetup(r.Context(), body.Pool)
	if err != nil {
		a.fail(w, err)
		return
	}
	if !need {
		writeJSON(w, http.StatusOK, map[string]any{"nothing_to_do": true})
		return
	}
	writeJSON(w, http.StatusOK, f)
}

// retireColdNonce takes a nonce account of a pool's cold address out of the pool, ahead of closing it.
func (a *API) retireColdNonce(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.actor(w, r); !ok {
		return
	}
	var body struct {
		Pool  string `json:"pool"`
		Index int    `json:"index"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	if err := a.svc.RetireColdNonce(r.Context(), body.Pool, body.Index); err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"retired": body.Index})
}

// exportColdClose returns the request file that closes retired, idle nonce accounts of a pool's cold address.
func (a *API) exportColdClose(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.actor(w, r); !ok {
		return
	}
	var body struct {
		Pool    string `json:"pool"`
		Indexes []int  `json:"indexes"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	f, err := a.svc.ExportColdClose(r.Context(), body.Pool, body.Indexes)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, f)
}

// submitColdSetup sends the signed setup that came back from the ceremony and books its cost.
func (a *API) submitColdSetup(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.actor(w, r); !ok {
		return
	}
	var body struct {
		Request coldsign.SOLRequest `json:"request"`
		Signed  coldsign.SOLSigned  `json:"signed"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	sig, err := a.svc.SubmitColdSetup(r.Context(), body.Request, body.Signed, a.svc.waitFinal)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tx_hash": sig})
}

// fundCold books operator funding of the cold address.
func (a *API) fundCold(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.actor(w, r); !ok {
		return
	}
	var body struct {
		ID     string `json:"id"`
		Asset  string `json:"asset"`
		Shard  int    `json:"shard"`
		Amount string `json:"amount"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	amt, ok := new(big.Int).SetString(body.Amount, 10)
	if !ok || body.ID == "" {
		a.fail(w, fmt.Errorf("%w: id and a decimal amount are required", ErrInvalid))
		return
	}
	if err := a.svc.FundCold(r.Context(), body.ID, body.Shard, body.Asset, amt); err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": body.ID, "booked": body.Amount})
}

// spendCold books an operator spend out of the cold address.
func (a *API) spendCold(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.actor(w, r); !ok {
		return
	}
	var body struct {
		ID     string `json:"id"`
		Asset  string `json:"asset"`
		Shard  int    `json:"shard"`
		Amount string `json:"amount"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	amt, ok := new(big.Int).SetString(body.Amount, 10)
	if !ok || body.ID == "" {
		a.fail(w, fmt.Errorf("%w: id and a decimal amount are required", ErrInvalid))
		return
	}
	if err := a.svc.SpendCold(r.Context(), body.ID, body.Shard, body.Asset, amt); err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": body.ID, "booked": body.Amount})
}

// requestAction opens a request for a factory call (set-destination, freeze, set-guardian, transfer-admin, accept-admin).
func (a *API) requestAction(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.actor(w, r); !ok {
		return
	}
	var body struct {
		Kind   string `json:"kind"`
		Param  string `json:"param"`
		Signer string `json:"signer"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	x, err := a.svc.RequestAction(r.Context(), body.Kind, body.Param, body.Signer)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, refillJSON(x))
}

// requestColdMove opens (or returns) the next cold-to-cold request of a cold key replacement; {"done":true} when the old address holds nothing more.
func (a *API) requestColdMove(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.actor(w, r); !ok {
		return
	}
	x, found, err := a.svc.RequestColdMove(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	if !found {
		writeJSON(w, http.StatusOK, map[string]any{"done": true})
		return
	}
	writeJSON(w, http.StatusCreated, refillJSON(x))
}

// rebuildColdMove discards the exported request of an open cold-to-cold move on an operator's say-so (see Service.RebuildColdMove).
func (a *API) rebuildColdMove(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.actor(w, r)
	if !ok {
		return
	}
	var body struct {
		Reason               string `json:"reason"`
		OfflineRecordCleared bool   `json:"offline_record_cleared"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	if err := a.svc.RebuildColdMove(r.Context(), r.PathValue("id"), actor, body.Reason, body.OfflineRecordCleared); err != nil {
		a.fail(w, err)
		return
	}
	x, err := a.svc.GetRefill(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, refillJSON(x))
}

// exportColdMoveSOL returns the request file of the next step of a Solana cold key replacement ({"done":true} when the old address holds nothing).
func (a *API) exportColdMoveSOL(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.actor(w, r); !ok {
		return
	}
	var body struct {
		Pool string `json:"pool"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	f, done, err := a.svc.ExportColdMoveSOL(r.Context(), body.Pool)
	if err != nil {
		a.fail(w, err)
		return
	}
	if done {
		writeJSON(w, http.StatusOK, map[string]any{"done": true})
		return
	}
	writeJSON(w, http.StatusOK, f)
}

// submitColdMoveSOL sends the signed step that came back from the ceremony and books its cost.
func (a *API) submitColdMoveSOL(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.actor(w, r); !ok {
		return
	}
	var body struct {
		Request coldsign.SOLRequest `json:"request"`
		Signed  coldsign.SOLSigned  `json:"signed"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	sig, err := a.svc.SubmitColdMoveSOL(r.Context(), body.Request, body.Signed, a.svc.waitFinal)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tx_hash": sig})
}

// closeRefill ends a parked request on an operator's say-so.
func (a *API) closeRefill(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.actor(w, r)
	if !ok {
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	if err := a.svc.CloseRefill(r.Context(), r.PathValue("id"), actor, body.Reason); err != nil {
		a.fail(w, err)
		return
	}
	x, err := a.svc.GetRefill(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, refillJSON(x))
}

// guardianFreeze books the gas of a guardian freeze transaction against the fee account.
func (a *API) guardianFreeze(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.actor(w, r); !ok {
		return
	}
	var body struct {
		Tx string `json:"tx"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	fee, err := a.svc.BookGuardianFee(r.Context(), body.Tx)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"tx": body.Tx, "fee": fee.String()})
}

// auditVerify walks the core audit chain from genesis and reports whether it is intact, with its head.
func (a *API) auditVerify(w http.ResponseWriter, r *http.Request) {
	ok, bad, err := audit.VerifyChain(r.Context(), a.svc.Pool)
	if err != nil {
		a.fail(w, err)
		return
	}
	head, err := audit.Head(r.Context(), a.svc.Pool, "core")
	if err != nil {
		a.fail(w, err)
		return
	}
	out := map[string]any{"ok": ok, "head_seq": head.Seq, "head_hash": head.Hash}
	if !ok {
		out["first_bad_seq"] = bad
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- batches (Bitcoin) ----

func (a *API) getBatch(w http.ResponseWriter, r *http.Request) {
	b, err := a.svc.GetBatch(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, err)
		return
	}
	items, err := a.svc.BatchItems(r.Context(), b.ID)
	if err != nil {
		a.fail(w, err)
		return
	}
	members := []map[string]any{}
	for _, it := range items {
		m := map[string]any{"withdrawal": it.WithdrawalID, "position": it.Position, "vout": it.Vout, "amount": it.Amount.String()}
		if it.FeeShare != nil {
			m["fee_share"] = it.FeeShare.String()
		}
		members = append(members, m)
	}
	out := map[string]any{"id": b.ID, "partition": b.PartitionID, "status": b.Status, "tx_hash": b.TxHash, "cancel_tx": b.CancelTx, "reason": b.Reason, "members": members}
	if b.Fee != nil {
		out["fee"] = b.Fee.String()
	}
	writeJSON(w, http.StatusOK, out)
}

// cancelBatch asks to cancel a whole batch: unsigned, it is discarded at once; signed, its workflow cancels it (the same coins back to the hot wallet) and
// the members return to the queue.
func (a *API) cancelBatch(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.actor(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if err := a.svc.CancelBatch(r.Context(), id, a.log); err != nil {
		a.fail(w, err)
		return
	}
	a.log.Info("batch cancel requested", "batch", id, "actor", actor)
	writeJSON(w, http.StatusAccepted, map[string]any{"batch": id, "requested_by": actor})
}

// resolveBTCOutput resolves a quarantined Bitcoin output (Service.ResolveBTCOutput): body {"action": "spent"|"restore", "reason": "..."}.
func (a *API) resolveBTCOutput(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.actor(w, r)
	if !ok {
		return
	}
	var body struct {
		Action string `json:"action"`
		Reason string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	res, err := a.svc.ResolveBTCOutput(r.Context(), r.PathValue("outpoint"), body.Action, actor, body.Reason)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"outpoint": r.PathValue("outpoint"), "record": res.Record, "before": res.Before, "after": res.After, "changed": res.Changed, "by": actor})
}

// releaseBTCClaim asks for, follows and finishes the release of the outputs held as claimed by an anchored intent whose send settled
// (Service.ReleaseBTCClaim, docs/runbooks/btc-anchor-rule.md): body {"reason": "..."}. Ask again until the state is "released".
func (a *API) releaseBTCClaim(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.actor(w, r)
	if !ok {
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	res, err := a.svc.ReleaseBTCClaim(r.Context(), r.PathValue("intent"), actor, body.Reason)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// rollbackReorg is the deep-reorg rollback (Service.RollbackReorg): body {"apply": false} returns the plan (a dry run, nothing changes);
// {"apply": true, "fork_height": <the dry run's>, "reason": "..."} carries it out.
func (a *API) rollbackReorg(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.actor(w, r)
	if !ok {
		return
	}
	var body struct {
		Apply      bool    `json:"apply"`
		ForkHeight *uint64 `json:"fork_height"`
		Reason     string  `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	plan, err := a.svc.RollbackReorg(r.Context(), body.Apply, body.ForkHeight, actor, body.Reason)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

// requestBTCWriteoff proposes the write-off of a resolved spent Bitcoin output (Service.RequestBTCWriteoff): body {"record": "bcd-...", "reason": "...",
// "incident": "..."} and an Idempotency-Key header. The answer is the change to approve (201 created, 200 the stored one for a repeat).
func (a *API) requestBTCWriteoff(w http.ResponseWriter, r *http.Request) {
	if !a.changeOrgOK(w, r) {
		return
	}
	actor, ok := a.actor(w, r)
	if !ok {
		return
	}
	var body struct {
		Record   string `json:"record"`
		Reason   string `json:"reason"`
		Incident string `json:"incident"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	c, created, err := a.svc.RequestBTCWriteoff(r.Context(), WriteoffRequest{Record: body.Record, Reason: body.Reason, Incident: body.Incident, RequestedBy: actor,
		IdempotencyKey: r.Header.Get("Idempotency-Key")})
	if errors.Is(err, ErrChangesOff) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	if errors.Is(err, ErrWriteoffNoTimer) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "reconcile_timer_off", "detail": err.Error()})
		return
	}
	if errors.Is(err, ErrWriteoffNoVerdictKeys) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "writeoff_verdict_keys_off", "detail": err.Error()})
		return
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	code := http.StatusOK
	if created {
		code = http.StatusCreated
	}
	writeJSON(w, code, map[string]any{"change": c.ID, "kind": c.Kind, "status": c.EffectiveStatus(a.svc.Now()), "hash": hex.EncodeToString(c.Hash[:]),
		"payload": json.RawMessage(c.Payload), "summary": change.Summarize(c.Kind, c.Payload), "requested_by": c.RequestedBy, "expires_at": c.ExpiresAt.Format(time.RFC3339),
		"approvals_required": a.svc.ChangeApprovalsRequiredFor(c.Kind), "approval": "/v2/changes/" + c.ID + "/approvals"})
}

// requestParkedRelease proposes the resolution of a parked owner (PC1): a parked_release change, built by the core from its own records. It only
// proposes: nothing moves before two other people approve it, the zone verifies the approvals and the core applies it.
func (a *API) requestParkedRelease(w http.ResponseWriter, r *http.Request) {
	if !a.changeOrgOK(w, r) {
		return
	}
	actor, ok := a.actor(w, r)
	if !ok {
		return
	}
	var body struct {
		Note string `json:"note"`
		// PC2 abandon: the incident, and the proposer's hint of S (checked, never trusted alone) or the height a bounded scan resumes from
		Incident string `json:"incident"`
		Spender  string `json:"spender"`
		Block    string `json:"block"`
		From     uint64 `json:"from"`
	}
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	req := ParkedReleaseRequest{OwnerKind: r.PathValue("owner_kind"), OwnerID: r.PathValue("id"), Action: r.PathValue("action"), Note: body.Note,
		RequestedBy: actor, IdempotencyKey: r.Header.Get("Idempotency-Key"), Incident: body.Incident, Spender: body.Spender, Block: body.Block, From: body.From}
	c, created, err := a.svc.RequestParkedRelease(r.Context(), req)
	switch {
	case errors.Is(err, ErrParkedOff):
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "parked_resolution_off", "detail": err.Error()})
		return
	case errors.Is(err, ErrParkedChainWait):
		// PC2 (Gate item 8): the node cannot answer, or a bounded scan stopped: the detail names the last height reached; call again with from=<it+1>
		resp := map[string]any{"error": "chain_unavailable", "detail": err.Error()}
		var se *chain.AbandonScanError
		if errors.As(err, &se) {
			resp["reached"], resp["from"] = se.Reached, se.Reached+1
		}
		writeJSON(w, http.StatusServiceUnavailable, resp)
		return
	case errors.Is(err, ErrChangesOff):
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	case errors.Is(err, ErrWriteoffNoVerdictKeys):
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "writeoff_verdict_keys_off", "detail": err.Error()})
		return
	case err != nil:
		a.fail(w, err)
		return
	}
	code := http.StatusOK
	if created {
		code = http.StatusCreated
	}
	writeJSON(w, code, map[string]any{"change": c.ID, "kind": c.Kind, "status": c.EffectiveStatus(a.svc.Now()), "hash": hex.EncodeToString(c.Hash[:]),
		"payload": json.RawMessage(c.Payload), "summary": change.Summarize(c.Kind, c.Payload), "requested_by": c.RequestedBy, "expires_at": c.ExpiresAt.Format(time.RFC3339),
		"approvals_required": a.svc.ChangeApprovalsRequiredFor(c.Kind), "approval": "/v2/changes/" + c.ID + "/approvals"})
}

// gateSign is the signing API for AgentGate (gate.go, docs/gate-credential.md "The signing API"). Every answer is JSON: a success, or a refusal with
// code, field and message.
func (a *API) gateSign(w http.ResponseWriter, r *http.Request) {
	var body GateRequest
	if err := decode(r, &body); err != nil {
		status, b := refusal(gatecred.RequestInvalid, "", "%v", err)
		writeRaw(w, status, b)
		return
	}
	status, b := a.svc.GateSign(r.Context(), body, a.log)
	writeRaw(w, status, b)
}

func writeRaw(w http.ResponseWriter, code int, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}
