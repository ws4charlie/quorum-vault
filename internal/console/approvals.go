package console

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/console/zoneread"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
	"github.com/ws4charlie/quorum-vault/internal/weborigin"
)

// The approvals queue: what waits for approval in Vault, in one list. Two sources: withdrawals (status requested, or approved and not yet signing) and change
// requests (internal/change). The console only reads and proposes here; approving happens on the approval page, by navigation, with the page's own token.

// Item statuses, the same for both sources: pending, approved, rejected, expired.
const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusRejected = "rejected"
	StatusExpired  = "expired"
)

// ApprovalItem is one entry of the queue (section G of the design: kind, summary, requested_by, requested_at, expires_at, approvals_required, approvals,
// approval_url, status).
//
//   - kind is "withdrawal" or the kind of the change ("noop" in dev; real kinds come with later versions).
//   - expires_at is null for a withdrawal that has no window recorded.
//   - approvals lists who approved, never the assertions. `at` is null for a withdrawal's approval (not recorded there).
//   - status: a change is `pending` until quorum (then `approved`, and later `applied`, which shows as approved), `rejected` (or cancelled), or `expired`
//     (derived: a pending change at or past expires_at is never shown as pending); a withdrawal is `pending` while requested, `expired` when its window has passed,
//     `approved` from quorum until it is signed, after which it leaves the queue.
type ApprovalItem struct {
	Kind              string        `json:"kind"`
	ID                string        `json:"id"`
	Summary           ItemSummary   `json:"summary"`
	RequestedBy       string        `json:"requested_by"`
	RequestedAt       time.Time     `json:"requested_at"`
	ExpiresAt         *time.Time    `json:"expires_at"`
	ApprovalsRequired int           `json:"approvals_required"`
	Approvals         []ItemApprove `json:"approvals"`
	ApprovalURL       string        `json:"approval_url"`
	Status            string        `json:"status"`
	// Diff is, for a gate_setting change on GET /approvals/{kind}/{id}, what the proposed setting changes against the one in force, per wallet and key. It
	// is for the people who approve; what they sign is the change's hash, which binds the whole proposed setting.
	Diff *gateway.GateDiff `json:"diff,omitempty"`
}

// ItemSummary is the item in words: one line, the fields behind it as strings, and for a withdrawal the amount as a money object when the asset is known.
type ItemSummary struct {
	Text   string            `json:"text"`
	Fields map[string]string `json:"fields"`
	Amount *Money            `json:"amount,omitempty"`
}

// ItemApprove is one approval in an item.
type ItemApprove struct {
	Approver string     `json:"approver"`
	At       *time.Time `json:"at"`
	Scheme   string     `json:"scheme"`
}

var kindRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// approvalURL is where the person goes to approve: the approval page's origin, the route and, when the console named one, the validated return URL
// (percent-encoded, in the fragment's own query, which a server never sees).
func (a *API) approvalURL(kind, id, ret string) string {
	route := "changes"
	if kind == "withdrawal" {
		route = "withdrawals"
	}
	u := a.cfg.ApprovalOrigin + "/#/" + route + "/" + url.PathEscape(id)
	if ret != "" {
		u += "?return=" + url.QueryEscape(ret)
	}
	return u
}

// checkReturn is the return URL's rule: its origin equals one of the console origins (QV_CONSOLE_ORIGINS), https, or http on loopback in dev/test. A refusal
// is a 400 on the field `return`. An empty value is no return URL.
func (a *API) checkReturn(ret string) *Error {
	if ret == "" {
		return nil
	}
	if err := weborigin.CheckReturn(ret, a.cfg.Origins, a.cfg.Dev); err != nil {
		return BadRequest("return", err.Error())
	}
	return nil
}

// createChange is POST /console/v1/changes: propose a change. The org and the requester come from the token, never from the body.
func (a *API) createChange(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	q, bad := Query(r, false, "return")
	if bad != nil {
		WriteError(w, bad)
		return
	}
	if bad := a.checkReturn(q["return"]); bad != nil {
		WriteError(w, bad)
		return
	}
	if a.d.Service == nil {
		WriteError(w, &Error{Status: http.StatusServiceUnavailable, Code: CodeUnavailable, Message: "change requests are not available"})
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if key == "" || len(key) > 128 {
		WriteError(w, BadRequest("Idempotency-Key", "an Idempotency-Key header of 1 to 128 characters is required"))
		return
	}
	var body struct {
		Kind    string          `json:"kind"`
		Payload json.RawMessage `json:"payload"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 128<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		WriteError(w, BadRequest("body", "the body must be a JSON object {kind, payload}: "+err.Error()))
		return
	}
	if body.Kind == "" || len(bytes.TrimSpace(body.Payload)) == 0 {
		WriteError(w, BadRequest("body", "kind and payload are required"))
		return
	}
	ctx := custody.WithIdentity(custody.WithActor(r.Context(), p.Sub), custody.IdentityOf(p))
	c, created, err := a.d.Service.CreateChange(ctx, custody.ChangeRequest{Kind: body.Kind, Payload: body.Payload, RequestedBy: p.Sub, IdempotencyKey: key})
	var ic *custody.InvalidChange
	switch {
	case errors.As(err, &ic):
		WriteError(w, BadRequest(ic.Field, ic.Msg))
		return
	case errors.Is(err, custody.ErrIdempotencyConflict):
		WriteError(w, &Error{Status: http.StatusConflict, Code: CodeIdempotencyConflict, Message: "this Idempotency-Key was used with a different request"})
		return
	case err != nil:
		a.internal(w, "create change", err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	WriteJSON(w, status, a.changeItem(c, q["return"]))
}

func (a *API) changeItem(c custody.Change, ret string) ApprovalItem {
	exp := c.ExpiresAt
	sum := change.Summarize(c.Kind, c.Payload)
	it := ApprovalItem{Kind: c.Kind, ID: c.ID, Summary: ItemSummary{Text: sum.Text, Fields: sum.Fields}, RequestedBy: c.RequestedBy, RequestedAt: c.CreatedAt, ExpiresAt: &exp,
		ApprovalsRequired: a.d.Service.ChangeApprovalsRequiredFor(c.Kind), Approvals: []ItemApprove{}, ApprovalURL: a.approvalURL(c.Kind, c.ID, ret), Status: itemStatus(c.EffectiveStatus(a.d.Now()))}
	for _, ap := range c.Approvals {
		at := ap.At
		it.Approvals = append(it.Approvals, ItemApprove{Approver: ap.Actor, At: &at, Scheme: ap.Scheme})
	}
	return it
}

// itemStatus maps a stored change status to the item's four.
func itemStatus(s string) string {
	switch s {
	case custody.ChangeApproved, custody.ChangeApplied:
		return StatusApproved
	case custody.ChangeRejected, custody.ChangeCancelled:
		return StatusRejected
	case custody.ChangeExpired:
		return StatusExpired
	}
	return StatusPending
}

// queueSQL is both sources with the same columns. The status of each is derived here with the request's clock ($1), so a pending row at or past its expiry is
// `expired` in the list, the filter and the cursor alike.
const queueSQL = `
SELECT kind, id, requested_at, requested_by, expires_at, status, approvals, change_payload, change_canonical, w_customer, w_chain, w_asset, w_to, w_amount FROM (
  SELECT c.kind AS kind, c.id::text AS id, c.created_at AS requested_at, c.requested_by AS requested_by, c.expires_at AS expires_at,
         CASE WHEN c.status = 'pending' AND c.expires_at <= $1 THEN 'expired'
              WHEN c.status IN ('approved', 'applied') THEN 'approved'
              WHEN c.status IN ('rejected', 'cancelled') THEN 'rejected'
              WHEN c.status = 'expired' THEN 'expired'
              ELSE 'pending' END AS status,
         c.approvals AS approvals, c.payload::text AS change_payload, c.canonical AS change_canonical,
         NULL::text AS w_customer, NULL::text AS w_chain, NULL::text AS w_asset, NULL::text AS w_to, NULL::text AS w_amount
    FROM change_requests c
  UNION ALL
  SELECT 'withdrawal', w.id, w.created_at, COALESCE(w.requested_by, ''),
         CASE WHEN COALESCE(w.not_after, 0) > 0 THEN to_timestamp(w.not_after) END,
         CASE WHEN w.status = 'requested' AND COALESCE(w.not_after, 0) > 0 AND to_timestamp(w.not_after) <= $1 THEN 'expired'
              WHEN w.status = 'requested' THEN 'pending'
              ELSE 'approved' END,
         w.approvals, NULL::text, NULL::bytea, w.customer_id, w.chain, w.asset, w.to_address, w.amount::text
    FROM withdrawals w WHERE w.status IN ('requested', 'approved') AND ($2::text = '' OR w.chain = $2)
) q
WHERE ($3::text = '' OR status = $3) AND ($4::text = '' OR kind = $4) AND ($5::text = '' OR requested_by = $5)
  AND ($6::timestamptz IS NULL OR (requested_at, kind, id) < ($6, $7::text, $8::text)) AND ($10::text = '' OR id = $10)
ORDER BY requested_at DESC, kind DESC, id DESC
LIMIT $9`

// queueRow is one row of queueSQL.
type queueRow struct {
	kind, id, by, status                             string
	at                                               time.Time
	exp                                              *time.Time
	approvals                                        []byte
	canonical                                        []byte // a change's signed bytes: what the page shows is read from them, not from the payload column
	payload, wCustomer, wChain, wAsset, wTo, wAmount *string
}

// queueCursor is where the last row of a page was: the sort key (requested_at, kind, id) and a fingerprint of the filters it was made under.
type queueCursor struct {
	T string `json:"t"`
	K string `json:"k"`
	I string `json:"i"`
	F string `json:"f"`
}

func (a *API) listApprovals(w http.ResponseWriter, r *http.Request) {
	q, bad := Query(r, true, "status", "kind", "requested_by", "return")
	if bad != nil {
		WriteError(w, bad)
		return
	}
	pg, bad := ParsePage(q)
	if bad != nil {
		WriteError(w, bad)
		return
	}
	if bad := a.checkReturn(q["return"]); bad != nil {
		WriteError(w, bad)
		return
	}
	switch q["status"] {
	case "", StatusPending, StatusApproved, StatusRejected, StatusExpired:
	default:
		WriteError(w, BadRequest("status", "status must be pending, approved, rejected or expired"))
		return
	}
	if k, ok := q["kind"]; ok && !kindRe.MatchString(k) {
		WriteError(w, BadRequest("kind", "kind must be lower-case letters, digits and _"))
		return
	}
	if by, ok := q["requested_by"]; ok && (by == "" || len(by) > 256) {
		WriteError(w, BadRequest("requested_by", "requested_by must be 1 to 256 characters"))
		return
	}
	finger := q["status"] + "|" + q["kind"] + "|" + q["requested_by"]
	var cur queueCursor
	var curT *time.Time
	if pg.Cursor != "" {
		if bad := DecodeCursor(pg.Cursor, &cur); bad != nil {
			WriteError(w, bad)
			return
		}
		t, err := time.Parse(time.RFC3339Nano, cur.T)
		if err != nil || cur.F != finger {
			WriteError(w, BadRequest("cursor", "cursor is not one this API gave, or was made for other filters"))
			return
		}
		curT = &t
	}
	rows, err := a.queue(r, a.d.Now(), q, curT, cur, "", pg.Limit+1)
	if err != nil {
		a.internal(w, "list approvals", err)
		return
	}
	next := (*string)(nil)
	if len(rows) > pg.Limit {
		rows = rows[:pg.Limit]
		last := rows[len(rows)-1]
		c, err := EncodeCursor(queueCursor{T: last.at.UTC().Format(time.RFC3339Nano), K: last.kind, I: last.id, F: finger})
		if err != nil {
			a.internal(w, "cursor", err)
			return
		}
		next = &c
	}
	items := make([]ApprovalItem, 0, len(rows))
	for _, row := range rows {
		it, err := a.rowItem(row, q["return"])
		if err != nil {
			a.internal(w, "approval item", err)
			return
		}
		items = append(items, it)
	}
	WriteJSON(w, http.StatusOK, map[string]any{"approvals": items, "next_cursor": next})
}

func (a *API) queue(r *http.Request, now time.Time, q map[string]string, curT *time.Time, cur queueCursor, id string, limit int) ([]queueRow, error) {
	chainName := ""
	if a.d.Service != nil && a.d.Service.Cfg != nil {
		chainName = a.d.Service.Cfg.Chain
	}
	rs, err := a.d.Pool.Query(r.Context(), queueSQL, now, chainName, q["status"], q["kind"], q["requested_by"], curT, cur.K, cur.I, limit, id)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []queueRow
	for rs.Next() {
		var x queueRow
		if err := rs.Scan(&x.kind, &x.id, &x.at, &x.by, &x.exp, &x.status, &x.approvals, &x.payload, &x.canonical, &x.wCustomer, &x.wChain, &x.wAsset, &x.wTo, &x.wAmount); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rs.Err()
}

// getApproval is GET /console/v1/approvals/{kind}/{id}.
func (a *API) getApproval(w http.ResponseWriter, r *http.Request) {
	q, bad := Query(r, false, "return")
	if bad != nil {
		WriteError(w, bad)
		return
	}
	if bad := a.checkReturn(q["return"]); bad != nil {
		WriteError(w, bad)
		return
	}
	kind, id := r.PathValue("kind"), r.PathValue("id")
	if !kindRe.MatchString(kind) {
		WriteError(w, BadRequest("kind", "kind must be lower-case letters, digits and _"))
		return
	}
	if id == "" || len(id) > 128 {
		WriteError(w, BadRequest("id", "id must be 1 to 128 characters"))
		return
	}
	// the list's own query, narrowed to one row: one place decides what an item is
	rows, err := a.queueByID(r, kind, id)
	if err != nil {
		a.internal(w, "get approval", err)
		return
	}
	if len(rows) == 0 {
		WriteError(w, &Error{Status: http.StatusNotFound, Code: CodeNotFound, Message: "no such approval"})
		return
	}
	it, err := a.rowItem(rows[0], q["return"])
	if err != nil {
		a.internal(w, "approval item", err)
		return
	}
	if it.Kind == gateway.ChangeKindGateSetting {
		if p := signedPayload(rows[0]); p != nil {
			it.Diff = a.gateDiff(p, r)
		}
	}
	WriteJSON(w, http.StatusOK, it)
}

// signedPayload is the payload of a change as its signed bytes say it: the summary and the diff the approvers read are made from what they sign, so a row whose
// payload column differed from its bytes (the database refuses to store one) would still show the bytes' content. nil when the bytes do not parse.
func signedPayload(x queueRow) []byte {
	if len(x.canonical) == 0 {
		return nil
	}
	f, err := change.Parse(x.canonical)
	if err != nil {
		return nil
	}
	return f.Payload
}

// gateDiff compares a gate_setting payload with the setting the checkers report in force (nothing in force: everything is added). nil when the payload is unreadable.
func (a *API) gateDiff(payload []byte, r *http.Request) *gateway.GateDiff {
	var p gateway.GatePayload
	if json.Unmarshal(payload, &p) != nil {
		return nil
	}
	// the base is the core's own record of the last applied change, checked against the gateway's report (zoneread.GateBase), never the lowest of the checkers: a cosigner row is
	// worker-writable. When the base cannot be told the diff is left out and the approvers see that (nil), not a diff against a guess.
	cur, err := zoneread.GateBase(r.Context(), a.d.Pool)
	if err != nil {
		return nil
	}
	d := gateway.DiffGateSetting(cur, p.Setting)
	return &d
}

// queueByID finds one item by kind and id: the list's own query narrowed by both, so one place decides what an item is.
func (a *API) queueByID(r *http.Request, kind, id string) ([]queueRow, error) {
	return a.queue(r, a.d.Now(), map[string]string{"kind": kind}, nil, queueCursor{}, id, 1)
}

func (a *API) rowItem(x queueRow, ret string) (ApprovalItem, error) {
	it := ApprovalItem{Kind: x.kind, ID: x.id, RequestedBy: x.by, RequestedAt: x.at.UTC(), ApprovalURL: a.approvalURL(x.kind, x.id, ret), Status: x.status, Approvals: []ItemApprove{}}
	if x.exp != nil {
		e := x.exp.UTC()
		it.ExpiresAt = &e
	}
	if x.kind == "withdrawal" {
		return a.withdrawalItem(it, x)
	}
	var raw []custody.ChangeApproval
	if err := json.Unmarshal(x.approvals, &raw); err != nil {
		return it, err
	}
	for _, ap := range raw {
		at := ap.At.UTC()
		it.Approvals = append(it.Approvals, ItemApprove{Approver: ap.Actor, At: &at, Scheme: ap.Scheme})
	}
	p := []byte("{}")
	if sp := signedPayload(x); sp != nil {
		p = sp
	}
	sum := change.Summarize(x.kind, p)
	it.Summary = ItemSummary{Text: sum.Text, Fields: sum.Fields}
	it.ApprovalsRequired = a.d.Service.ChangeApprovalsRequiredFor(x.kind)
	return it, nil
}

func (a *API) withdrawalItem(it ApprovalItem, x queueRow) (ApprovalItem, error) {
	var raw []signjob.Approval
	if err := json.Unmarshal(x.approvals, &raw); err != nil {
		return it, err
	}
	for _, ap := range raw {
		s := "ed25519"
		if ap.WebAuthn != nil {
			s = "webauthn"
		}
		it.Approvals = append(it.Approvals, ItemApprove{Approver: ap.Actor, Scheme: s})
	}
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	amt, ok := new(big.Int).SetString(str(x.wAmount), 10)
	if !ok {
		return it, fmt.Errorf("withdrawal %s has an amount that is not a number", x.id)
	}
	asset := str(x.wAsset)
	if s := a.d.Service; s != nil && s.Cfg != nil {
		it.ApprovalsRequired, _ = s.Cfg.Required(asset, amt)
	}
	shown := amt.String() + " " + asset + " (base units)"
	it.Summary = ItemSummary{Fields: map[string]string{"customer": str(x.wCustomer), "chain": str(x.wChain), "asset": asset, "amount": amt.String(), "to": str(x.wTo)}}
	if wa, ok := a.d.Wallets.Assets[asset]; ok && a.d.Service != nil && a.d.Service.Cfg != nil && a.d.Service.Cfg.Chain == str(x.wChain) {
		d := wa.Decimals
		it.Summary.Amount = &Money{Asset: wa.Asset, Amount: amt.String(), Decimals: &d}
		shown = decimalText(amt, d) + " " + asset
	}
	it.Summary.Text = "Withdraw " + shown + " to " + str(x.wTo) + " for customer " + str(x.wCustomer)
	return it, nil
}

// decimalText shows base units as a decimal number: 1500000 with 6 decimals is 1.5.
func decimalText(amt *big.Int, decimals int) string {
	s := amt.String()
	if decimals <= 0 {
		return s
	}
	if len(s) <= decimals {
		s = strings.Repeat("0", decimals-len(s)+1) + s
	}
	whole, frac := s[:len(s)-decimals], strings.TrimRight(s[len(s)-decimals:], "0")
	if frac == "" {
		return whole
	}
	return whole + "." + frac
}

// cancelChange is POST /console/v1/changes/{id}/cancel: the requester withdraws a change that is still pending (an operator who stops a proposal). Anyone else is
// 403 forbidden; a change that is no longer pending is 409 change_not_pending (an approved one 409 change_approved). The result is the item, now cancelled.
func (a *API) cancelChange(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	if a.d.Service == nil {
		WriteError(w, &Error{Status: http.StatusServiceUnavailable, Code: CodeUnavailable, Message: "change requests are not available"})
		return
	}
	ctx := custody.WithIdentity(custody.WithActor(r.Context(), p.Sub), custody.IdentityOf(p))
	c, err := a.d.Service.CancelChange(ctx, r.PathValue("id"), p.Sub)
	switch {
	case err == nil:
		WriteJSON(w, http.StatusOK, a.changeItem(c, ""))
	case errors.Is(err, custody.ErrNotFound):
		WriteError(w, &Error{Status: http.StatusNotFound, Code: CodeNotFound, Message: "no such change"})
	case errors.Is(err, custody.ErrNotRequester):
		WriteError(w, &Error{Status: http.StatusForbidden, Code: CodeForbidden, Message: "only the person who requested the change can withdraw it"})
	case errors.Is(err, custody.ErrChangeApproved):
		WriteError(w, &Error{Status: http.StatusConflict, Code: "change_approved", Message: "the change is already approved, so it can no longer be withdrawn"})
	case errors.Is(err, custody.ErrChangeNotPending):
		WriteError(w, &Error{Status: http.StatusConflict, Code: "change_not_pending", Message: "the change is no longer pending"})
	default:
		a.internal(w, "cancel change", err)
	}
}
