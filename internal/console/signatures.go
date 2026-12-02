package console

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Signatures are the answers of the signing API for AgentGate (POST /v2/gate/signatures), read from the audit chain: one `gate.request` row per
// credential, signed or refused. The chain is the history (it outlives gate_requests, which is pruned). A row the chainer has not taken yet is in the
// outbox; the view gate_request_pending hands out exactly those events, and they show with chained=false, no audit_seq and no audit_hash.

// Money is an on-chain amount: the asset as CAIP-19, the amount in base units as a decimal string (never a float) and the decimals when this Vault knows
// the asset (null otherwise).
type Money struct {
	Asset    string `json:"asset"`
	Amount   string `json:"amount"`
	Decimals *int   `json:"decimals"`
}

// Signature is one item of GET /console/v1/signatures.
type Signature struct {
	SignatureID    string    `json:"signature_id"` // the credential id; Gate keeps it as vault_credential_id
	At             time.Time `json:"at"`
	WalletID       string    `json:"wallet_id"`
	ShardID        *string   `json:"shard_id"` // the hot shard that paid; null on rows from before it was recorded
	KID            *string   `json:"kid"`      // Gate's signing key id; null on rows from before it was recorded
	Amount         Money     `json:"amount"`
	Chain          string    `json:"chain"`
	Payee          string    `json:"payee"`
	Outcome        string    `json:"outcome"` // signed | refused
	Code           *string   `json:"code"`    // the refusal code; null when signed
	HTTPStatus     int       `json:"http_status"`
	DecisionReason string    `json:"decision_reason"`
	AuditSeq       *int64    `json:"audit_seq"`
	AuditHash      *string   `json:"audit_hash"`
	Chained        bool      `json:"chained"`
}

var (
	reUUID   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reKID    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	reCode   = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	reAddr   = regexp.MustCompile(`^0x[0-9a-f]{40}$`)
	reDigits = regexp.MustCompile(`^(0|[1-9][0-9]{0,77})$`)
	reCAIP19 = regexp.MustCompile(`^(eip155:[1-9][0-9]*)/(slip44:60|erc20:(0x[0-9a-f]{40}))$`)
)

// sigFilter is the filters of a list as a SQL condition on the event payload ($n placeholders from base) and its arguments.
type sigFilter struct {
	where []string
	args  []any
	base  int
	at    string // the time column of the table being read (audit_log.at, or the view's created_at)
}

func (f *sigFilter) add(cond string, v any) {
	f.args = append(f.args, v)
	f.where = append(f.where, strings.ReplaceAll(cond, "$?", "$"+strconv.Itoa(f.base+len(f.args))))
}

func (f *sigFilter) sql() string {
	if len(f.where) == 0 {
		return ""
	}
	return " AND " + strings.Join(f.where, " AND ")
}

// parseSigFilters reads the filters of GET /signatures; any malformed one is a 400 that names it.
func parseSigFilters(q map[string]string, base int, atCol string) (*sigFilter, *Error) {
	f := &sigFilter{base: base, at: atCol}
	if v, ok := q["wallet_id"]; ok {
		if !reUUID.MatchString(v) {
			return nil, BadRequest("wallet_id", "wallet_id must be a lower-case UUID")
		}
		f.add(`payload->>'wallet_id' = $?`, v)
	}
	if v, ok := q["kid"]; ok {
		if !reKID.MatchString(v) {
			return nil, BadRequest("kid", "kid must be 1-64 of A-Z a-z 0-9 . _ -")
		}
		f.add(`payload->>'kid' = $?`, v)
	}
	if v, ok := q["outcome"]; ok {
		if v != "signed" && v != "refused" {
			return nil, BadRequest("outcome", "outcome must be signed or refused")
		}
		f.add(`payload->>'outcome' = $?`, v)
	}
	if v, ok := q["code"]; ok {
		if !reCode.MatchString(v) {
			return nil, BadRequest("code", "code must be 1-64 of a-z 0-9 _")
		}
		f.add(`payload->>'code' = $?`, v)
	}
	if v, ok := q["payee"]; ok {
		if !reAddr.MatchString(v) {
			return nil, BadRequest("payee", "payee must be 0x and 40 lower-case hex digits")
		}
		f.add(`payload->>'payee' = $?`, v)
	}
	if v, ok := q["asset"]; ok {
		m := reCAIP19.FindStringSubmatch(v)
		if m == nil {
			return nil, BadRequest("asset", "asset must be CAIP-19: eip155:<chain>/slip44:60 or eip155:<chain>/erc20:0x<address>")
		}
		asset := "native"
		if m[3] != "" {
			asset = m[3]
		}
		f.add(`payload->>'chain' = $?`, m[1])
		f.add(`payload->>'asset' = $?`, asset)
	}
	for _, p := range []struct{ name, op string }{{"amount_min", ">="}, {"amount_max", "<="}} {
		if v, ok := q[p.name]; ok {
			if !reDigits.MatchString(v) {
				return nil, BadRequest(p.name, p.name+" must be a whole number of base units in digits")
			}
			f.add(`CASE WHEN payload->>'amount' ~ '^[0-9]{1,78}$' THEN (payload->>'amount')::numeric END `+p.op+` $?::numeric`, v)
		}
	}
	for _, p := range []struct{ name, op, col string }{{"from", ">=", f.at}, {"to", "<", f.at}} {
		if v, ok := q[p.name]; ok {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return nil, BadRequest(p.name, p.name+" must be an RFC 3339 time")
			}
			f.add(p.col+` `+p.op+` $?`, t)
		}
	}
	return f, nil
}

// The time of a chained row is the one the business wrote (payload.occurred_at, the outbox row's created_at, set by the chainer), not the time the
// chainer appended it, so a row has the same `at` before and after it is chained. Rows without occurred_at fall back to audit_log.at.
const (
	atPending = `created_at`
	atChain   = `coalesce(CASE WHEN payload->>'occurred_at' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z$' THEN (payload->>'occurred_at')::timestamptz END, at)`
	// maxPending caps the pending rows of the first page; the chainer normally holds seconds of events.
	maxPending = 500
)

// sigCursor is where the last chained row of a page was: Seq the last one shown, Max the head of the chain when the first page was read (a row chained
// after that has a higher seq and was in the first page's pending set, so it is shown once), F a hash of the filters it was made for.
type sigCursor struct {
	Seq int64  `json:"s"`
	Max int64  `json:"m"`
	F   string `json:"f"`
}

// filterHash is a hash of the normalised filters (the query without limit and cursor), so a cursor only continues the list it came from.
func filterHash(q map[string]string) string {
	var keys []string
	for k := range q {
		if k != "limit" && k != "cursor" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%d:%s=%d:%s;", len(k), k, len(q[k]), q[k])
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

func (a *API) listSignatures(w http.ResponseWriter, r *http.Request) {
	q, e := Query(r, true, "from", "to", "wallet_id", "kid", "outcome", "code", "asset", "payee", "amount_min", "amount_max")
	if e != nil {
		WriteError(w, e)
		return
	}
	page, e := ParsePage(q)
	if e != nil {
		WriteError(w, e)
		return
	}
	fh := filterHash(q)
	var cur sigCursor
	if page.Cursor != "" {
		if e := DecodeCursor(page.Cursor, &cur); e != nil {
			WriteError(w, e)
			return
		}
		if cur.Max < 0 || cur.Seq < 0 || cur.F != fh {
			WriteError(w, BadRequest("cursor", "cursor is not one this API gave for these filters"))
			return
		}
	}
	pf, e := parseSigFilters(q, 0, atPending)
	if e != nil {
		WriteError(w, e)
		return
	}
	cf, e := parseSigFilters(q, 2, atChain)
	if e != nil {
		WriteError(w, e)
		return
	}
	ctx := r.Context()
	out := []Signature{}
	truncated := false
	if page.Cursor == "" {
		// The first page reads the head of the chain and every pending event in one snapshot: an event that is chained later has a seq above the head, so
		// the next pages do not repeat it, and it is in this page, so it is not lost.
		tx, err := a.d.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			a.internal(w, "signatures begin", err)
			return
		}
		defer tx.Rollback(ctx)
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(seq), 0) FROM audit_log`).Scan(&cur.Max); err != nil {
			a.internal(w, "signatures head", err)
			return
		}
		cur.Seq, cur.F = cur.Max+1, fh
		rows, err := tx.Query(ctx, `SELECT `+atPending+` AS at, payload FROM gate_request_pending WHERE true`+pf.sql()+` ORDER BY seq DESC LIMIT `+strconv.Itoa(maxPending+1), pf.args...)
		if err != nil {
			a.internal(w, "signatures pending", err)
			return
		}
		for rows.Next() {
			var at time.Time
			var payload []byte
			if err := rows.Scan(&at, &payload); err != nil {
				rows.Close()
				a.internal(w, "signatures pending scan", err)
				return
			}
			if len(out) == maxPending {
				truncated = true
				a.d.Log.Warn("signatures: more than the cap of pending events; the first page shows the newest", "cap", maxPending)
				break
			}
			s, err := a.signature(payload, at, nil, nil)
			if err != nil {
				rows.Close()
				a.internal(w, "signatures pending row", err)
				return
			}
			out = append(out, s)
		}
		rows.Close()
		if rows.Err() != nil {
			a.internal(w, "signatures pending rows", rows.Err())
			return
		}
		if err := tx.Commit(ctx); err != nil {
			a.internal(w, "signatures commit", err)
			return
		}
	}
	chained := []Signature{}
	more := false
	var lastSeq int64
	rows, err := a.d.Pool.Query(ctx, `SELECT seq, `+atChain+` AS at, hash, payload FROM audit_log WHERE type = 'gate.request' AND seq < $1 AND seq <= $2`+cf.sql()+` ORDER BY seq DESC LIMIT `+strconv.Itoa(page.Limit+1),
		append([]any{cur.Seq, cur.Max}, cf.args...)...)
	if err != nil {
		a.internal(w, "signatures chain", err)
		return
	}
	for rows.Next() {
		var seq int64
		var at time.Time
		var hash, payload []byte
		if err := rows.Scan(&seq, &at, &hash, &payload); err != nil {
			rows.Close()
			a.internal(w, "signatures chain scan", err)
			return
		}
		if len(chained) == page.Limit {
			more = true
			break
		}
		h := hex.EncodeToString(hash)
		s, err := a.signature(payload, at, &seq, &h)
		if err != nil {
			rows.Close()
			a.internal(w, "signatures chain row", err)
			return
		}
		chained = append(chained, s)
		lastSeq = seq
	}
	rows.Close()
	if rows.Err() != nil {
		a.internal(w, "signatures chain rows", rows.Err())
		return
	}
	out = append(out, chained...)
	var next *string
	if more {
		c, err := EncodeCursor(sigCursor{Seq: lastSeq, Max: cur.Max, F: fh})
		if err != nil {
			a.internal(w, "signatures cursor", err)
			return
		}
		next = &c
	}
	resp := map[string]any{"signatures": out, "next_cursor": next}
	if truncated {
		resp["pending_truncated"] = true
	}
	WriteJSON(w, http.StatusOK, resp)
}

func (a *API) getSignature(w http.ResponseWriter, r *http.Request) {
	if _, e := Query(r, false); e != nil {
		WriteError(w, e)
		return
	}
	id := r.PathValue("credential_id")
	if !reUUID.MatchString(id) {
		WriteError(w, BadRequest("credential_id", "credential_id must be a lower-case UUID"))
		return
	}
	// One statement, one snapshot: a row that is chained at this moment is in the chain or in the pending view, never in neither.
	var seq *int64
	var at time.Time
	var hash, payload []byte
	err := a.d.Pool.QueryRow(r.Context(), `SELECT seq, at, hash, payload FROM (
		SELECT seq, `+atChain+` AS at, hash, payload, 0 AS ord FROM audit_log WHERE type = 'gate.request' AND payload->>'credential_id' = $1
		UNION ALL
		SELECT NULL::bigint, `+atPending+`, NULL::bytea, payload, 1 FROM gate_request_pending WHERE payload->>'credential_id' = $1) x ORDER BY ord LIMIT 1`, id).Scan(&seq, &at, &hash, &payload)
	if errors.Is(err, pgx.ErrNoRows) {
		WriteError(w, &Error{Status: http.StatusNotFound, Code: CodeNotFound, Message: "no signature with this id"})
		return
	}
	var s Signature
	if err == nil {
		var h *string
		if seq != nil {
			x := hex.EncodeToString(hash)
			h = &x
		}
		s, err = a.signature(payload, at, seq, h)
	}
	if err != nil {
		a.internal(w, "signature", err)
		return
	}
	WriteJSON(w, http.StatusOK, s)
}

// signature builds the item from an event payload (the audit row's payload, or the outbox's).
func (a *API) signature(payload []byte, at time.Time, seq *int64, hash *string) (Signature, error) {
	var p struct {
		CredentialID   string  `json:"credential_id"`
		WalletID       string  `json:"wallet_id"`
		Kid            *string `json:"kid"`
		Partition      *string `json:"partition"`
		Payee          string  `json:"payee"`
		Amount         string  `json:"amount"`
		Asset          string  `json:"asset"`
		Chain          string  `json:"chain"`
		Outcome        string  `json:"outcome"`
		Code           string  `json:"code"`
		HTTPStatus     int     `json:"http_status"`
		DecisionReason string  `json:"decision_reason"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return Signature{}, fmt.Errorf("gate.request payload: %w", err)
	}
	s := Signature{SignatureID: p.CredentialID, At: at.UTC(), WalletID: p.WalletID, KID: p.Kid, Chain: p.Chain, Payee: p.Payee, Outcome: p.Outcome,
		HTTPStatus: p.HTTPStatus, DecisionReason: p.DecisionReason, AuditSeq: seq, AuditHash: hash, Chained: seq != nil}
	if p.Partition != nil && *p.Partition != "" {
		s.ShardID = p.Partition
	}
	if p.Code != "" {
		s.Code = &p.Code
	}
	s.Amount = Money{Asset: caip19(p.Chain, p.Asset), Amount: p.Amount}
	if a.d.AssetDecimals != nil {
		if d, ok := a.d.AssetDecimals(p.Chain, p.Asset); ok {
			s.Amount.Decimals = &d
		}
	}
	return s, nil
}

// caip19 names a Gate credential's asset ("native" or a token address, on a CAIP-2 chain) as CAIP-19.
func caip19(chain, asset string) string {
	if asset == "native" {
		return chain + "/slip44:60"
	}
	return chain + "/erc20:" + asset
}
