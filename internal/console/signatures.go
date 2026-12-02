package console

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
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
			f.add(`(payload->>'amount')::numeric `+p.op+` $?::numeric`, v)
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

// sigCursor is where the last row of a page was. Phase "p": the events not chained yet, newest first by their outbox seq (Pending is the last one
// shown); phase "c": the chain, newest first by seq (Seq is the last one shown, Max the head of the chain when the first page was read, so a row
// chained during the paging, which the first pages showed as pending, is not shown twice).
type sigCursor struct {
	Phase   string `json:"ph"`
	Pending int64  `json:"p,omitempty"`
	Seq     int64  `json:"s,omitempty"`
	Max     int64  `json:"m"`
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
	// pending rows first ($1 is the cursor position), then the chain ($1 = seq bound, $2 = head)
	cur := sigCursor{Phase: "p", Pending: 1 << 62}
	if page.Cursor != "" {
		if e := DecodeCursor(page.Cursor, &cur); e != nil {
			WriteError(w, e)
			return
		}
		if (cur.Phase != "p" && cur.Phase != "c") || cur.Max < 0 || cur.Pending < 0 || cur.Seq < 0 {
			WriteError(w, BadRequest("cursor", "cursor is not one this API gave"))
			return
		}
	}
	ctx := r.Context()
	if page.Cursor == "" {
		if err := a.d.Pool.QueryRow(ctx, `SELECT coalesce(max(seq), 0) FROM audit_log`).Scan(&cur.Max); err != nil {
			a.internal(w, "signatures head", err)
			return
		}
	}
	out := []Signature{}
	var last sigCursor
	more := false
	if cur.Phase == "p" {
		f, e := parseSigFilters(q, 1, "created_at")
		if e != nil {
			WriteError(w, e)
			return
		}
		rows, err := a.d.Pool.Query(ctx, `SELECT seq, created_at AS at, payload FROM gate_request_pending WHERE seq < $1`+f.sql()+` ORDER BY seq DESC LIMIT `+strconv.Itoa(page.Limit+1),
			append([]any{cur.Pending}, f.args...)...)
		if err != nil {
			a.internal(w, "signatures pending", err)
			return
		}
		for rows.Next() {
			var seq int64
			var at time.Time
			var payload []byte
			if err := rows.Scan(&seq, &at, &payload); err != nil {
				rows.Close()
				a.internal(w, "signatures pending scan", err)
				return
			}
			if len(out) == page.Limit {
				more = true
				break
			}
			s, err := a.signature(payload, at, nil, nil)
			if err != nil {
				rows.Close()
				a.internal(w, "signatures pending row", err)
				return
			}
			out = append(out, s)
			last = sigCursor{Phase: "p", Pending: seq, Max: cur.Max}
		}
		rows.Close()
		if rows.Err() != nil {
			a.internal(w, "signatures pending rows", rows.Err())
			return
		}
		cur.Seq = cur.Max + 1 // the chain phase starts at its head
	}
	if !more {
		f, e := parseSigFilters(q, 2, "at")
		if e != nil {
			WriteError(w, e)
			return
		}
		want := page.Limit - len(out)
		if want == 0 {
			more = true // the page is full of pending rows; the chain follows on the next one
		} else {
			rows, err := a.d.Pool.Query(ctx, `SELECT seq, at, hash, payload FROM audit_log WHERE type = 'gate.request' AND seq < $1 AND seq <= $2`+f.sql()+` ORDER BY seq DESC LIMIT `+strconv.Itoa(want+1),
				append([]any{cur.Seq, cur.Max}, f.args...)...)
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
				if len(out) == page.Limit {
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
				out = append(out, s)
				last = sigCursor{Phase: "c", Seq: seq, Max: cur.Max}
			}
			rows.Close()
			if rows.Err() != nil {
				a.internal(w, "signatures chain rows", rows.Err())
				return
			}
		}
	}
	var next *string
	if more {
		c, err := EncodeCursor(last)
		if err != nil {
			a.internal(w, "signatures cursor", err)
			return
		}
		next = &c
	}
	WriteJSON(w, http.StatusOK, map[string]any{"signatures": out, "next_cursor": next})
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
	var seq int64
	var at time.Time
	var hash, payload []byte
	err := a.d.Pool.QueryRow(r.Context(), `SELECT seq, at, hash, payload FROM audit_log WHERE type = 'gate.request' AND payload->>'credential_id' = $1`, id).Scan(&seq, &at, &hash, &payload)
	var s Signature
	switch {
	case err == nil:
		h := hex.EncodeToString(hash)
		s, err = a.signature(payload, at, &seq, &h)
	case errors.Is(err, pgx.ErrNoRows):
		err = a.d.Pool.QueryRow(r.Context(), `SELECT created_at, payload FROM gate_request_pending WHERE payload->>'credential_id' = $1`, id).Scan(&at, &payload)
		if errors.Is(err, pgx.ErrNoRows) {
			WriteError(w, &Error{Status: http.StatusNotFound, Code: CodeNotFound, Message: "no signature with this id"})
			return
		}
		if err == nil {
			s, err = a.signature(payload, at, nil, nil)
		}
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
