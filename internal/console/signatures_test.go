package console

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
)

const (
	wallet1 = "11111111-1111-4111-8111-111111111111"
	wallet2 = "22222222-2222-4222-8222-222222222222"
	token1  = "0x" + "aa" + "00000000000000000000000000000000000000"
	payee1  = "0x" + "bb" + "00000000000000000000000000000000000000"
	chain   = "eip155:84532"
)

func sigRig(t *testing.T) (*rig, *pgxpool.Pool) {
	t.Helper()
	pool := dbtest.New(t)
	is := authtest.New(tIss, tAud)
	cauth, err := NewAuthenticator(is.Config(), auth.Test)
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(Config{Org: tOrg, ApprovalOrigin: tApproval, Limits: Limits{ReadsPerMin: 100000, WritesPerMin: 10}}, Deps{Authn: cauth, Pool: pool, ChainID: chain,
		AssetDecimals: func(c, asset string) (int, bool) {
			if c == chain && asset == token1 {
				return 6, true
			}
			return 0, false
		}})
	if err != nil {
		t.Fatal(err)
	}
	return &rig{is: is, api: a, h: a.Handler()}, pool
}

func uid(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

type ev struct {
	n       int // credential id
	wallet  string
	kid     string // "" : an old row without kid
	outcome string
	code    string
	amount  string
	asset   string
	payee   string
	at      time.Time
}

func (e ev) payload(typ string) string {
	m := map[string]any{"type": typ, "credential_id": uid(e.n), "obligation_id": "o", "policy_version": "p", "decision_reason": "reason",
		"wallet_id": e.wallet, "kind": "eip3009", "payee": e.payee, "amount": e.amount, "asset": e.asset, "chain": chain, "outcome": e.outcome,
		"code": e.code, "http_status": 200, "id": "gate:" + uid(e.n)}
	if e.kid != "" {
		m["kid"], m["partition"] = e.kid, "hot-1"
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// chain appends the event to audit_log as the chainer would (payload without type and actor).
func addChained(t *testing.T, pool *pgxpool.Pool, e ev, typ string) {
	t.Helper()
	var m map[string]any
	_ = json.Unmarshal([]byte(e.payload(typ)), &m)
	delete(m, "type")
	m["occurred_at"] = e.at.UTC().Format(time.RFC3339Nano) // what the chainer adds: the time of the outbox row
	b, _ := json.Marshal(m)
	// audit_log.at is the time of the append, a day after the event here, so a list that used it would show
	if _, err := pool.Exec(context.Background(), `INSERT INTO audit_log (at, actor, type, payload, prev_hash, hash) VALUES ($1, 'system', $2, $3, '\x00', decode(md5($4), 'hex'))`,
		e.at.Add(24*time.Hour), typ, string(b), uid(e.n)+typ); err != nil {
		t.Fatal(err)
	}
}

func addPending(t *testing.T, pool *pgxpool.Pool, e ev) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `INSERT INTO outbox (id, topic, key, payload, created_at) VALUES (gen_random_uuid(), 'qv.audit', $1, $2, $3)`,
		"gate:"+uid(e.n), e.payload("gate.request"), e.at); err != nil {
		t.Fatal(err)
	}
}

type sigPage struct {
	Signatures []Signature `json:"signatures"`
	Next       *string     `json:"next_cursor"`
}

func (g *rig) sigs(t *testing.T, query string) (sigPage, *httptest.ResponseRecorder) {
	t.Helper()
	w := g.get(g.h, "/console/v1/signatures"+query, g.consoleToken("v", viewer, nil))
	var p sigPage
	if w.Code == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
	}
	return p, w
}

func ids(p sigPage) string {
	var s []string
	for _, x := range p.Signatures {
		s = append(s, strings.TrimLeft(strings.TrimPrefix(x.SignatureID, "00000000-0000-4000-8000-"), "0"))
	}
	return strings.Join(s, ",")
}

func TestSignatureList(t *testing.T) {
	g, pool := sigRig(t)
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	mk := func(n int, mut func(*ev)) ev {
		e := ev{n: n, wallet: wallet1, kid: "k1", outcome: "signed", amount: "1500000", asset: token1, payee: payee1, at: t0.Add(time.Duration(n) * time.Minute)}
		if mut != nil {
			mut(&e)
		}
		return e
	}
	for _, e := range []ev{
		mk(1, func(e *ev) { e.kid = "" }), // an old row: no kid, no partition
		mk(2, func(e *ev) { e.wallet, e.kid = wallet2, "k2" }),
		mk(3, func(e *ev) { e.outcome, e.code = "refused", "limit_exceeded" }),
		mk(4, func(e *ev) { e.asset, e.amount = "native", "7" }),
		mk(5, nil),
	} {
		addChained(t, pool, e, "gate.request")
	}
	// rows of other types never show, even with the same wallet and credential id
	addChained(t, pool, mk(3, nil), "withdrawal.requested")
	addChained(t, pool, mk(99, nil), "api.write")
	// an event the chainer has not taken yet, and a pending event of another type
	addPending(t, pool, mk(6, nil))
	other := mk(98, nil)
	if _, err := pool.Exec(context.Background(), `INSERT INTO outbox (id, topic, key, payload) VALUES (gen_random_uuid(), 'qv.audit', 'x', $1)`, other.payload("withdrawal.requested")); err != nil {
		t.Fatal(err)
	}

	all, w := g.sigs(t, "")
	if w.Code != 200 || ids(all) != "6,5,4,3,2,1" || all.Next != nil {
		t.Fatalf("%d %s ids=%s", w.Code, w.Body, ids(all))
	}
	s6, s5, s1 := all.Signatures[0], all.Signatures[1], all.Signatures[5]
	if s6.Chained || s6.AuditSeq != nil || s6.AuditHash != nil {
		t.Errorf("a pending event: %+v", s6)
	}
	if !s5.Chained || s5.AuditSeq == nil || s5.AuditHash == nil || len(*s5.AuditHash) != 32 || s5.SignatureID != uid(5) {
		t.Errorf("a chained one: %+v", s5)
	}
	if s5.KID == nil || *s5.KID != "k1" || s5.ShardID == nil || *s5.ShardID != "hot-1" || s5.Amount.Asset != chain+"/erc20:"+token1 || s5.Amount.Amount != "1500000" ||
		s5.Amount.Decimals == nil || *s5.Amount.Decimals != 6 || s5.Payee != payee1 || s5.Outcome != "signed" || s5.Code != nil {
		t.Errorf("fields: %+v", s5)
	}
	if s1.KID != nil || s1.ShardID != nil {
		t.Errorf("an old row has kid %v shard %v, want null", s1.KID, s1.ShardID)
	}
	if a4 := all.Signatures[2]; a4.Amount.Asset != chain+"/slip44:60" || a4.Amount.Decimals != nil {
		t.Errorf("native: %+v", a4.Amount)
	}
	if c := all.Signatures[3]; c.Code == nil || *c.Code != "limit_exceeded" || c.Outcome != "refused" {
		t.Errorf("refused: %+v", c)
	}
	var raw map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &raw)
	if first := raw["signatures"].([]any)[0].(map[string]any); first["tx"] != nil {
		t.Error("a tx field")
	} else if _, ok := first["asset"]; ok {
		t.Error("a bare asset field next to the money object")
	}

	// filters
	for q, want := range map[string]string{
		"?wallet_id=" + wallet2:  "2",
		"?kid=k1":                "6,5,4,3",
		"?outcome=refused":       "3",
		"?outcome=signed&kid=k2": "2",
		"?code=limit_exceeded":   "3",
		"?asset=" + url.QueryEscape(chain+"/slip44:60"):     "4",
		"?asset=" + url.QueryEscape(chain+"/erc20:"+token1): "6,5,3,2,1",
		"?payee=" + payee1:                 "6,5,4,3,2,1",
		"?amount_min=1500000":              "6,5,3,2,1",
		"?amount_max=100":                  "4",
		"?amount_min=8&amount_max=1499999": "",
		"?from=" + url.QueryEscape(t0.Add(3*time.Minute).Format(time.RFC3339)): "6,5,4,3",
		"?to=" + url.QueryEscape(t0.Add(3*time.Minute).Format(time.RFC3339)):   "2,1",
		"?limit=2": "6,5,4", // pending rows come first and do not count toward the limit
	} {
		p, w := g.sigs(t, q)
		if w.Code != 200 || ids(p) != want {
			t.Errorf("%s: %d ids=%q want %q (%s)", q, w.Code, ids(p), want, w.Body)
		}
	}
	// by id: chained, pending, other type, unknown
	for n, chained := range map[int]bool{5: true, 6: false} {
		w := g.get(g.h, "/console/v1/signatures/"+uid(n), g.consoleToken("v", viewer, nil))
		var s Signature
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &s) != nil || s.SignatureID != uid(n) || s.Chained != chained {
			t.Errorf("by id %d: %d %s", n, w.Code, w.Body)
		}
	}
	for _, id := range []string{uid(98), uid(99), uid(12345)} { // a pending withdrawal event, an api.write row, nothing
		wantError(t, g.get(g.h, "/console/v1/signatures/"+id, g.consoleToken("v", viewer, nil)), 404, CodeNotFound)
	}
	wantError(t, g.get(g.h, "/console/v1/signatures/not-a-uuid", g.consoleToken("v", viewer, nil)), 400, CodeInvalidRequest)
}

// Guard: an unknown filter, a malformed one or a repeated one is a 400 that names the field.
func TestSignatureFilterErrors(t *testing.T) {
	g, _ := sigRig(t)
	for q, field := range map[string]string{
		"?colour=red": "colour", "?wallet_id=x": "wallet_id", "?kid=a%20b": "kid", "?outcome=maybe": "outcome", "?code=A": "code", "?payee=0xABC": "payee",
		"?asset=ETH": "asset", "?amount_min=-1": "amount_min", "?amount_max=1.5": "amount_max", "?amount_min=01": "amount_min", "?from=yesterday": "from",
		"?to=2026-12-01": "to", "?limit=0": "limit", "?limit=201": "limit", "?cursor=zzz": "cursor", "?kid=a&kid=b": "kid", "?tx=0x1": "tx",
	} {
		_, w := g.sigs(t, q)
		e := wantError(t, w, 400, CodeInvalidRequest)
		if e.Field != field {
			t.Errorf("%s: field %q, want %q", q, e.Field, field)
		}
	}
	wantError(t, g.get(g.h, "/console/v1/signatures/"+uid(1)+"?x=1", g.consoleToken("v", viewer, nil)), 400, CodeInvalidRequest)
}

// Guard: no signature is dropped or repeated across pages. Pending 10, 9, 8, limit 2, and 8 is chained between the pages: every signature shows once.
func TestSignatureCursorIsStableAcrossInserts(t *testing.T) {
	g, pool := sigRig(t)
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	mk := func(n int) ev {
		return ev{n: n, wallet: wallet1, kid: "k1", outcome: "signed", amount: "1", asset: "native", payee: payee1, at: t0.Add(time.Duration(n) * time.Minute)}
	}
	for n := 1; n <= 7; n++ {
		addChained(t, pool, mk(n), "gate.request")
	}
	for n := 8; n <= 10; n++ {
		addPending(t, pool, mk(n))
	}
	p1, w := g.sigs(t, "?limit=2&kid=k1")
	if w.Code != 200 || ids(p1) != "10,9,8,7,6" || p1.Next == nil {
		t.Fatalf("page 1: %s %s", ids(p1), w.Body)
	}
	// while the client pages: 8 is chained, and a newer event arrives and is chained
	addChained(t, pool, mk(8), "gate.request")
	if _, err := pool.Exec(context.Background(), `UPDATE outbox SET chained_at = now() WHERE key = $1`, "gate:"+uid(8)); err != nil {
		t.Fatal(err)
	}
	addChained(t, pool, mk(11), "gate.request")
	seen := []string{ids(p1)}
	next := p1.Next
	for i := 0; next != nil && i < 10; i++ {
		p, w := g.sigs(t, "?limit=2&kid=k1&cursor="+url.QueryEscape(*next))
		if w.Code != 200 {
			t.Fatalf("page: %d %s", w.Code, w.Body)
		}
		seen = append(seen, ids(p))
		next = p.Next
	}
	if got := strings.Join(seen, ","); got != "10,9,8,7,6,5,4,3,2,1" {
		t.Fatalf("across the pages: %s, want every one of 10..1 once", got)
	}
	// a fresh read sees the newer one first, and 8 chained, in chain order
	all, _ := g.sigs(t, "?kid=k1")
	if ids(all) != "9,10,11,8,7,6,5,4,3,2,1" && ids(all) != "10,9,11,8,7,6,5,4,3,2,1" {
		// 10 and 9 are pending (newest first by outbox seq: 10, 9), then the chain by seq: 11, 8, 7...
		t.Fatalf("fresh read: %s", ids(all))
	}
}

// Guard: a row has the same time before and after it is chained, and from/to answer the same in both states.
func TestSignatureTimeIsTheEventsNotTheChainers(t *testing.T) {
	g, pool := sigRig(t)
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	e := ev{n: 1, wallet: wallet1, kid: "k1", outcome: "signed", amount: "1", asset: "native", payee: payee1, at: t0}
	addPending(t, pool, e)
	q := "?from=" + url.QueryEscape(t0.Add(-time.Minute).Format(time.RFC3339)) + "&to=" + url.QueryEscape(t0.Add(time.Minute).Format(time.RFC3339))
	before, _ := g.sigs(t, q)
	if ids(before) != "1" || !before.Signatures[0].At.Equal(t0) {
		t.Fatalf("pending: %+v", before.Signatures)
	}
	addChained(t, pool, e, "gate.request") // the chainer appends a day later by audit_log.at
	if _, err := pool.Exec(context.Background(), `UPDATE outbox SET chained_at = now()`); err != nil {
		t.Fatal(err)
	}
	after, _ := g.sigs(t, q)
	if ids(after) != "1" || !after.Signatures[0].At.Equal(t0) || !after.Signatures[0].Chained {
		t.Fatalf("chained: %+v", after.Signatures)
	}
	// a row without occurred_at (written before the chainer added it) falls back to audit_log.at
	if _, err := pool.Exec(context.Background(), `INSERT INTO audit_log (at, actor, type, payload, prev_hash, hash) VALUES ($1, 'system', 'gate.request', $2, '\x00', '\x02')`,
		t0.Add(time.Hour), `{"credential_id":"`+uid(2)+`","wallet_id":"`+wallet1+`","amount":"1","asset":"native","chain":"`+chain+`","outcome":"signed"}`); err != nil {
		t.Fatal(err)
	}
	w := g.get(g.h, "/console/v1/signatures/"+uid(2), g.consoleToken("v", viewer, nil))
	var s Signature
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &s) != nil || !s.At.Equal(t0.Add(time.Hour)) {
		t.Fatalf("no occurred_at: %d %s", w.Code, w.Body)
	}
}

// Guard: a cursor continues only the list it was made for.
func TestSignatureCursorIsBoundToTheFilters(t *testing.T) {
	g, pool := sigRig(t)
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for n := 1; n <= 3; n++ {
		addChained(t, pool, ev{n: n, wallet: wallet1, kid: "k1", outcome: "signed", amount: "1", asset: "native", payee: payee1, at: t0.Add(time.Duration(n) * time.Minute)}, "gate.request")
	}
	p, _ := g.sigs(t, "?limit=1&kid=k1")
	if p.Next == nil {
		t.Fatal("no next cursor")
	}
	for _, q := range []string{"?limit=1&kid=k2", "?limit=1", "?limit=1&kid=k1&outcome=signed"} {
		_, w := g.sigs(t, q+"&cursor="+url.QueryEscape(*p.Next))
		if e := wantError(t, w, 400, CodeInvalidRequest); e.Field != "cursor" {
			t.Errorf("%s: field %q", q, e.Field)
		}
	}
	if q, w := g.sigs(t, "?limit=1&kid=k1&cursor="+url.QueryEscape(*p.Next)); w.Code != 200 || ids(q) != "2" { // the limit may change
		t.Errorf("same filters: %d %s", w.Code, w.Body)
	}
}

// Guard: another event type's amount (here a pending one) never makes an amount filter fail; more than the cap of pending events sets pending_truncated.
func TestSignatureAmountCastAndPendingCap(t *testing.T) {
	g, pool := sigRig(t)
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	addChained(t, pool, ev{n: 1, wallet: wallet1, kid: "k1", outcome: "signed", amount: "5", asset: "native", payee: payee1, at: t0}, "gate.request")
	addChained(t, pool, ev{n: 2, wallet: wallet1, kid: "k1", outcome: "signed", amount: "not-a-number", asset: "native", payee: payee1, at: t0}, "gate.request")
	addChained(t, pool, ev{n: 3, wallet: wallet1, amount: "1.5e3"}, "withdrawal.requested")
	if _, err := pool.Exec(context.Background(), `INSERT INTO outbox (id, topic, key, payload) VALUES (gen_random_uuid(), 'qv.audit', 'x', '{"type":"withdrawal.requested","amount":"abc"}')`); err != nil {
		t.Fatal(err)
	}
	if p, w := g.sigs(t, "?amount_min=1&amount_max=9"); w.Code != 200 || ids(p) != "1" {
		t.Fatalf("amount filter: %d %s", w.Code, w.Body)
	}
	e := ev{n: 4, wallet: wallet1, kid: "k1", outcome: "signed", amount: "1", asset: "native", payee: payee1, at: t0}
	if _, err := pool.Exec(context.Background(), `INSERT INTO outbox (id, topic, key, payload, created_at) SELECT gen_random_uuid(), 'qv.audit', 'gate:'||i, $1::jsonb, now() FROM generate_series(1, 501) i`, e.payload("gate.request")); err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	_, w := g.sigs(t, "?limit=1")
	_ = json.Unmarshal(w.Body.Bytes(), &raw)
	if n := len(raw["signatures"].([]any)); w.Code != 200 || raw["pending_truncated"] != true || n != 501 {
		t.Fatalf("pending cap: %d, %d signatures, truncated %v", w.Code, n, raw["pending_truncated"])
	}
}

// Roles: every console role may read; a /v2 role may not.
func TestSignaturesRoles(t *testing.T) {
	g, _ := sigRig(t)
	for _, r := range []string{"console-viewer", "console-operator", "console-approver", "console-admin"} {
		if w := g.get(g.h, "/console/v1/signatures", g.consoleToken("u", []string{r}, nil)); w.Code != 200 {
			t.Errorf("%s: %d", r, w.Code)
		}
	}
	wantError(t, g.get(g.h, "/console/v1/signatures", g.consoleToken("u", []string{"operator"}, nil)), 403, CodeForbidden)
	wantError(t, g.get(g.h, "/console/v1/signatures", ""), 401, CodeUnauthorized)
}
