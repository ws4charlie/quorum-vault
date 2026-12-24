package console

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ws4charlie/quorum-vault/internal/auth"
	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
)

const tConsole = "https://console.example"

type crig struct {
	*rig
	svc *custody.Service
	now time.Time
}

// changeRig is the console over a real database, with the clock in the test's hand.
func changeRig(t *testing.T, production bool) *crig {
	t.Helper()
	pool := dbtest.New(t)
	is := authtest.New(tIss, tAud)
	base := is.Config()
	base.RejectAudiences = []string{Audience}
	cauth, err := NewAuthenticator(base, auth.Test)
	if err != nil {
		t.Fatal(err)
	}
	c := &crig{now: time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)}
	cfg := &custody.Config{Chain: "eth", Tiers: map[string][]custody.Tier{"USDC": {{Min: big.NewInt(0), Approvals: 1}, {Min: big.NewInt(1000), Approvals: 3}}}}
	c.svc = custody.New(pool, cfg, nil, nil)
	c.svc.Now = func() time.Time { return c.now }
	c.svc.ChangeCfg = custody.ChangeSettings{Org: tOrg, Production: production, TTL: time.Hour}
	a, err := New(Config{Org: tOrg, ApprovalOrigin: tApproval, Dev: !production, Origins: []string{tConsole, "http://localhost:5173"}, Limits: Limits{ReadsPerMin: 100000, WritesPerMin: 100000}},
		Deps{Authn: cauth, Pool: pool, Service: c.svc, ChainID: "eip155:31337", Now: func() time.Time { return c.now },
			Wallets: WalletsConfig{Assets: map[string]WalletAsset{"USDC": {Asset: "eip155:31337/erc20:0xabc", Decimals: 6}}}})
	if err != nil {
		t.Fatal(err)
	}
	c.rig = &rig{is: is, api: a, h: a.Handler()}
	return c
}

func (c *crig) post(path, token, key string, body any) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", path, bytes.NewReader(b))
	r.Header.Set("Authorization", "Bearer "+token)
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	return w
}

var operator = []string{"console-operator"}

func (c *crig) propose(t *testing.T, sub, key, note string) ApprovalItem {
	t.Helper()
	w := c.post("/console/v1/changes", c.consoleToken(sub, operator, nil), key, map[string]any{"kind": "noop", "payload": map[string]any{"note": note}})
	if w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var it ApprovalItem
	if err := json.Unmarshal(w.Body.Bytes(), &it); err != nil {
		t.Fatal(err)
	}
	return it
}

func TestCreateChange(t *testing.T) {
	c := changeRig(t, false)
	it := c.propose(t, "alice", "k1", "hello")
	if it.Kind != "noop" || it.RequestedBy != "alice" || it.Status != "pending" || it.ApprovalsRequired != 3 || len(it.Approvals) != 0 || it.ExpiresAt == nil || !it.ExpiresAt.Equal(c.now.Add(time.Hour)) {
		t.Errorf("item %+v", it)
	}
	if it.ApprovalURL != tApproval+"/#/changes/"+it.ID || !strings.Contains(it.Summary.Text, "hello") {
		t.Errorf("url/summary %+v", it)
	}
	tok := c.consoleToken("alice", operator, nil)
	body := map[string]any{"kind": "noop", "payload": map[string]any{"note": "hello"}}
	// the same key and body: the stored change, 200
	w := c.post("/console/v1/changes", tok, "k1", body)
	var again ApprovalItem
	_ = json.Unmarshal(w.Body.Bytes(), &again)
	if w.Code != 200 || again.ID != it.ID {
		t.Errorf("replay: %d %s", w.Code, w.Body)
	}
	// another body under the key: 409
	wantError(t, c.post("/console/v1/changes", tok, "k1", map[string]any{"kind": "noop", "payload": map[string]any{"note": "other"}}), 409, CodeIdempotencyConflict)
	// no key, bad bodies
	if b := wantError(t, c.post("/console/v1/changes", tok, "", body), 400, CodeInvalidRequest); b.Field != "Idempotency-Key" {
		t.Errorf("field %q", b.Field)
	}
	for name, bd := range map[string]struct {
		body  any
		field string
	}{
		"unknown kind": {map[string]any{"kind": "gate_setting", "payload": map[string]any{}}, "kind"},
		"bad payload":  {map[string]any{"kind": "noop", "payload": map[string]any{"note": 5}}, "payload"},
		"long note":    {map[string]any{"kind": "noop", "payload": map[string]any{"note": strings.Repeat("x", 257)}}, "payload"},
		"unknown key":  {map[string]any{"kind": "noop", "payload": map[string]any{"note": "x"}, "requested_by": "mallory"}, "body"},
		"no payload":   {map[string]any{"kind": "noop"}, "body"},
	} {
		if b := wantError(t, c.post("/console/v1/changes", tok, "kx-"+name, bd.body), 400, CodeInvalidRequest); b.Field != bd.field {
			t.Errorf("%s: field %q, want %q", name, b.Field, bd.field)
		}
	}
	// roles: viewers and approvers only read; a token of another org is refused
	for _, role := range []string{"console-viewer", "console-approver"} {
		wantError(t, c.post("/console/v1/changes", c.consoleToken("v", []string{role}, nil), "k2", body), 403, CodeForbidden)
	}
	wantError(t, c.post("/console/v1/changes", c.consoleToken("v", operator, func(s *authtest.Spec) { s.Claims["org"] = "other" }), "k3", body), 403, CodeOrgMismatch)
	// a /v2 token is not a console token
	wantError(t, c.post("/console/v1/changes", c.is.Token(authtest.Spec{Sub: "alice", Roles: []string{"requester"}}), "k4", body), 401, CodeUnauthorized)
}

// Guard: production has no noop kind: the create is refused and nothing is stored.
func TestCreateNoopRefusedInProduction(t *testing.T) {
	c := changeRig(t, true)
	w := c.post("/console/v1/changes", c.consoleToken("alice", operator, nil), "k", map[string]any{"kind": "noop", "payload": map[string]any{"note": "x"}})
	if b := wantError(t, w, 400, CodeInvalidRequest); b.Field != "kind" {
		t.Errorf("field %q", b.Field)
	}
	var n int
	if err := c.svc.Pool.QueryRow(context.Background(), `SELECT count(*) FROM change_requests`).Scan(&n); err != nil || n != 0 {
		t.Errorf("rows %d %v", n, err)
	}
}

// VW1-fix1 P1: a btc_writeoff is proposed only by POST /v2/btc/writeoffs, which builds its payload from the record. The generic route refuses the kind
// even with a payload that parses (each field valid), as a console admin, and stores nothing.
func TestCreateBTCWriteoffRefusedOnTheGenericRoute(t *testing.T) {
	c := changeRig(t, true)
	payload := map[string]any{"chain": "btc", "record": "bcd-x", "outpoint": strings.Repeat("ab", 32) + ":0", "value_sats": "1000", "asset": "BTC",
		"partition": "p1", "holding": "hot", "account": "hot:p1", "reason": "r", "incident": "i", "requested_by": "someone-else"}
	if _, err := change.ParseBTCWriteoff(mustJSON(t, payload)); err != nil {
		t.Fatalf("the payload must parse, so the refusal is the route's: %v", err)
	}
	for _, role := range [][]string{operator, {"console-admin"}} {
		w := c.post("/console/v1/changes", c.consoleToken("alice", role, nil), "k-"+role[0], map[string]any{"kind": change.KindBTCWriteoff, "payload": payload})
		if b := wantError(t, w, 400, CodeInvalidRequest); b.Field != "kind" {
			t.Errorf("%v: field %q", role, b.Field)
		}
	}
	var n int
	if err := c.svc.Pool.QueryRow(context.Background(), `SELECT count(*) FROM change_requests`).Scan(&n); err != nil || n != 0 {
		t.Errorf("rows %d %v", n, err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Guard: the return URL's origin must equal a console origin. Every trick is a 400 on `return`, on create and on both approvals GETs (before anything is stored or read).
func TestReturnURLIsExactOriginOnEveryRoute(t *testing.T) {
	c := changeRig(t, false)
	good := c.propose(t, "alice", "k1", "x")
	tok := c.consoleToken("alice", operator, nil)
	body := map[string]any{"kind": "noop", "payload": map[string]any{"note": "y"}}
	for _, ret := range []string{
		"https://console.example.com.evil/x", "https://console.example.evil/", "https://console.example@evil.example/", "https://evil.example@console.example/",
		"https://console.example:8443/", "http://console.example/", "https://console.example/#frag", "//console.example/", "javascript:alert(1)", "https://other.example/",
		"http://localhost:5174/", "https://console.example\\@evil.example/", "https://console.example/ x",
	} {
		esc := "?return=" + url.QueryEscape(ret)
		if b := wantError(t, c.post("/console/v1/changes"+esc, tok, "kr", body), 400, CodeInvalidRequest); b.Field != "return" {
			t.Errorf("create %q: field %q", ret, b.Field)
		}
		if b := wantError(t, c.get(c.h, "/console/v1/approvals"+esc, tok), 400, CodeInvalidRequest); b.Field != "return" {
			t.Errorf("list %q: field %q", ret, b.Field)
		}
		if b := wantError(t, c.get(c.h, "/console/v1/approvals/noop/"+good.ID+esc, tok), 400, CodeInvalidRequest); b.Field != "return" {
			t.Errorf("get %q: field %q", ret, b.Field)
		}
	}
	var n int
	if err := c.svc.Pool.QueryRow(context.Background(), `SELECT count(*) FROM change_requests`).Scan(&n); err != nil || n != 1 {
		t.Errorf("a refused return stored a change: %d rows %v", n, err)
	}
	// the good ones, and the shape of the link
	for _, ret := range []string{"https://console.example/approvals?x=1", "http://localhost:5173/cb"} {
		w := c.get(c.h, "/console/v1/approvals/noop/"+good.ID+"?return="+url.QueryEscape(ret), tok)
		var it ApprovalItem
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &it) != nil || it.ApprovalURL != tApproval+"/#/changes/"+good.ID+"?return="+url.QueryEscape(ret) {
			t.Errorf("%q: %d %s", ret, w.Code, w.Body)
		}
	}
	// production: http on loopback is refused even when it is in the list (the list is set directly here; ParseOrigins refuses it at start)
	p := changeRig(t, true)
	p.api.cfg.Origins = append(p.api.cfg.Origins, "http://localhost:5173")
	if b := wantError(t, p.get(p.h, "/console/v1/approvals?return="+url.QueryEscape("http://localhost:5173/cb"), p.consoleToken("a", viewer, nil)), 400, CodeInvalidRequest); b.Field != "return" {
		t.Errorf("production http: %q", b.Field)
	}
}

func (c *crig) addWithdrawal(t *testing.T, id, status string, amount int64, notAfter int64, approvals string, createdAt time.Time) {
	t.Helper()
	ctx := context.Background()
	for _, q := range []string{
		`INSERT INTO assets (chain, symbol, decimals) VALUES ('eth', 'USDC', 6) ON CONFLICT DO NOTHING`,
		`INSERT INTO partitions (id, entity, chain, asset, tier, pool, shard) VALUES ('p1', 'e', 'eth', 'USDC', 'hot', 'omnibus', 0) ON CONFLICT DO NOTHING`,
		`INSERT INTO customers (id, entity) VALUES ('c1', 'e') ON CONFLICT DO NOTHING`,
	} {
		if _, err := c.svc.Pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.svc.Pool.Exec(ctx, `INSERT INTO withdrawals (id, customer_id, chain, asset, to_address, amount, partition_id, status, requested_by, not_after, approvals, created_at)
		VALUES ($1, 'c1', 'eth', 'USDC', '0x52908400098527886E0F7030069857D2E4169EE7', $2, 'p1', $3, 'req-1', $4, $5::jsonb, $6)`, id, amount, status, notAfter, approvals, createdAt); err != nil {
		t.Fatal(err)
	}
}

func (c *crig) list(t *testing.T, query string) (items []ApprovalItem, next *string) {
	t.Helper()
	w := c.get(c.h, "/console/v1/approvals"+query, c.consoleToken("v", viewer, nil))
	if w.Code != 200 {
		t.Fatalf("list %s: %d %s", query, w.Code, w.Body)
	}
	var out struct {
		Approvals  []ApprovalItem `json:"approvals"`
		NextCursor *string        `json:"next_cursor"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Approvals, out.NextCursor
}

func TestApprovalsQueueMergesWithdrawalsAndChanges(t *testing.T) {
	c := changeRig(t, false)
	future := c.now.Add(time.Hour).Unix()
	c.addWithdrawal(t, "w-pending", "requested", 1500000, future, `[]`, c.now)
	c.addWithdrawal(t, "w-late", "requested", 5, c.now.Add(-time.Minute).Unix(), `[]`, c.now.Add(-time.Hour))
	c.addWithdrawal(t, "w-done", "approved", 5, future, `[{"actor":"bob","signature":"AA=="}]`, c.now.Add(-2*time.Hour))
	c.addWithdrawal(t, "w-signing", "signing", 5, future, `[]`, c.now) // left the queue
	ch := c.propose(t, "alice", "k1", "queued")

	all, next := c.list(t, "")
	if next != nil || len(all) != 4 {
		t.Fatalf("%d items, next %v", len(all), next)
	}
	byID := map[string]ApprovalItem{}
	for _, it := range all {
		byID[it.ID] = it
	}
	w := byID["w-pending"]
	if w.Kind != "withdrawal" || w.Status != "pending" || w.ApprovalsRequired != 3 || w.RequestedBy != "req-1" || w.ExpiresAt == nil || w.ExpiresAt.Unix() != future ||
		w.Summary.Amount == nil || w.Summary.Amount.Amount != "1500000" || *w.Summary.Amount.Decimals != 6 || w.Summary.Amount.Asset != "eip155:31337/erc20:0xabc" ||
		!strings.Contains(w.Summary.Text, "1.5 USDC") || w.ApprovalURL != tApproval+"/#/withdrawals/w-pending" {
		t.Errorf("withdrawal item %+v", w)
	}
	if byID["w-late"].Status != "expired" || byID["w-done"].Status != "approved" || len(byID["w-done"].Approvals) != 1 || byID["w-done"].Approvals[0].Scheme != "ed25519" {
		t.Errorf("statuses: late %+v done %+v", byID["w-late"], byID["w-done"])
	}
	if _, ok := byID["w-signing"]; ok {
		t.Error("a withdrawal that is being signed is still in the queue")
	}
	if got := byID[ch.ID]; got.Kind != "noop" || got.Status != "pending" {
		t.Errorf("change item %+v", got)
	}
	// newest first
	for i := 1; i < len(all); i++ {
		if all[i].RequestedAt.After(all[i-1].RequestedAt) {
			t.Errorf("order: %v before %v", all[i-1].RequestedAt, all[i].RequestedAt)
		}
	}
	// filters
	if got, _ := c.list(t, "?status=expired"); len(got) != 1 || got[0].ID != "w-late" {
		t.Errorf("status=expired: %+v", got)
	}
	if got, _ := c.list(t, "?kind=noop"); len(got) != 1 || got[0].ID != ch.ID {
		t.Errorf("kind=noop: %+v", got)
	}
	if got, _ := c.list(t, "?kind=withdrawal&status=pending"); len(got) != 1 || got[0].ID != "w-pending" {
		t.Errorf("kind=withdrawal&status=pending: %+v", got)
	}
	if got, _ := c.list(t, "?requested_by=alice"); len(got) != 1 || got[0].ID != ch.ID {
		t.Errorf("requested_by=alice: %+v", got)
	}
	// bad filters
	tok := c.consoleToken("v", viewer, nil)
	for _, q := range []string{"?status=open", "?kind=Bad-Kind", "?requested_by=", "?nope=1", "?limit=0", "?cursor=zzz", "?status=a&status=b"} {
		if w := c.get(c.h, "/console/v1/approvals"+q, tok); w.Code != 400 {
			t.Errorf("%s: %d", q, w.Code)
		}
	}
	// one item, by kind and id; the id must belong to the kind
	if w := c.get(c.h, "/console/v1/approvals/noop/"+ch.ID, tok); w.Code != 200 {
		t.Errorf("get change: %d %s", w.Code, w.Body)
	}
	for _, p := range []string{"/withdrawal/w-pending", "/withdrawal/" + ch.ID, "/noop/w-pending", "/noop/nope", "/withdrawal/w-signing"} {
		if p == "/withdrawal/w-pending" {
			if w := c.get(c.h, "/console/v1/approvals"+p, tok); w.Code != 200 {
				t.Errorf("%s: %d", p, w.Code)
			}
			continue
		}
		wantError(t, c.get(c.h, "/console/v1/approvals"+p, tok), 404, CodeNotFound)
	}
}

// Guard: a pending change is never shown pending after its expiry, in the list, the filter and the single get, with nothing sweeping the row.
func TestExpiredChangeIsNeverShownPending(t *testing.T) {
	c := changeRig(t, false)
	ch := c.propose(t, "alice", "k1", "x")
	c.now = c.now.Add(time.Hour) // exactly at expires_at
	tok := c.consoleToken("v", viewer, nil)
	if got, _ := c.list(t, "?status=pending"); len(got) != 0 {
		t.Errorf("pending list: %+v", got)
	}
	got, _ := c.list(t, "?status=expired")
	if len(got) != 1 || got[0].ID != ch.ID {
		t.Fatalf("expired list: %+v", got)
	}
	var it ApprovalItem
	w := c.get(c.h, "/console/v1/approvals/noop/"+ch.ID, tok)
	if json.Unmarshal(w.Body.Bytes(), &it) != nil || it.Status != "expired" {
		t.Errorf("get: %s", w.Body)
	}
	// the stored row is still pending: the status is derived
	var st string
	if err := c.svc.Pool.QueryRow(context.Background(), `SELECT status FROM change_requests WHERE id=$1`, ch.ID).Scan(&st); err != nil || st != "pending" {
		t.Errorf("stored %q %v", st, err)
	}
	// and an approved one stays approved after the expiry
	c.now = c.now.Add(-time.Hour)
	ch2 := c.propose(t, "alice", "k2", "y")
	for _, who := range []string{"b1", "b2", "b3"} {
		if _, err := c.svc.AddChangeApproval(context.Background(), ch2.ID, custody.ChangeApproval{Actor: who, Signature: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	c.now = c.now.Add(3 * time.Hour)
	if w := c.get(c.h, "/console/v1/approvals/noop/"+ch2.ID, tok); !strings.Contains(w.Body.String(), `"status":"approved"`) || !strings.Contains(w.Body.String(), `"scheme":"ed25519"`) || strings.Contains(w.Body.String(), "signature") {
		t.Errorf("approved item: %s", w.Body)
	}
}

// The pages tile the queue exactly even when everything has the same requested_at (the tie-break is kind, then id), and a cursor is bound to its filters.
func TestApprovalsCursorIsStableAcrossBothSources(t *testing.T) {
	c := changeRig(t, false)
	future := c.now.Add(time.Hour).Unix()
	for _, id := range []string{"w-1", "w-2", "w-3"} {
		c.addWithdrawal(t, id, "requested", 5, future, `[]`, c.now)
	}
	var want []string
	for i := 0; i < 4; i++ {
		want = append(want, c.propose(t, "alice", "k"+string(rune('a'+i)), "n").ID)
	}
	want = append(want, "w-1", "w-2", "w-3")
	var got []string
	q := "?limit=2"
	pages := 0
	for {
		items, next := c.list(t, q)
		for _, it := range items {
			got = append(got, it.ID)
		}
		pages++
		if next == nil {
			break
		}
		q = "?limit=2&cursor=" + url.QueryEscape(*next)
		if pages > 10 {
			t.Fatal("paging does not end")
		}
	}
	seen := map[string]bool{}
	for _, id := range got {
		if seen[id] {
			t.Errorf("%s repeated", id)
		}
		seen[id] = true
	}
	if len(got) != len(want) || pages != 4 {
		t.Fatalf("got %d items in %d pages, want %d in 4: %v", len(got), pages, len(want), got)
	}
	for _, id := range want {
		if !seen[id] {
			t.Errorf("%s missing", id)
		}
	}
	// a row that arrives while paging (newer) does not shift the next page
	_, next := c.list(t, "?limit=2")
	c.now = c.now.Add(time.Minute)
	c.propose(t, "alice", "knew", "late arrival")
	rest, _ := c.list(t, "?limit=50&cursor="+url.QueryEscape(*next))
	if len(rest) != 5 {
		t.Errorf("after a new arrival the rest is %d items, want 5", len(rest))
	}
	// the cursor is for its own filters
	w := c.get(c.h, "/console/v1/approvals?kind=noop&cursor="+url.QueryEscape(*next), c.consoleToken("v", viewer, nil))
	if b := wantError(t, w, 400, CodeInvalidRequest); b.Field != "cursor" {
		t.Errorf("field %q", b.Field)
	}
}

// There is no approve route on /console/v1: any method on any approvals path other than the three is not found or not allowed.
func TestNoApproveRouteOnTheConsole(t *testing.T) {
	c := changeRig(t, false)
	ch := c.propose(t, "alice", "k1", "x")
	tok := c.consoleToken("alice", []string{"console-admin", "console-approver", "console-operator"}, nil)
	for _, p := range []string{"/console/v1/changes/" + ch.ID + "/approvals", "/console/v1/approvals/noop/" + ch.ID + "/approve", "/console/v1/approvals/noop/" + ch.ID + "/approvals", "/console/v1/changes/" + ch.ID} {
		for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
			r := httptest.NewRequest(m, p, strings.NewReader(`{}`))
			r.Header.Set("Authorization", "Bearer "+tok)
			w := httptest.NewRecorder()
			c.h.ServeHTTP(w, r)
			if w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s: %d", m, p, w.Code)
			}
		}
	}
	for route := range consoleRules {
		if strings.Contains(route, "approve") || (strings.HasPrefix(route, "POST") && strings.Contains(route, "approvals")) {
			t.Errorf("an approve route in the console's table: %s", route)
		}
	}
}

func TestApprovalOriginIsRequired(t *testing.T) {
	is := authtest.New(tIss, tAud)
	cauth, _ := NewAuthenticator(is.Config(), auth.Test)
	for _, o := range []string{"", "https://approve.example/path", "https://approve.example/", "approve.example", "http://approve.example", "https://*.example"} {
		if _, err := New(Config{Org: tOrg, ApprovalOrigin: o, Limits: DefaultLimits}, Deps{Authn: cauth, Pool: deadPool(t)}); err == nil {
			t.Errorf("%q accepted", o)
		}
	}
	if _, err := New(Config{Org: tOrg, ApprovalOrigin: "http://localhost:8090", Dev: true, Limits: DefaultLimits}, Deps{Authn: cauth, Pool: deadPool(t)}); err != nil {
		t.Errorf("dev loopback: %v", err)
	}
	if _, err := New(Config{Org: tOrg, ApprovalOrigin: "http://localhost:8090", Limits: DefaultLimits}, Deps{Authn: cauth, Pool: deadPool(t)}); err == nil {
		t.Error("http accepted in production")
	}
}

// V9.1: the requester withdraws a pending change; nobody else can; a settled change cannot be withdrawn again; the item shows it settled (the item's four statuses fold cancelled into rejected, as before).
func TestCancelChange(t *testing.T) {
	c := changeRig(t, false)
	it := c.propose(t, "alice", "kc1", "withdraw me")
	path := "/console/v1/changes/" + it.ID + "/cancel"
	// another operator: 403, the change is still pending
	wantError(t, c.post(path, c.consoleToken("mallory", operator, nil), "", nil), 403, CodeForbidden)
	if got, _ := c.svc.GetChange(context.Background(), it.ID); got.Status != custody.ChangePending {
		t.Fatalf("change %s after a refused cancel", got.Status)
	}
	// a viewer: the route's roles refuse it
	wantError(t, c.post(path, c.consoleToken("alice", []string{"console-viewer"}, nil), "", nil), 403, CodeForbidden)
	// the requester: 200, cancelled
	w := c.post(path, c.consoleToken("alice", operator, nil), "", nil)
	var got ApprovalItem
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if w.Code != 200 || got.ID != it.ID || got.Status != StatusRejected {
		t.Fatalf("cancel: %d %s", w.Code, w.Body)
	}
	// the core now refuses an approval
	if _, err := c.svc.AddChangeApproval(context.Background(), it.ID, custody.ChangeApproval{Actor: "bob", Signature: make([]byte, 64)}); !errors.Is(err, custody.ErrChangeNotPending) {
		t.Errorf("approval after the cancel: %v", err)
	}
	// again: not pending; an unknown id: 404
	wantError(t, c.post(path, c.consoleToken("alice", operator, nil), "", nil), 409, "change_not_pending")
	wantError(t, c.post("/console/v1/changes/"+uuid.NewString()+"/cancel", c.consoleToken("alice", operator, nil), "", nil), 404, CodeNotFound)
}

// V9.1 fix1: an approved change cannot be withdrawn (409 change_approved); an admin who is not the requester cannot withdraw another person's change (403).
func TestCancelChangeRefusals(t *testing.T) {
	c := changeRig(t, false)
	ctx := context.Background()
	it := c.propose(t, "alice", "kc2", "approved one")
	path := "/console/v1/changes/" + it.ID + "/cancel"
	wantError(t, c.post(path, c.consoleToken("root", []string{"console-admin"}, nil), "", nil), 403, CodeForbidden)
	if got, _ := c.svc.GetChange(ctx, it.ID); got.Status != custody.ChangePending {
		t.Fatalf("an admin's cancel changed the change to %s", got.Status)
	}
	for _, a := range []string{"bob", "carol", "dave"} { // the console rig's noop change needs three approvers
		if _, err := c.svc.AddChangeApproval(ctx, it.ID, custody.ChangeApproval{Actor: a, Signature: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := c.svc.GetChange(ctx, it.ID); got.Status != custody.ChangeApproved {
		t.Fatalf("setup: change is %s", got.Status)
	}
	wantError(t, c.post(path, c.consoleToken("alice", operator, nil), "", nil), 409, "change_approved")
}
