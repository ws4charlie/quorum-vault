package custody

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
	"github.com/ws4charlie/quorum-vault/internal/change"
)

func changeSvc(t *testing.T, production bool) *Service {
	t.Helper()
	s, _ := newSvc(t)
	s.ChangeCfg = ChangeSettings{Org: "org-1", Production: production, TTL: time.Hour}
	return s
}

func mkChange(t *testing.T, s *Service, by, key string) Change {
	t.Helper()
	c, _, err := s.CreateChange(context.Background(), ChangeRequest{Kind: "noop", Payload: []byte(`{"note":"n"}`), RequestedBy: by, IdempotencyKey: key})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func edBody(actor string) map[string]any {
	return map[string]any{"actor": actor, "signature": strings.Repeat("00", 64)}
}

func TestCreateChangeStoresTheSignedBytes(t *testing.T) {
	ctx := context.Background()
	s := changeSvc(t, false)
	c, created, err := s.CreateChange(ctx, ChangeRequest{Kind: "noop", Payload: []byte(`{ "note" : "hi" }`), RequestedBy: "alice", IdempotencyKey: "k1"})
	if err != nil || !created {
		t.Fatalf("%v created=%v", err, created)
	}
	f, err := change.Parse(c.Canonical)
	if err != nil {
		t.Fatal(err)
	}
	if f.ID != c.ID || f.Org != "org-1" || f.Kind != "noop" || f.RequestedBy != "alice" || string(f.Payload) != `{"note":"hi"}` || !f.CreatedAt.Equal(c.CreatedAt) || !f.ExpiresAt.Equal(c.ExpiresAt) {
		t.Errorf("the canonical bytes say %+v, the row %+v", f, c)
	}
	if c.ExpiresAt.Sub(c.CreatedAt) != time.Hour || c.Hash != change.Hash(c.Canonical) || c.Status != ChangePending {
		t.Errorf("row %+v", c)
	}
	var n int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='change.requested' AND payload->>'actor'='alice' AND payload->>'change'=$1`, c.ID).Scan(&n); err != nil || n != 1 {
		t.Errorf("audit rows %d %v", n, err)
	}
}

func TestCreateChangeIdempotency(t *testing.T) {
	ctx := context.Background()
	s := changeSvc(t, false)
	a := mkChange(t, s, "alice", "k")
	b, created, err := s.CreateChange(ctx, ChangeRequest{Kind: "noop", Payload: []byte(`{"note":"n"}`), RequestedBy: "alice", IdempotencyKey: "k"})
	if err != nil || created || b.ID != a.ID || b.Hash != a.Hash {
		t.Errorf("same key and body: %v created=%v same=%v", err, created, b.ID == a.ID)
	}
	if _, _, err := s.CreateChange(ctx, ChangeRequest{Kind: "noop", Payload: []byte(`{"note":"other"}`), RequestedBy: "alice", IdempotencyKey: "k"}); !errors.Is(err, ErrIdempotencyConflict) {
		t.Errorf("other body, same key: %v", err)
	}
	// the key is per requester
	if o := mkChange(t, s, "bob", "k"); o.ID == a.ID {
		t.Error("two requesters share a key")
	}
	var n int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'='change.requested'`).Scan(&n); err != nil || n != 2 {
		t.Errorf("a repeat wrote another audit event: %d %v", n, err)
	}
	for name, r := range map[string]ChangeRequest{
		"no key":      {Kind: "noop", Payload: []byte(`{"note":"n"}`), RequestedBy: "alice"},
		"bad kind":    {Kind: "x", Payload: []byte(`{}`), RequestedBy: "alice", IdempotencyKey: "z"},
		"bad payload": {Kind: "noop", Payload: []byte(`{"note":1}`), RequestedBy: "alice", IdempotencyKey: "z"},
	} {
		var ic *InvalidChange
		if _, _, err := s.CreateChange(ctx, r); !errors.As(err, &ic) || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Guard: production has no noop kind, so it cannot be created there.
func TestNoopRefusedInProduction(t *testing.T) {
	s := changeSvc(t, true)
	_, _, err := s.CreateChange(context.Background(), ChangeRequest{Kind: "noop", Payload: []byte(`{"note":"n"}`), RequestedBy: "alice", IdempotencyKey: "k"})
	var ic *InvalidChange
	if !errors.As(err, &ic) || ic.Field != "kind" {
		t.Fatalf("production accepted a noop: %v", err)
	}
	var n int
	if err := s.Pool.QueryRow(context.Background(), `SELECT count(*) FROM change_requests`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows %d %v", n, err)
	}
}

func TestChangeApprovalQuorumAndDuplicates(t *testing.T) {
	ctx := context.Background()
	s := changeSvc(t, false)
	if got := s.ChangeApprovalsRequired(); got < 1 {
		t.Fatalf("quorum %d", got)
	}
	need := s.ChangeApprovalsRequired()
	c := mkChange(t, s, "alice", "k")
	sig := func(actor string) ChangeApproval { return ChangeApproval{Actor: actor, Signature: make([]byte, 64)} }
	for i := 1; i <= need; i++ {
		who := string(rune('a'+i)) + "-approver"
		got, err := s.AddChangeApproval(ctx, c.ID, sig(who))
		if err != nil {
			t.Fatalf("approval %d: %v", i, err)
		}
		if again, err := s.AddChangeApproval(ctx, c.ID, sig(who)); err != nil || len(again.Approvals) != i {
			t.Fatalf("a repeat by %s counted: %d, %v", who, len(again.Approvals), err)
		}
		want := ChangePending
		if i == need {
			want = ChangeApproved
		}
		if got.Status != want || len(got.Approvals) != i {
			t.Fatalf("after %d: %s with %d approvals, want %s", i, got.Status, len(got.Approvals), want)
		}
	}
	// a later approver is refused: the change is settled
	if _, err := s.AddChangeApproval(ctx, c.ID, sig("late-approver")); !errors.Is(err, ErrChangeNotPending) {
		t.Errorf("approving an approved change: %v", err)
	}
	var n int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'change'=$1 AND payload->>'type'='change.approved'`, c.ID).Scan(&n); err != nil || n != 1 {
		t.Errorf("change.approved events %d %v", n, err)
	}
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'change'=$1 AND payload->>'type'='change.approval'`, c.ID).Scan(&n); err != nil || n != need {
		t.Errorf("change.approval events %d (want %d) %v", n, need, err)
	}
}

// Guard: the requester cannot approve their own change, by signature or by assertion, and nothing is recorded.
func TestSelfApprovalOfAChangeIsRefusedOnTheCore(t *testing.T) {
	ctx := context.Background()
	s := changeSvc(t, false)
	is, h := apiWith(t, s, false)
	c := mkChange(t, s, "alice", "k")
	path := "/v2/changes/" + c.ID + "/approvals"
	w := do(h, "POST", path, tok(is, authtest.Spec{Sub: "alice", Roles: []string{"approver"}}), edBody("alice"))
	var body map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if w.Code != 403 || body["error"] != "self_approval" {
		t.Fatalf("self-approval: %d %s", w.Code, w.Body)
	}
	if _, err := s.AddChangeApproval(ctx, c.ID, ChangeApproval{Actor: "alice", Signature: make([]byte, 64)}); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("service: %v", err)
	}
	got, _ := s.GetChange(ctx, c.ID)
	if len(got.Approvals) != 0 {
		t.Fatalf("a refused approval was stored: %+v", got.Approvals)
	}
	if w := do(h, "POST", path, tok(is, authtest.Spec{Sub: "bob", Roles: []string{"approver"}}), edBody("bob")); w.Code != 200 {
		t.Fatalf("another approver: %d %s", w.Code, w.Body)
	}
}

func TestChangeExpiry(t *testing.T) {
	ctx := context.Background()
	s := changeSvc(t, false)
	now := time.Now()
	s.Now = func() time.Time { return now }
	c := mkChange(t, s, "alice", "k")
	if c.EffectiveStatus(now) != ChangePending || c.EffectiveStatus(c.ExpiresAt) != ChangeExpired || c.EffectiveStatus(c.ExpiresAt.Add(-time.Second)) != ChangePending {
		t.Fatalf("effective status around the expiry")
	}
	now = c.ExpiresAt.Add(time.Second)
	if _, err := s.AddChangeApproval(ctx, c.ID, ChangeApproval{Actor: "bob", Signature: make([]byte, 64)}); !errors.Is(err, ErrChangeExpired) {
		t.Fatalf("approving an expired change: %v", err)
	}
	got, _ := s.GetChange(ctx, c.ID)
	if got.Status != ChangeExpired || len(got.Approvals) != 0 {
		t.Fatalf("after the late approval: %s %d", got.Status, len(got.Approvals))
	}
	var n int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'change'=$1 AND payload->>'type'='change.expired'`, c.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("change.expired events %d %v", n, err)
	}
	if _, err := s.AddChangeApproval(ctx, c.ID, ChangeApproval{Actor: "carol", Signature: make([]byte, 64)}); !errors.Is(err, ErrChangeExpired) {
		t.Fatalf("a second late approval: %v", err)
	}
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'change'=$1 AND payload->>'type'='change.expired'`, c.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("change.expired written again: %d %v", n, err)
	}
	if _, err := s.RejectChange(ctx, c.ID, "bob", "x"); !errors.Is(err, ErrChangeExpired) {
		t.Fatalf("rejecting an expired change: %v", err)
	}
}

func TestRejectChange(t *testing.T) {
	ctx := context.Background()
	s := changeSvc(t, false)
	c := mkChange(t, s, "alice", "k")
	got, err := s.RejectChange(ctx, c.ID, "bob", "not now")
	if err != nil || got.Status != ChangeRejected {
		t.Fatalf("%v %+v", err, got)
	}
	if _, err := s.AddChangeApproval(ctx, c.ID, ChangeApproval{Actor: "carol", Signature: make([]byte, 64)}); !errors.Is(err, ErrChangeNotPending) {
		t.Errorf("approving a rejected change: %v", err)
	}
	if _, err := s.RejectChange(ctx, c.ID, "bob", "again"); !errors.Is(err, ErrChangeNotPending) {
		t.Errorf("rejecting twice: %v", err)
	}
	var n int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'change'=$1 AND payload->>'type'='change.rejected' AND payload->>'actor'='bob'`, c.ID).Scan(&n); err != nil || n != 1 {
		t.Errorf("change.rejected events %d %v", n, err)
	}
	if _, err := s.GetChange(ctx, "not-a-uuid"); !errors.Is(err, ErrNotFound) {
		t.Errorf("bad id: %v", err)
	}
}

func TestChangeIntentRoute(t *testing.T) {
	s := changeSvc(t, false)
	is, h := apiWith(t, s, false)
	c := mkChange(t, s, "alice", "k")
	w := do(h, "GET", "/v2/changes/"+c.ID+"/intent", tok(is, authtest.Spec{Sub: "bob", Roles: []string{"approver"}}), nil)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var got struct {
		Canonical string `json:"canonical"`
		Hash      string `json:"hash"`
		Summary   struct {
			Text string `json:"text"`
		} `json:"summary"`
		Status            string `json:"status"`
		ApprovalsRequired int    `json:"approvals_required"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(got.Canonical)
	if err != nil || string(raw) != string(c.Canonical) {
		t.Fatalf("canonical %v", err)
	}
	if h := change.Hash(raw); got.Hash != hex.EncodeToString(h[:]) || got.Status != "pending" || got.ApprovalsRequired < 1 || !strings.Contains(got.Summary.Text, "n") {
		t.Errorf("%+v", got)
	}
	if w := do(h, "GET", "/v2/changes/"+c.ID+"/intent", tok(is, authtest.Spec{Sub: "bob", Roles: []string{"gate"}}), nil); w.Code == 200 {
		t.Errorf("the gate role read an intent")
	}
	if w := do(h, "GET", "/v2/changes/00000000-0000-4000-8000-000000000000/intent", tok(is, authtest.Spec{Sub: "bob", Roles: []string{"approver"}}), nil); w.Code != 404 {
		t.Errorf("unknown change: %d", w.Code)
	}
}

// The page may call the three routes of a change from its origin, and no other change route.
func TestChangeRoutesAreInTheApprovalCORSList(t *testing.T) {
	resetCORS(t, "https://approve.example.com")
	h := approvalCORS(testHandler())
	for _, c := range []struct{ method, path string }{
		{"GET", "/v2/changes/c1/intent"}, {"POST", "/v2/changes/c1/approvals"}, {"POST", "/v2/changes/c1/rejections"},
	} {
		w := serve(h, "OPTIONS", c.path, map[string]string{"Origin": "https://approve.example.com", "Access-Control-Request-Method": c.method})
		if w.Code != 204 || w.Header().Get("Access-Control-Allow-Origin") != "https://approve.example.com" {
			t.Errorf("%s %s: %d %v", c.method, c.path, w.Code, w.Header())
		}
	}
	for _, p := range []string{"/v2/changes/c1", "/v2/changes", "/v2/changes/c1/intent/x"} {
		if w := serve(h, "OPTIONS", p, map[string]string{"Origin": "https://approve.example.com", "Access-Control-Request-Method": "GET"}); w.Code == 204 {
			t.Errorf("%s: preflight answered", p)
		}
	}
}

func testHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })
}

// An approver may replace their own approval while the change is pending: still one entry per approver, same place, with an audit event. After quorum a repeat changes nothing.
func TestApproverCanReplaceTheirOwnApprovalWhilePending(t *testing.T) {
	ctx := context.Background()
	s := changeSvc(t, false)
	c := mkChange(t, s, "alice", "k")
	first := ChangeApproval{Actor: "bob", Signature: make([]byte, 64)}
	if _, err := s.AddChangeApproval(ctx, c.ID, first); err != nil {
		t.Fatal(err)
	}
	second := ChangeApproval{Actor: "bob", Signature: append([]byte{1}, make([]byte, 63)...)}
	got, err := s.AddChangeApproval(ctx, c.ID, second)
	if err != nil || len(got.Approvals) != 1 || got.Approvals[0].Signature[0] != 1 || got.Status != ChangePending {
		t.Fatalf("replace: %v %+v", err, got)
	}
	var n int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'change'=$1 AND payload->>'type'='change.approval_replaced' AND payload->>'actor'='bob'`, c.ID).Scan(&n); err != nil || n != 1 {
		t.Errorf("approval_replaced events %d %v", n, err)
	}
	for i := 0; len(got.Approvals) < s.ChangeApprovalsRequired(); i++ {
		if got, err = s.AddChangeApproval(ctx, c.ID, ChangeApproval{Actor: "p" + string(rune('a'+i)), Signature: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if got.Status != ChangeApproved {
		t.Fatalf("status %s", got.Status)
	}
	after, err := s.AddChangeApproval(ctx, c.ID, first)
	if err != nil || after.Approvals[0].Signature[0] != 1 {
		t.Errorf("a repeat after quorum changed the entry: %v", err)
	}
}

func TestRejectReasonIsLimitedAndAudited(t *testing.T) {
	ctx := context.Background()
	s := changeSvc(t, false)
	c := mkChange(t, s, "alice", "k")
	if _, err := s.RejectChange(ctx, c.ID, "bob", strings.Repeat("x", MaxRejectReason+1)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("long reason: %v", err)
	}
	if _, err := s.RejectChange(ctx, c.ID, "bob", strings.Repeat("é", MaxRejectReason)); err != nil {
		t.Fatalf("a reason of exactly the limit: %v", err)
	}
	var r string
	if err := s.Pool.QueryRow(ctx, `SELECT payload->>'reason' FROM outbox WHERE topic='qv.audit' AND payload->>'change'=$1 AND payload->>'type'='change.rejected'`, c.ID).Scan(&r); err != nil || len([]rune(r)) != MaxRejectReason {
		t.Errorf("audited reason %d %v", len(r), err)
	}
}

// Guard: a token that names another org is refused on the change routes; one with no org claim or the right one is not.
func TestChangeRoutesCheckTheOrgClaim(t *testing.T) {
	s := changeSvc(t, false)
	is, h := apiWith(t, s, false)
	c := mkChange(t, s, "alice", "k")
	tk := func(org string, roles ...string) map[string]string {
		sp := authtest.Spec{Sub: "bob", Roles: roles}
		if org != "" {
			sp.Claims = map[string]any{"org": org}
		}
		return tok(is, sp)
	}
	for name, call := range map[string]func(org string) int{
		"intent": func(o string) int { return do(h, "GET", "/v2/changes/"+c.ID+"/intent", tk(o, "approver"), nil).Code },
		"approve": func(o string) int {
			return do(h, "POST", "/v2/changes/"+c.ID+"/approvals", tk(o, "approver"), edBody("bob")).Code
		},
		"rejection": func(o string) int {
			return do(h, "POST", "/v2/changes/"+c.ID+"/rejections", tk(o, "approver"), map[string]any{"reason": "x"}).Code
		},
	} {
		if got := call("other-org"); got != 403 {
			t.Errorf("%s with another org: %d", name, got)
		}
	}
	w := do(h, "GET", "/v2/changes/"+c.ID+"/intent", tk("other-org", "approver"), nil)
	if !strings.Contains(w.Body.String(), `"org_mismatch"`) {
		t.Errorf("body %s", w.Body)
	}
	if got := do(h, "GET", "/v2/changes/"+c.ID+"/intent", tk("org-1", "approver"), nil).Code; got != 200 {
		t.Errorf("own org: %d", got)
	}
	if got := do(h, "GET", "/v2/changes/"+c.ID+"/intent", tk("", "approver"), nil).Code; got != 200 {
		t.Errorf("no org claim: %d", got)
	}
}

// V9.1 fix1: withdrawing a pending change that is past its expiry commits the expiry (status and audit event) and then refuses with not-pending.
func TestCancelChangePastExpiryCommitsExpired(t *testing.T) {
	ctx := context.Background()
	s := changeSvc(t, false)
	now := time.Now()
	s.Now = func() time.Time { return now }
	c := mkChange(t, s, "alice", "kx")
	now = c.ExpiresAt.Add(time.Second)
	if _, err := s.CancelChange(ctx, c.ID, "alice"); !errors.Is(err, ErrChangeNotPending) {
		t.Fatalf("cancel of a late change: %v", err)
	}
	got, _ := s.GetChange(ctx, c.ID)
	if got.Status != ChangeExpired {
		t.Fatalf("status %s, want expired committed", got.Status)
	}
	var n int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'change'=$1 AND payload->>'type'='change.expired'`, c.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("change.expired events %d %v", n, err)
	}
}

// V9.1 fix1: an approver who approved before the change was withdrawn (or rejected) and approves again gets the not-pending refusal, not a silent replacement.
func TestRepeatApprovalOfACancelledOrRejectedChangeIsRefused(t *testing.T) {
	ctx := context.Background()
	s := changeSvc(t, false)
	for _, how := range []string{"cancel", "reject"} {
		c := mkChange(t, s, "alice", "kr-"+how)
		if _, err := s.AddChangeApproval(ctx, c.ID, ChangeApproval{Actor: "bob", Signature: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
		var err error
		if how == "cancel" {
			_, err = s.CancelChange(ctx, c.ID, "alice")
		} else {
			_, err = s.RejectChange(ctx, c.ID, "carol", "no")
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddChangeApproval(ctx, c.ID, ChangeApproval{Actor: "bob", Signature: make([]byte, 64)}); !errors.Is(err, ErrChangeNotPending) {
			t.Errorf("%s: a repeat approval: %v", how, err)
		}
	}
}
