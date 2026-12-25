package custody

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
	"github.com/ws4charlie/quorum-vault/internal/chain"
	"github.com/ws4charlie/quorum-vault/internal/chain/btc"
)

// claimReleaseChain is a fake Bitcoin cell with outputs held as claimed by intent w1 (whose send settled, or not).
type claimReleaseChain struct {
	*fakeChain
	settled bool
	held    []string
	built   int
	part    string
}

func (f *claimReleaseChain) BuildClaimRelease(context.Context, pgx.Tx, string) (btc.ClaimRelease, error) {
	if !f.settled {
		return btc.ClaimRelease{}, btc.ErrNoSettledVersion
	}
	if len(f.held) == 0 {
		return btc.ClaimRelease{}, btc.ErrNothingHeld
	}
	f.built++
	u := chain.UnsignedTx{Chain: "btc", Digest: []byte{byte(f.built)}, Payload: []byte(`{}`), KeyRef: chain.KeyRef{PartitionID: f.part, Path: "m/1/0"}}
	return btc.ClaimRelease{Unsigned: u, PartitionID: f.part, To: "hot", Held: append([]string(nil), f.held...)}, nil
}

func (f *claimReleaseChain) ReleaseClaimed(context.Context, pgx.Tx, string) ([]string, error) {
	out := f.held
	f.held = nil
	return out, nil
}

// VB3b C3. POST /v2/btc/claims/{intent}/release: admins only, with a fresh passkey login; a reason is required; refused for an intent with no settled
// anchored send (nothing enqueued). The first call enqueues the release cancel (a cancel intent, never broadcast) and audits the request; the held
// outputs stay held while it waits for its signature; once it is signed the next call makes them available and audits that, once. A refused cancel is
// followed by the next attempt.
func TestReleaseBTCClaimRoute(t *testing.T) {
	ctx := context.Background()
	s, fc := newSvc(t)
	rc := &claimReleaseChain{fakeChain: fc, held: []string{"f:0", "g:1"}, part: s.Cfg.PartitionKey(s.Cfg.Native, 0).String()}
	s.Chain = rc
	is, h := apiWith(t, s, false)
	path := "/v2/btc/claims/w1/release"
	body := map[string]any{"reason": "settled payment left claimed outputs"}
	admin := tok(is, authtest.Spec{Sub: "alice", Roles: []string{"admin"}})
	for name, hdr := range map[string]map[string]string{
		"operator":        tok(is, authtest.Spec{Sub: "op", Roles: []string{"operator", "approver", "requester"}}),
		"a service admin": tok(is, authtest.Spec{Sub: "svc", Client: "qv-svc", Service: true, Roles: []string{"admin"}}),
		"a stale passkey": tok(is, authtest.Spec{Sub: "alice", Roles: []string{"admin"}, AuthAge: 2 * time.Hour}),
		"no token at all": nil,
	} {
		if w := do(h, "POST", path, hdr, body); w.Code != 401 && w.Code != 403 {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if w := do(h, "POST", path, admin, map[string]any{}); w.Code != 400 {
		t.Fatalf("no reason: %d", w.Code)
	}
	jobs := func() int {
		var n int
		s.Pool.QueryRow(ctx, `SELECT count(*) FROM sign_jobs WHERE starts_with(id, 'claim-release:w1:')`).Scan(&n)
		return n
	}
	audits := func(typ string) int {
		var n int
		s.Pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE topic='qv.audit' AND payload->>'type'=$1 AND payload->>'by'='alice'`, typ).Scan(&n)
		return n
	}
	before := tableDigests(t, s)
	if w := do(h, "POST", path, admin, body); w.Code != 409 || jobs() != 0 {
		t.Fatalf("no settled send: %d %s, %d jobs", w.Code, w.Body, jobs())
	}
	rc.settled = true
	w := do(h, "POST", path, admin, body)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"pending"`) || jobs() != 1 || audits("btc_claims.release_requested") != 1 {
		t.Fatalf("request: %d %s, %d jobs", w.Code, w.Body, jobs())
	}
	var kind, intentID string
	if err := s.Pool.QueryRow(ctx, `SELECT intent->>'Kind', intent->>'ID' FROM sign_jobs WHERE id='claim-release:w1:a1'`).Scan(&kind, &intentID); err != nil || kind != "cancel" || intentID != "claim-release:w1" {
		t.Fatalf("job intent %s %s %v", kind, intentID, err)
	}
	// Not signed yet: nothing released, nothing built again.
	if w := do(h, "POST", path, admin, body); w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"pending"`) || len(rc.held) != 2 || jobs() != 1 {
		t.Fatalf("pending: %d %s", w.Code, w.Body)
	}
	// Refused: the next call builds the next attempt.
	s.Pool.Exec(ctx, `UPDATE sign_jobs SET status='rejected', reject_reason='cancel_rate: 3 cancels in the last hour' WHERE id='claim-release:w1:a1'`)
	if w := do(h, "POST", path, admin, body); w.Code != 200 || !strings.Contains(w.Body.String(), "claim-release:w1:a2") || !strings.Contains(w.Body.String(), "cancel_rate") {
		t.Fatalf("after a refusal: %d %s", w.Code, w.Body)
	}
	// Signed: released and audited once.
	s.Pool.Exec(ctx, `UPDATE sign_jobs SET status='done' WHERE id='claim-release:w1:a2'`)
	w = do(h, "POST", path, admin, body)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"released"`) || !strings.Contains(w.Body.String(), "g:1") || len(rc.held) != 0 || audits("btc_claims.released") != 1 {
		t.Fatalf("signed: %d %s", w.Code, w.Body)
	}
	if w := do(h, "POST", path, admin, body); w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"released"`) || audits("btc_claims.released") != 1 || rc.built != 2 {
		t.Fatalf("again: %d %s", w.Code, w.Body)
	}
	// VB3b-fix0 1: the release never changes the intent in the core. Across the whole flow only the release's sign jobs and the audit outbox changed:
	// no withdrawal, batch, ledger entry, attempt or workflow row (the held outputs are the chain cell's, released by ReleaseClaimed alone).
	after := tableDigests(t, s)
	for tbl, d := range after {
		if d != before[tbl] && tbl != "sign_jobs" && tbl != "outbox" {
			t.Errorf("the release changed table %s", tbl)
		}
	}
}

// tableDigests is a digest of every table's rows in the service's schema.
func tableDigests(t *testing.T, s *Service) map[string]string {
	t.Helper()
	ctx := context.Background()
	rows, err := s.Pool.Query(ctx, `SELECT quote_ident(table_name) FROM information_schema.tables WHERE table_schema = current_schema() AND table_type='BASE TABLE'`)
	if err != nil {
		t.Fatal(err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(names) < 10 {
		t.Fatalf("tables %v %v", names, err)
	}
	out := map[string]string{}
	for _, n := range names {
		var d *string
		if err := s.Pool.QueryRow(ctx, `SELECT md5(string_agg(x::text, ',' ORDER BY x::text)) FROM `+n+` x`).Scan(&d); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		out[strings.Trim(n, `"`)] = ""
		if d != nil {
			out[strings.Trim(n, `"`)] = *d
		}
	}
	return out
}
