package custody

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/auth/authtest"
	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// resolveChain is a chain cell with an output table (chain.BooksChainDiffer): one quarantined output "q:0" whose chain state is onChain, and the outputs
// each Reconcile run "quarantines".
type resolveChain struct {
	*fakeChain
	onChain    bool
	status     string // of q:0: quarantined, spent, available
	resolution string
	quarantine [][]string // what each RecordReconcileDiffs call returns, in turn
	runs       int
}

func (b *resolveChain) RecordReconcileDiffs(_ context.Context, _ pgx.Tx, _ []chain.OutputDiff) (int64, []string, error) {
	b.runs++
	if len(b.quarantine) == 0 {
		return int64(b.runs), nil, nil
	}
	q := b.quarantine[0]
	b.quarantine = b.quarantine[1:]
	return int64(b.runs), q, nil
}

func (b *resolveChain) OutputOnChain(context.Context, string) (bool, error) { return b.onChain, nil }

func (b *resolveChain) ResolveQuarantined(_ context.Context, _ pgx.Tx, op, action, _, _ string, onChain bool) (chain.Resolution, error) {
	if op != "q:0" {
		return chain.Resolution{}, chain.ErrNoSuchOutput
	}
	if b.status != "quarantined" {
		if b.resolution == action {
			return chain.Resolution{Record: "bcd-1", Before: b.status, After: b.status}, nil
		}
		return chain.Resolution{}, chain.ErrNotQuarantined
	}
	if action == chain.ResolveRestore && !onChain {
		return chain.Resolution{}, chain.ErrNotOnChain
	}
	b.status, b.resolution = map[string]string{chain.ResolveSpent: "spent", chain.ResolveRestore: "available"}[action], action
	return chain.Resolution{Record: "bcd-1", Before: "quarantined quarantine/bcd-1", After: b.status, Changed: true}, nil
}

func auditRows(t *testing.T, s *Service) []string {
	t.Helper()
	rows, err := s.Pool.Query(context.Background(), `SELECT concat_ws(' ', payload->>'id', payload->>'resolution', payload->>'by', payload->>'reason', payload->>'before', '->', payload->>'after',
		payload->>'record', payload->'identity'->>'sub') FROM outbox WHERE topic='qv.audit' AND payload->>'type'='btc_output.resolved'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var r string
		rows.Scan(&r)
		out = append(out, r)
	}
	return out
}

// POST /v2/btc/utxos/{outpoint}/resolve: admins only, a person with a fresh passkey login (not a service, not an operator); a reason is required;
// restore is refused while the chain lacks the output (409, nothing written); a resolve writes one audit row (who, reason, the row before and after,
// the record, the verified identity); a repeat answers 200 unchanged and writes none.
func TestResolveRouteRolesAuditAndRestoreCheck(t *testing.T) {
	s, fc := newSvc(t)
	b := &resolveChain{fakeChain: fc, status: "quarantined"}
	s.Chain = b
	is, h := apiWith(t, s, false)
	path := "/v2/btc/utxos/q:0/resolve"
	body := map[string]any{"action": "restore", "reason": "the node was behind"}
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
	if w := do(h, "POST", path, admin, map[string]any{"action": "spent"}); w.Code != 400 {
		t.Fatalf("no reason: %d", w.Code)
	}
	if w := do(h, "POST", path, admin, map[string]any{"action": "drop", "reason": "x"}); w.Code != 400 {
		t.Fatalf("unknown action: %d", w.Code)
	}
	if w := do(h, "POST", "/v2/btc/utxos/nope:0/resolve", admin, body); w.Code != 404 {
		t.Fatalf("no such output: %d", w.Code)
	}
	// The chain lacks it: restore refused, nothing written.
	if w := do(h, "POST", path, admin, body); w.Code != 409 || !strings.Contains(w.Body.String(), "cannot be restored") {
		t.Fatalf("restore without the output: %d %s", w.Code, w.Body)
	}
	if rows := auditRows(t, s); len(rows) != 0 || b.status != "quarantined" {
		t.Fatalf("a refused restore wrote %v (%s)", rows, b.status)
	}
	// The chain has it: restored, audited once.
	b.onChain = true
	if w := do(h, "POST", path, admin, body); w.Code != 200 || !strings.Contains(w.Body.String(), `"changed":true`) {
		t.Fatalf("restore: %d %s", w.Code, w.Body)
	}
	want := "q:0 restored alice the node was behind quarantined quarantine/bcd-1 -> available bcd-1 alice"
	if rows := auditRows(t, s); len(rows) != 1 || rows[0] != want {
		t.Fatalf("audit %q, want %q", rows, want)
	}
	if w := do(h, "POST", path, admin, body); w.Code != 200 || !strings.Contains(w.Body.String(), `"changed":false`) {
		t.Fatalf("restore again: %d %s", w.Code, w.Body)
	}
	if w := do(h, "POST", path, admin, map[string]any{"action": "spent", "reason": "x"}); w.Code != 409 {
		t.Fatalf("spent after a restore: %d", w.Code)
	}
	if rows := auditRows(t, s); len(rows) != 1 {
		t.Fatalf("a repeat wrote audit rows: %v", rows)
	}
	// Spent, on another quarantine of the output.
	b.status = "quarantined"
	if w := do(h, "POST", path, admin, map[string]any{"action": "spent", "reason": "spent by the thief, tx t1"}); w.Code != 200 || b.status != "spent" {
		t.Fatalf("spent: %d %s", w.Code, w.Body)
	}
	if rows := auditRows(t, s); len(rows) != 2 || !slices.ContainsFunc(rows, func(r string) bool {
		return strings.HasPrefix(r, "q:0 spent alice spent by the thief, tx t1 quarantined quarantine/bcd-1 -> spent")
	}) {
		t.Fatalf("audit %q", rows)
	}
}

// Each consistent Reconcile read sets the gauges (every kind, 0 included) and counts the reads in a row with a kind above 0; an output Reconcile
// quarantines is ALERTed once, however many runs report it.
func TestReconcileBooksChainMetricsAndOneAlertPerQuarantine(t *testing.T) {
	s, fc := newSvc(t)
	b := &resolveChain{fakeChain: fc, quarantine: [][]string{nil, {"z:1"}, {"z:1"}}}
	s.Chain = b
	log := captureLog(t)
	gone := []chain.OutputDiff{{Output: "z:1", Kind: chain.DiffRowGone, Status: "available"}, {Output: "y:0", Kind: chain.DiffHotNotInBooks}}
	metric := func() string {
		var w bytes.Buffer
		WriteBooksChainMetrics(&w)
		return w.String()
	}
	line := func(name, kind string, v string) string {
		return name + `{chain="` + s.Cfg.Chain + `",kind="` + kind + `"} ` + v + "\n"
	}
	for i, want := range []string{"1", "2", "3"} {
		if err := s.recordBooksChain(context.Background(), gone); err != nil {
			t.Fatal(err)
		}
		m := metric()
		if !strings.Contains(m, line("qv_btc_books_chain_diffs", chain.DiffRowGone, "1")) || !strings.Contains(m, line("qv_btc_books_chain_diff_runs", chain.DiffRowGone, want)) ||
			!strings.Contains(m, line("qv_btc_books_chain_diffs", chain.DiffValue, "0")) {
			t.Fatalf("run %d: %s", i+1, m)
		}
	}
	if n := strings.Count(log.String(), "ALERT: BTC books vs chain drift: z:1 (reconcile)"); n != 1 {
		t.Fatalf("%d ALERTs for one quarantine:\n%s", n, log)
	}
	// A read with none: 0, and the run count starts again.
	if err := s.recordBooksChain(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if m := metric(); !strings.Contains(m, line("qv_btc_books_chain_diffs", chain.DiffRowGone, "0")) || !strings.Contains(m, line("qv_btc_books_chain_diff_runs", chain.DiffRowGone, "0")) {
		t.Fatalf("after a clean read: %s", m)
	}
}
