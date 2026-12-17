package custody

import (
	"bytes"
	"context"
	"errors"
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
	quarantine [][]string // what each RecordReconcileDiffs call returns as quarantined, in turn
	capped     []string   // what every call returns as capped
	recordErr  error
	runs       int
	opts       chain.RecordOpts // of the last call
	settled    uint64           // SettledHeight
}

func (b *resolveChain) SettledHeight(context.Context) (uint64, error) { return b.settled, nil }

func (b *resolveChain) RecordReconcileDiffs(_ context.Context, _ pgx.Tx, _ []chain.OutputDiff, o chain.RecordOpts) (chain.RecordResult, error) {
	if b.recordErr != nil {
		return chain.RecordResult{}, b.recordErr
	}
	b.runs++
	b.opts = o
	r := chain.RecordResult{Run: int64(b.runs), Capped: b.capped}
	if len(b.quarantine) > 0 {
		r.Quarantined = b.quarantine[0]
		b.quarantine = b.quarantine[1:]
	}
	return r, nil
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
		if err := s.recordBooksChain(context.Background(), chain.ChainView{Height: 100, Diffs: gone}); err != nil {
			t.Fatal(err)
		}
		m := metric()
		if !strings.Contains(m, line("qv_btc_books_chain_diffs", chain.DiffRowGone, "1")) || !strings.Contains(m, line("qv_btc_books_chain_diff_runs", chain.DiffRowGone, want)) ||
			!strings.Contains(m, line("qv_btc_books_chain_diffs", chain.DiffValue, "0")) {
			t.Fatalf("run %d: %s", i+1, m)
		}
	}
	if b.opts.Height != 100 || b.opts.MinGap != s.Cfg.BooksChainMinGap || b.opts.MaxQuarantine != 5 || b.opts.MinGap != 5*time.Minute {
		t.Fatalf("record options %+v (min gap %s)", b.opts, s.Cfg.BooksChainMinGap)
	}
	if !strings.Contains(metric(), `qv_btc_books_chain_last_read_timestamp_seconds{chain="`+s.Cfg.Chain+`"} `) {
		t.Fatalf("no last-read timestamp: %s", metric())
	}
	if n := strings.Count(log.String(), "ALERT: BTC books vs chain drift: z:1 (reconcile)"); n != 1 {
		t.Fatalf("%d ALERTs for one quarantine:\n%s", n, log)
	}
	// A read with none: 0, and the run count starts again.
	if err := s.recordBooksChain(context.Background(), chain.ChainView{Height: 100}); err != nil {
		t.Fatal(err)
	}
	if m := metric(); !strings.Contains(m, line("qv_btc_books_chain_diffs", chain.DiffRowGone, "0")) || !strings.Contains(m, line("qv_btc_books_chain_diff_runs", chain.DiffRowGone, "0")) {
		t.Fatalf("after a clean read: %s", m)
	}
}

// A read from a node behind the books (its height below what the deposit scan has read) records nothing and leaves the gauges as they were, with one
// ALERT per episode; a record that fails leaves them as they were too (they are set only after it commits); a run held back by the cap ALERTs once per
// episode, naming the outputs.
func TestReconcileBooksChainNodeBehindCapAndMetricsAfterCommit(t *testing.T) {
	ctx := context.Background()
	s, fc := newSvc(t)
	b := &resolveChain{fakeChain: fc}
	s.Chain = b
	log := captureLog(t)
	if _, err := s.Pool.Exec(ctx, `INSERT INTO chain_cursors (chain, next_height) VALUES ($1, 200) ON CONFLICT (chain) DO UPDATE SET next_height=200`, s.Cfg.Chain); err != nil {
		t.Fatal(err)
	}
	metric := func() string {
		var w bytes.Buffer
		WriteBooksChainMetrics(&w)
		return w.String()
	}
	gone := []chain.OutputDiff{{Output: "z:1", Kind: chain.DiffRowGone, Status: "available"}}
	before := metric()
	for range 2 {
		if err := s.recordBooksChain(ctx, chain.ChainView{Height: 150, Diffs: gone}); err != nil {
			t.Fatal(err)
		}
	}
	if b.runs != 0 || metric() != before {
		t.Fatalf("a node behind the books: %d runs recorded, metrics changed:\n%s", b.runs, metric())
	}
	if n := strings.Count(log.String(), "ALERT: BTC books vs chain: the node is behind the books (height 150"); n != 1 {
		t.Fatalf("%d node-behind ALERTs:\n%s", n, log)
	}
	// The scan's last block read is the node's: not behind.
	b.recordErr = errors.New("boom")
	if err := s.recordBooksChain(ctx, chain.ChainView{Height: 199, Diffs: gone}); err == nil {
		t.Fatal("a failed record was not reported")
	}
	if metric() != before {
		t.Fatalf("metrics set by a record that failed:\n%s", metric())
	}
	b.recordErr, b.capped = nil, []string{"z:1", "z:2", "z:3"}
	for range 2 {
		if err := s.recordBooksChain(ctx, chain.ChainView{Height: 199, Diffs: gone}); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(log.String(), "ALERT: BTC books vs chain: 3 outputs are gone from the chain in two reads in a row, more than the 5 one run may quarantine"); n != 1 {
		t.Fatalf("%d cap ALERTs:\n%s", n, log)
	}
	if !strings.Contains(metric(), `qv_btc_books_chain_diffs{chain="`+s.Cfg.Chain+`",kind="row_gone_no_attempt"} 1`) {
		t.Fatalf("metrics after a committed record: %s", metric())
	}
	// Behind again later: a new episode, a new ALERT.
	if err := s.recordBooksChain(ctx, chain.ChainView{Height: 10}); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(log.String(), "the node is behind the books"); n != 2 {
		t.Fatalf("%d node-behind ALERTs after a second episode", n)
	}
	// Past the scan but below the block of a settled transaction of ours (Settle recorded its change ahead of the scan): behind (VB2-fix2).
	b.capped = nil
	if err := s.recordBooksChain(ctx, chain.ChainView{Height: 199, Diffs: gone}); err != nil { // caught up: the episode ends
		t.Fatal(err)
	}
	runs := b.runs
	b.settled = 205
	if err := s.recordBooksChain(ctx, chain.ChainView{Height: 204, Diffs: gone}); err != nil {
		t.Fatal(err)
	}
	if b.runs != runs || !strings.Contains(log.String(), "(height 204, the deposit scan has read up to 199, a settled transaction of ours is in block 205)") {
		t.Fatalf("a node below a settled block: %d runs recorded:\n%s", b.runs-runs, log)
	}
	if err := s.recordBooksChain(ctx, chain.ChainView{Height: 205, Diffs: gone}); err != nil {
		t.Fatal(err)
	}
	if b.runs != runs+1 {
		t.Fatal("a node at the settled block recorded nothing")
	}
}

// The core's Reconcile timer runs never overlap: a replica that does not get the lock skips its turn.
func TestReconcileTimerTakesTheLock(t *testing.T) {
	ctx := context.Background()
	s, _ := newSvc(t)
	conn, err := s.Pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(hashtext('qv-reconcile-timer:' || $1))`, s.Cfg.Chain); err != nil {
		t.Fatal(err)
	}
	if ran, err := s.reconcileOnce(ctx); err != nil || ran {
		t.Fatalf("with another replica holding the lock: ran %v, %v", ran, err)
	}
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_unlock(hashtext('qv-reconcile-timer:' || $1))`, s.Cfg.Chain); err != nil {
		t.Fatal(err)
	}
	if ran, _ := s.reconcileOnce(ctx); !ran {
		t.Fatal("the lock was free and the run did not happen")
	}
}
