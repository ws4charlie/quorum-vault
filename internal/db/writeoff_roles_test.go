package db_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
)

// btc_writeoffs (migration 0062): only the core writes it, once (no update, no delete, not even by the owner); nobody else reads it. The change state machine
// lets an approved btc_writeoff end cancelled (a failed apply re-check), and moves it to applied only together with its write-off row; other kinds keep
// approved -> applied | expired.
func TestBTCWriteoffsGrantsAndChangeRules(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	for _, q := range []string{
		`INSERT INTO assets (chain, symbol, decimals, min_deposit) VALUES ('btc-r', 'BTC', 8, 1000)`,
		`INSERT INTO ledger_accounts (id, kind, chain, asset, allow_negative) VALUES ('hot:r', 'hot', 'btc-r', 'BTC', true), ('loss:btc-r:BTC', 'loss', 'btc-r', 'BTC', true)`,
		`INSERT INTO ledger_txns (id, kind) VALUES ('writeoff:bcd-r', 'transfer'), ('writeoff:bcd-s', 'transfer'), ('other:bcd-t', 'transfer')`,
		`INSERT INTO ledger_entries (txn_id, account_id, amount) VALUES ('writeoff:bcd-r', 'loss:btc-r:BTC', -5), ('writeoff:bcd-r', 'hot:r', 5),
		 ('writeoff:bcd-s', 'loss:btc-r:BTC', -5), ('writeoff:bcd-s', 'hot:r', 5)`,
		`INSERT INTO btc_books_chain_diffs (id, chain, outpoint, kind, source, status, resolution, resolved_by, reason, resolved_at)
		 VALUES ('bcd-r', 'btc-r', 'aa:0', 'row_gone_no_attempt', 'reconcile', 'resolved', 'spent', 'a', 'r', now()),
		        ('bcd-s', 'btc-r', 'bb:0', 'row_gone_no_attempt', 'reconcile', 'resolved', 'spent', 'a', 'r', now()),
		        ('bcd-t', 'btc-r', 'cc:0', 'row_gone_no_attempt', 'reconcile', 'resolved', 'spent', 'a', 'r', now())`,
		changeInsertSQL("00000000-0000-0000-0000-0000000000a1", "btc_writeoff", woPayload("bcd-r", "aa:0", 5), nil),
		changeInsertSQL("00000000-0000-0000-0000-0000000000a2", "btc_writeoff", woPayload("bcd-s", "bb:0", 5), nil),
		changeInsertSQL("00000000-0000-0000-0000-0000000000a3", "noop", `{}`, nil),
		`UPDATE change_requests SET status = 'approved'`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	// the account kind loss exists; an unknown kind still does not
	if _, err := pool.Exec(ctx, `INSERT INTO ledger_accounts (id, kind, chain, asset) VALUES ('x:r', 'lost', 'btc-r', 'BTC')`); err == nil || !strings.Contains(err.Error(), "ledger_accounts_kind_check") {
		t.Errorf("an unknown account kind: %v", err)
	}
	refused := func(q, want string) {
		t.Helper()
		if _, err := pool.Exec(ctx, q); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", q, err, want)
		}
	}
	a1 := `WHERE id = '00000000-0000-0000-0000-0000000000a1'`
	refused(`UPDATE change_requests SET status = 'applied' `+a1, "applied only together with its write-off")
	refused(`UPDATE change_requests SET status = 'cancelled' WHERE id = '00000000-0000-0000-0000-0000000000a3'`, "may not move from approved to cancelled")
	refused(`UPDATE change_requests SET status = 'rejected' `+a1, "may not move from approved to rejected")

	c := as(t, pool, core)
	rowA1 := `INSERT INTO btc_writeoffs (record_id, change_id, ledger_txn, chain, outpoint, value, account) VALUES ('bcd-r', '00000000-0000-0000-0000-0000000000a1', 'writeoff:bcd-r', 'btc-r', 'aa:0', 5, 'hot:r')`
	// VW1-fix3 P1 (c): no row before the zone has verified the change
	if _, err := c.Exec(ctx, rowA1); err == nil || !strings.Contains(err.Error(), "is not approved and verified by the zone") {
		t.Fatalf("a row before the zone's mark: %v", err)
	}
	// the change's own rule still holds on its own: a row written past the insert guard (by the owner, triggers off) does not let it become applied unverified
	ownerBypass(t, pool, rowA1)
	refused(`UPDATE change_requests SET status = 'applied' `+a1, "applied only after the zone verified")
	ownerBypass(t, pool, `DELETE FROM btc_writeoffs`)
	allowed(t, as(t, pool, gateway), gateway.role, `SELECT zone_writeoff_mark('00000000-0000-0000-0000-0000000000a1', true, NULL, now(), ARRAY['alice','bob'], 'zone-1', decode(repeat('ab', 64), 'hex'))`)
	allowed(t, c, core.role, rowA1)
	allowed(t, c, core.role, `UPDATE change_requests SET status = 'applied' `+a1)
	allowed(t, c, core.role, `UPDATE change_requests SET status = 'cancelled' WHERE id = '00000000-0000-0000-0000-0000000000a2'`)
	allowed(t, c, core.role, `SELECT count(*) FROM btc_writeoffs`)
	denied(t, c, core.role, `UPDATE btc_writeoffs SET value = 6`)
	denied(t, c, core.role, `DELETE FROM btc_writeoffs`)
	denied(t, c, core.role, `TRUNCATE btc_writeoffs`)
	// one per record, per change, per transaction; the transaction is writeoff:<record>
	for q, want := range map[string]string{
		`INSERT INTO btc_writeoffs (record_id, change_id, ledger_txn, chain, outpoint, value, account) VALUES ('bcd-r', '00000000-0000-0000-0000-0000000000a2', 'writeoff:bcd-r', 'btc-r', 'aa:0', 5, 'hot:r')`: "btc_writeoffs_pkey",
		`INSERT INTO btc_writeoffs (record_id, change_id, ledger_txn, chain, outpoint, value, account) VALUES ('bcd-s', '00000000-0000-0000-0000-0000000000a1', 'writeoff:bcd-s', 'btc-r', 'bb:0', 5, 'hot:r')`: "btc_writeoffs_change_id_key",
		`INSERT INTO btc_writeoffs (record_id, change_id, ledger_txn, chain, outpoint, value, account) VALUES ('bcd-t', '00000000-0000-0000-0000-0000000000a2', 'other:bcd-t', 'btc-r', 'cc:0', 5, 'hot:r')`:    "btc_writeoffs_check",
		`INSERT INTO btc_writeoffs (record_id, change_id, ledger_txn, chain, outpoint, value, account) VALUES ('bcd-s', '00000000-0000-0000-0000-0000000000a2', 'writeoff:bcd-s', 'btc-r', 'bb:0', 0, 'hot:r')`: "btc_writeoffs_value_check",
	} {
		if err := ownerBypassErr(pool, q); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("past the guard: %s: err = %v, want %q", q, err, want)
		}
	}
	refused(`UPDATE btc_writeoffs SET value = 6`, "btc_writeoffs is append-only")
	refused(`DELETE FROM btc_writeoffs`, "btc_writeoffs is append-only")
	for _, s := range all {
		if s == core {
			continue
		}
		denied(t, as(t, pool, s), s.role, `SELECT count(*) FROM btc_writeoffs`)
	}
}

// VW1-fix1 nit: the trigger functions 0062 defines run with the pinned search_path of 0055 (pg_catalog, public, pg_temp). The CREATE OR REPLACE of
// change_requests_immutable would otherwise have reset any setting it had.
func TestBTCWriteoffTriggerFunctionsPinSearchPath(t *testing.T) {
	pool := dbtest.New(t)
	for _, fn := range []string{"btc_writeoffs_append_only", "change_requests_immutable", "zone_writeoff_mark"} {
		var cfg string
		if err := pool.QueryRow(context.Background(), `SELECT COALESCE(array_to_string(proconfig, ';'), '') FROM pg_proc WHERE proname = $1`, fn).Scan(&cfg); err != nil {
			t.Fatal(fn, err)
		}
		if cfg != "search_path=pg_catalog, public, pg_temp" {
			t.Errorf("%s: proconfig %q", fn, cfg)
		}
	}
}

// VW2 and condition (d): the zone's verdict on a btc_writeoff is written only by zone_writeoff_mark, which only the gateway's role may call. The core and the
// worker cannot call it nor write the columns; even the owner's plain UPDATE of the columns is refused by the trigger. The view lists only approved, unmarked
// btc_writeoff changes, and only the gateway reads it. A mark is written once.
func TestZoneWriteoffMarkRules(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	ids := map[string]string{"wo1": "00000000-0000-0000-0000-0000000000b1", "wo2": "00000000-0000-0000-0000-0000000000b2", "wo3": "00000000-0000-0000-0000-0000000000b3",
		"pending": "00000000-0000-0000-0000-0000000000b4", "gate": "00000000-0000-0000-0000-0000000000b5"}
	for _, q := range []string{
		changeInsertSQL(ids["wo1"], "btc_writeoff", `{}`, nil),
		changeInsertSQL(ids["wo2"], "btc_writeoff", `{}`, nil),
		changeInsertSQL(ids["wo3"], "btc_writeoff", `{}`, nil),
		changeInsertSQL(ids["pending"], "btc_writeoff", `{}`, nil),
		changeInsertSQL(ids["gate"], "gate_setting", `{}`, nil),
		`UPDATE change_requests SET status = 'approved' WHERE id <> '` + ids["pending"] + `'`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	listed := func() []string {
		t.Helper()
		rows, err := as(t, pool, gateway).Query(ctx, `SELECT id::text FROM zone_writeoff_changes ORDER BY id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var id string
			_ = rows.Scan(&id)
			out = append(out, id)
		}
		return out
	}
	if got := strings.Join(listed(), ","); got != ids["wo1"]+","+ids["wo2"]+","+ids["wo3"] {
		t.Fatalf("view lists %s", got)
	}
	// (d) the generic write paths: the core and the worker cannot write the columns nor call the function
	for _, s := range []service{core, worker} {
		c := as(t, pool, s)
		denied(t, c, s.role, `UPDATE change_requests SET zone_applied_at = now() WHERE id = '`+ids["wo1"]+`'`)
		denied(t, c, s.role, `UPDATE change_requests SET apply_error = 'x' WHERE id = '`+ids["wo1"]+`'`)
		denied(t, c, s.role, `SELECT zone_writeoff_mark('`+ids["wo1"]+`', true, NULL`+verdictArgs+`)`)
		denied(t, c, s.role, `SELECT count(*) FROM zone_writeoff_changes`)
	}
	for _, s := range []service{relay, archive} {
		denied(t, as(t, pool, s), s.role, `SELECT zone_writeoff_mark('`+ids["wo1"]+`', true, NULL`+verdictArgs+`)`)
	}
	// even the owner (who holds every column privilege) cannot write the verdict of a btc_writeoff with an UPDATE, nor by setting the function's flag for another change
	for _, q := range []string{
		`UPDATE change_requests SET zone_applied_at = now() WHERE id = '` + ids["wo1"] + `'`,
		`UPDATE change_requests SET apply_error = 'forged' WHERE id = '` + ids["wo1"] + `'`,
		`UPDATE change_requests SET zone_result = '{}'::jsonb WHERE id = '` + ids["wo1"] + `'`,
	} {
		if _, err := pool.Exec(ctx, q); err == nil || !strings.Contains(err.Error(), "written only by zone_writeoff_mark") {
			t.Errorf("owner: %s: %v", q, err)
		}
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('qv.zone_writeoff_mark', $1, true)`, ids["wo2"]); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET zone_applied_at = now() WHERE id = '`+ids["wo1"]+`'`); err == nil || !strings.Contains(err.Error(), "written only by zone_writeoff_mark") {
		t.Errorf("the flag of another change: %v", err)
	}
	_ = tx.Rollback(ctx)
	// the gateway marks: verified, refused (the reason kept, at most 512 chars), once
	g := as(t, pool, gateway)
	mark := func(id string, ok bool, reason *string) bool {
		t.Helper()
		var marked bool
		if err := g.QueryRow(ctx, `SELECT zone_writeoff_mark($1::uuid, $2, $3`+verdictArgs+`)`, id, ok, reason).Scan(&marked); err != nil {
			t.Fatalf("mark %s: %v", id, err)
		}
		return marked
	}
	long := strings.Repeat("r", 600)
	if !mark(ids["wo1"], true, nil) || !mark(ids["wo2"], false, &long) {
		t.Fatal("the first marks did not take")
	}
	if mark(ids["wo1"], false, &long) || mark(ids["wo2"], true, nil) || mark(ids["pending"], true, nil) || mark(ids["gate"], true, nil) {
		t.Fatal("a second mark, a pending change or another kind was marked")
	}
	for _, args := range []struct {
		ok     bool
		reason *string
		want   string
	}{{true, &long, "either verified or refused"}, {false, nil, "needs its reason"}} {
		if _, err := g.Exec(ctx, `SELECT zone_writeoff_mark($1::uuid, $2, $3`+verdictArgs+`)`, ids["wo3"], args.ok, args.reason); err == nil || !strings.Contains(err.Error(), args.want) {
			t.Errorf("mark(%v): %v", args.ok, err)
		}
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM change_requests WHERE id = $1 AND zone_applied_at IS NOT NULL AND apply_error IS NULL`, ids["wo1"]).Scan(&n); err != nil || n != 1 {
		t.Errorf("wo1 verified: %d %v", n, err)
	}
	if err := pool.QueryRow(ctx, `SELECT length(apply_error) FROM change_requests WHERE id = $1 AND zone_applied_at IS NULL`, ids["wo2"]).Scan(&n); err != nil || n != 512 {
		t.Errorf("wo2 refused: %d %v", n, err)
	}
	if got := strings.Join(listed(), ","); got != ids["wo3"] {
		t.Fatalf("view after the marks lists %s", got)
	}
	// a marked change cannot be changed afterwards, not even in the transaction of its mark
	tx, _ = pool.Begin(ctx)
	if _, err := tx.Exec(ctx, `SELECT zone_writeoff_mark($1::uuid, true, NULL`+verdictArgs+`)`, ids["wo3"]); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET apply_error = 'x' WHERE id = '`+ids["wo3"]+`'`); err == nil {
		t.Error("an UPDATE after the mark in its transaction was allowed")
	}
	_ = tx.Rollback(ctx)
	// VW1-fix2a: the signed verdict is stored with the mark, as given
	var at bool
	var kid string
	var ops []string
	var sigLen int
	if err := pool.QueryRow(ctx, `SELECT zone_verdict_at IS NOT NULL, zone_verdict_operators, zone_verdict_kid, octet_length(zone_verdict_sig) FROM change_requests WHERE id = $1`, ids["wo1"]).
		Scan(&at, &ops, &kid, &sigLen); err != nil || !at || strings.Join(ops, ",") != "alice,bob" || kid != "zone-1" || sigLen != 64 {
		t.Errorf("wo1 verdict: %v %v %s %d %v", at, ops, kid, sigLen, err)
	}
	// and the function refuses a verdict without its signed part, a signature not 64 bytes, a verified one with fewer than two operators
	for args, want := range map[string]string{
		`true, NULL, NULL, ARRAY['a','b'], 'k', decode(repeat('ab', 64), 'hex')`:   "carries its time",
		`true, NULL, now(), ARRAY['a','b'], '', decode(repeat('ab', 64), 'hex')`:   "carries its time",
		`true, NULL, now(), ARRAY['a','b'], 'k', NULL`:                             "carries its time",
		`true, NULL, now(), ARRAY['a','b'], 'k', decode(repeat('ab', 63), 'hex')`:  "64-byte signature",
		`true, NULL, now(), NULL, 'k', decode(repeat('ab', 64), 'hex')`:            "carries its time",
		`true, NULL, now(), ARRAY['a'], 'k', decode(repeat('ab', 64), 'hex')`:      "at least two operators",
		`true, NULL, now(), ARRAY[]::text[], 'k', decode(repeat('ab', 64), 'hex')`: "at least two operators",
	} {
		if _, err := g.Exec(ctx, `SELECT zone_writeoff_mark('`+ids["wo3"]+`', `+args+`)`); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("mark(%s): %v", args, err)
		}
	}
}

// verdictArgs are the signed part of a mark in these tests: a time, two operators, a kid and 64 signature bytes (the database stores them as given; the core verifies).
const verdictArgs = `, now(), ARRAY['alice','bob'], 'zone-1', decode(repeat('ab', 64), 'hex')`

// VW1-fix2a and condition (d): the signed verdict's columns are written only by zone_writeoff_mark, once, on a btc_writeoff. The core and the worker cannot write
// them; the owner's plain UPDATE is refused by the trigger, on a btc_writeoff and on any other kind; setting the function's flag for another change does not
// help; and a marked change's verdict cannot be rewritten, not even under the function's own flag for that change.
func TestZoneWriteoffVerdictColumns(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	wo, wo2, gate := "00000000-0000-0000-0000-0000000000c1", "00000000-0000-0000-0000-0000000000c2", "00000000-0000-0000-0000-0000000000c3"
	for _, q := range []string{
		changeInsertSQL(wo, "btc_writeoff", `{}`, nil),
		changeInsertSQL(wo2, "btc_writeoff", `{}`, nil),
		changeInsertSQL(gate, "gate_setting", `{}`, nil),
		`UPDATE change_requests SET status = 'approved'`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	cols := map[string]string{
		"zone_verdict_at":        `now()`,
		"zone_verdict_operators": `ARRAY['alice','bob']`,
		"zone_verdict_kid":       `'zone-1'`,
		"zone_verdict_sig":       `decode(repeat('ab', 64), 'hex')`,
	}
	for col, val := range cols {
		for _, s := range []service{core, worker} {
			denied(t, as(t, pool, s), s.role, `UPDATE change_requests SET `+col+` = `+val+` WHERE id = '`+wo+`'`)
		}
		for _, id := range []string{wo, gate} {
			if _, err := pool.Exec(ctx, `UPDATE change_requests SET `+col+` = `+val+` WHERE id = '`+id+`'`); err == nil ||
				!strings.Contains(err.Error(), "written once, only by zone_writeoff_mark") {
				t.Errorf("owner: %s on %s: %v", col, id, err)
			}
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('qv.zone_writeoff_mark', $1, true)`, wo2); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `UPDATE change_requests SET `+col+` = `+val+` WHERE id = '`+wo+`'`); err == nil || !strings.Contains(err.Error(), "only by zone_writeoff_mark") {
			t.Errorf("%s with the flag of another change: %v", col, err)
		}
		_ = tx.Rollback(ctx)
	}
	if _, err := as(t, pool, gateway).Exec(ctx, `SELECT zone_writeoff_mark('`+wo+`', true, NULL`+verdictArgs+`)`); err != nil {
		t.Fatal(err)
	}
	for col, val := range map[string]string{"zone_verdict_at": `now() + interval '1 hour'`, "zone_verdict_operators": `ARRAY['alice','mallory']`,
		"zone_verdict_kid": `'zone-2'`, "zone_verdict_sig": `decode(repeat('cd', 64), 'hex')`} {
		if _, err := pool.Exec(ctx, `UPDATE change_requests SET `+col+` = `+val+` WHERE id = '`+wo+`'`); err == nil {
			t.Errorf("owner rewrote %s after the mark", col)
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = tx.Exec(ctx, `SELECT set_config('qv.zone_writeoff_mark', $1, true)`, wo)
		if _, err := tx.Exec(ctx, `UPDATE change_requests SET `+col+` = `+val+` WHERE id = '`+wo+`'`); err == nil || !strings.Contains(err.Error(), "written once") {
			t.Errorf("%s rewritten under the flag: %v", col, err)
		}
		_ = tx.Rollback(ctx)
	}
}

// woPayload is a btc_writeoff payload with the fields the btc_writeoffs insert guard compares (chain btc-r, account hot:r, asset BTC).
func woPayload(record, outpoint string, value int) string {
	return fmt.Sprintf(`{"account":"hot:r","asset":"BTC","chain":"btc-r","outpoint":"%s","record":"%s","value_sats":"%d"}`, outpoint, record, value)
}

// ownerBypassErr runs q as the owner with triggers off (session_replication_role = replica, a superuser's right): what a database superuser could write.
// Constraints still hold.
func ownerBypassErr(pool *pgxpool.Pool, q string) error {
	ctx := context.Background()
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, q); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func ownerBypass(t *testing.T, pool *pgxpool.Pool, q string) {
	t.Helper()
	if err := ownerBypassErr(pool, q); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// VW1-fix3 P1 and fix3a 2: the forge paths of a role with only qv_core's rights, run as the real qv_core login. The insert guard refuses a row that names
// an unrelated change, another record's verified change, a change the zone has not verified, a payload or ledger transaction that does not match. A bare
// ledger post writeoff:<record> with no row is not refused by the database (qv_core may post): custody's Reconcile turns red on it
// (TestWriteoffForgeAsCoreTurnsReconcileRed).
func TestBTCWriteoffsForgePathsAsCore(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	const (
		unrelated = "00000000-0000-0000-0000-0000000000d1" // a gate_setting change, approved
		woR2      = "00000000-0000-0000-0000-0000000000d2" // record bcd-r2's write-off, verified by the zone
		woUnmark  = "00000000-0000-0000-0000-0000000000d3" // record bcd-r's write-off, approved, not verified
	)
	for _, q := range []string{
		`INSERT INTO assets (chain, symbol, decimals, min_deposit) VALUES ('btc-r', 'BTC', 8, 1000)`,
		`INSERT INTO ledger_accounts (id, kind, chain, asset, allow_negative) VALUES ('hot:r', 'hot', 'btc-r', 'BTC', true), ('loss:btc-r:BTC', 'loss', 'btc-r', 'BTC', true)`,
		`INSERT INTO btc_books_chain_diffs (id, chain, outpoint, kind, source, status, resolution, resolved_by, reason, resolved_at)
		 VALUES ('bcd-r', 'btc-r', 'aa:0', 'row_gone_no_attempt', 'reconcile', 'resolved', 'spent', 'a', 'r', now()),
		        ('bcd-r2', 'btc-r', 'bb:0', 'row_gone_no_attempt', 'reconcile', 'resolved', 'spent', 'a', 'r', now())`,
		changeInsertSQL(unrelated, "gate_setting", `{}`, nil),
		changeInsertSQL(woR2, "btc_writeoff", woPayload("bcd-r2", "bb:0", 7), nil),
		changeInsertSQL(woUnmark, "btc_writeoff", woPayload("bcd-r", "aa:0", 5), nil),
		`UPDATE change_requests SET status = 'approved'`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if _, err := as(t, pool, gateway).Exec(ctx, `SELECT zone_writeoff_mark('`+woR2+`', true, NULL`+verdictArgs+`)`); err != nil {
		t.Fatal(err)
	}
	c := as(t, pool, core)
	// step 1 of the attack, as qv_core: post writeoff:bcd-r loss -> hot. The database allows it (qv_core books); Reconcile is what catches a post alone.
	for _, q := range []string{
		`INSERT INTO ledger_txns (id, kind) VALUES ('writeoff:bcd-r', 'transfer')`,
		`INSERT INTO ledger_entries (txn_id, account_id, amount) VALUES ('writeoff:bcd-r', 'loss:btc-r:BTC', -5), ('writeoff:bcd-r', 'hot:r', 5)`,
	} {
		if _, err := c.Exec(ctx, q); err != nil {
			t.Fatalf("qv_core: %s: %v (the ledger post itself is the core's right; Reconcile catches it)", q, err)
		}
	}
	row := func(change string, value int, outpoint string) string {
		return fmt.Sprintf(`INSERT INTO btc_writeoffs (record_id, change_id, ledger_txn, chain, outpoint, value, account) VALUES ('bcd-r', '%s', 'writeoff:bcd-r', 'btc-r', '%s', %d, 'hot:r')`,
			change, outpoint, value)
	}
	// step 2, every variant refused by the insert guard
	for name, tc := range map[string]struct{ q, want string }{
		"an unrelated change id":               {row(unrelated, 5, "aa:0"), "is not a btc_writeoff change"},
		"a change id that does not exist":      {row("00000000-0000-0000-0000-0000000000ff", 5, "aa:0"), "is not a btc_writeoff change"},
		"another record's verified change":     {row(woR2, 5, "aa:0"), "does not say what change"},
		"another record's change, its numbers": {row(woR2, 7, "bb:0"), "does not say what change"},
		"its own change, not verified":         {row(woUnmark, 5, "aa:0"), "is not approved and verified by the zone"},
	} {
		if _, err := c.Exec(ctx, tc.q); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want the insert guard's %q", name, err, tc.want)
		}
	}
	// its own change once verified, but a ledger transaction that moved another amount: refused too
	if _, err := as(t, pool, gateway).Exec(ctx, `SELECT zone_writeoff_mark('`+woUnmark+`', true, NULL`+verdictArgs+`)`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, `INSERT INTO ledger_entries (txn_id, account_id, amount) VALUES ('writeoff:bcd-r', 'loss:btc-r:BTC', -1), ('writeoff:bcd-r', 'hot:r', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, row(woUnmark, 5, "aa:0")); err == nil || !strings.Contains(err.Error(), "does not move 5") {
		t.Errorf("a ledger transaction that does not match: %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM btc_writeoffs`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows written: %d %v", n, err)
	}
}

// VW1b (a): the insert guard also refuses, as the real qv_core login, a row whose record is no longer resolved spent and a row whose change the zone verified
// after its approval window, so qv_core cannot skip the core's recheck or the expiry by writing the row itself.
func TestBTCWriteoffsGuardRecordAndWindowAsCore(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	const (
		woOpen = "00000000-0000-0000-0000-0000000000e1" // record bcd-o, quarantined, never resolved spent
		woLate = "00000000-0000-0000-0000-0000000000e2" // record bcd-l, verified 2h after the change was created (window 1h)
		woGood = "00000000-0000-0000-0000-0000000000e3" // record bcd-g, everything in order
	)
	for _, q := range []string{
		`INSERT INTO assets (chain, symbol, decimals, min_deposit) VALUES ('btc-r', 'BTC', 8, 1000)`,
		`INSERT INTO ledger_accounts (id, kind, chain, asset, allow_negative) VALUES ('hot:r', 'hot', 'btc-r', 'BTC', true), ('loss:btc-r:BTC', 'loss', 'btc-r', 'BTC', true)`,
		`INSERT INTO btc_books_chain_diffs (id, chain, outpoint, kind, source, status, resolution, resolved_by, reason, resolved_at)
		 VALUES ('bcd-l', 'btc-r', 'bb:0', 'row_gone_no_attempt', 'reconcile', 'resolved', 'spent', 'a', 'r', now()),
		        ('bcd-g', 'btc-r', 'cc:0', 'row_gone_no_attempt', 'reconcile', 'resolved', 'spent', 'a', 'r', now())`,
		`INSERT INTO btc_books_chain_diffs (id, chain, outpoint, kind, source, status) VALUES ('bcd-o', 'btc-r', 'aa:0', 'row_gone_no_attempt', 'reconcile', 'quarantined')`,
		changeInsertSQL(woOpen, "btc_writeoff", woPayload("bcd-o", "aa:0", 5), nil),
		changeInsertSQL(woLate, "btc_writeoff", woPayload("bcd-l", "bb:0", 5), nil),
		changeInsertSQL(woGood, "btc_writeoff", woPayload("bcd-g", "cc:0", 5), nil),
		`UPDATE change_requests SET status = 'approved'`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	gw := as(t, pool, gateway)
	for id, at := range map[string]string{woOpen: "now()", woLate: "now() + interval '2 hours'", woGood: "now()"} {
		if _, err := gw.Exec(ctx, `SELECT zone_writeoff_mark('`+id+`', true, NULL, `+at+`, ARRAY['alice','bob'], 'zone-1', decode(repeat('ab', 64), 'hex'))`); err != nil {
			t.Fatal(err)
		}
	}
	c := as(t, pool, core)
	for _, rec := range []string{"bcd-o", "bcd-l", "bcd-g"} {
		for _, q := range []string{
			`INSERT INTO ledger_txns (id, kind) VALUES ('writeoff:` + rec + `', 'transfer')`,
			`INSERT INTO ledger_entries (txn_id, account_id, amount) VALUES ('writeoff:` + rec + `', 'loss:btc-r:BTC', -5), ('writeoff:` + rec + `', 'hot:r', 5)`,
		} {
			if _, err := c.Exec(ctx, q); err != nil {
				t.Fatal(err)
			}
		}
	}
	row := func(change, rec, outpoint string) string {
		return fmt.Sprintf(`INSERT INTO btc_writeoffs (record_id, change_id, ledger_txn, chain, outpoint, value, account) VALUES ('%s', '%s', 'writeoff:%s', 'btc-r', '%s', 5, 'hot:r')`,
			rec, change, rec, outpoint)
	}
	if _, err := c.Exec(ctx, row(woOpen, "bcd-o", "aa:0")); err == nil || !strings.Contains(err.Error(), "is not resolved spent") {
		t.Errorf("a record no longer resolved spent: %v", err)
	}
	if _, err := c.Exec(ctx, row(woLate, "bcd-l", "bb:0")); err == nil || !strings.Contains(err.Error(), "within its approval window") {
		t.Errorf("a verdict after the window: %v", err)
	}
	allowed(t, c, core.role, row(woGood, "bcd-g", "cc:0"))
}

// VW1b (g): the qv.zone_writeoff_mark setting is not what keeps the zone's marks: any role can set it. As the real qv_core login, with the setting naming
// the change, every zone marker and verdict column is still refused, by the column-limited UPDATE grant (0049). This fails if a later migration grants
// table-wide UPDATE on change_requests.
func TestZoneMarksNeedTheColumnGrant(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	const id = "00000000-0000-0000-0000-0000000000f1"
	for _, q := range []string{
		changeInsertSQL(id, "btc_writeoff", woPayload("bcd-f", "ff:0", 5), nil),
		`UPDATE change_requests SET status = 'approved'`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	c := as(t, pool, core)
	for _, set := range []string{
		`zone_verdict_at = now()`,
		`zone_verdict_operators = ARRAY['alice','bob']`,
		`zone_verdict_kid = 'zone-1'`,
		`zone_verdict_sig = decode(repeat('ab', 64), 'hex')`,
		`zone_applied_at = now()`,
		`apply_error = 'forged'`,
	} {
		tx, err := c.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('qv.zone_writeoff_mark', $1, true)`, id); err != nil {
			t.Fatalf("qv_core cannot even set the setting (it can today; the grant is the guard): %v", err)
		}
		_, err = tx.Exec(ctx, `UPDATE change_requests SET `+set+` WHERE id = '`+id+`'`)
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != "42501" {
			t.Errorf("qv_core with qv.zone_writeoff_mark set: SET %s: err = %v, want permission denied (the column grant)", set, err)
		}
		_ = tx.Rollback(ctx)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM change_requests WHERE id = $1 AND zone_applied_at IS NULL AND apply_error IS NULL AND zone_verdict_sig IS NULL`, id).Scan(&n); err != nil || n != 1 {
		t.Fatalf("the change was marked: %d %v", n, err)
	}
}
