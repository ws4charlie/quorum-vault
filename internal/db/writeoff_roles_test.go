package db_test

import (
	"context"
	"strings"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
)

// btc_writeoffs (migration 0060): only the core writes it, once (no update, no delete, not even by the owner); nobody else reads it. The change state machine
// lets an approved btc_writeoff end cancelled (a failed apply re-check), and moves it to applied only together with its write-off row; other kinds keep
// approved -> applied | expired.
func TestBTCWriteoffsGrantsAndChangeRules(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	for _, q := range []string{
		`INSERT INTO assets (chain, symbol, decimals, min_deposit) VALUES ('btc-r', 'BTC', 8, 1000)`,
		`INSERT INTO ledger_accounts (id, kind, chain, asset, allow_negative) VALUES ('hot:r', 'hot', 'btc-r', 'BTC', true), ('loss:btc-r:BTC', 'loss', 'btc-r', 'BTC', true)`,
		`INSERT INTO ledger_txns (id, kind) VALUES ('writeoff:bcd-r', 'transfer'), ('writeoff:bcd-s', 'transfer'), ('other:bcd-t', 'transfer')`,
		`INSERT INTO btc_books_chain_diffs (id, chain, outpoint, kind, source, status, resolution, resolved_by, reason, resolved_at)
		 VALUES ('bcd-r', 'btc-r', 'aa:0', 'row_gone_no_attempt', 'reconcile', 'resolved', 'spent', 'a', 'r', now()),
		        ('bcd-s', 'btc-r', 'bb:0', 'row_gone_no_attempt', 'reconcile', 'resolved', 'spent', 'a', 'r', now()),
		        ('bcd-t', 'btc-r', 'cc:0', 'row_gone_no_attempt', 'reconcile', 'resolved', 'spent', 'a', 'r', now())`,
		changeInsertSQL("00000000-0000-0000-0000-0000000000a1", "btc_writeoff", `{}`, nil),
		changeInsertSQL("00000000-0000-0000-0000-0000000000a2", "btc_writeoff", `{}`, nil),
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
	allowed(t, c, core.role, `INSERT INTO btc_writeoffs (record_id, change_id, ledger_txn, chain, outpoint, value, account) VALUES ('bcd-r', '00000000-0000-0000-0000-0000000000a1', 'writeoff:bcd-r', 'btc-r', 'aa:0', 5, 'hot:r')`)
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
		if _, err := c.Exec(ctx, q); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("core: %s: err = %v, want %q", q, err, want)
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

// VW1-fix1 nit: the trigger functions 0060 defines run with the pinned search_path of 0055 (pg_catalog, public, pg_temp). The CREATE OR REPLACE of
// change_requests_immutable would otherwise have reset any setting it had.
func TestBTCWriteoffTriggerFunctionsPinSearchPath(t *testing.T) {
	pool := dbtest.New(t)
	for _, fn := range []string{"btc_writeoffs_append_only", "change_requests_immutable"} {
		var cfg string
		if err := pool.QueryRow(context.Background(), `SELECT COALESCE(array_to_string(proconfig, ';'), '') FROM pg_proc WHERE proname = $1`, fn).Scan(&cfg); err != nil {
			t.Fatal(fn, err)
		}
		if cfg != "search_path=pg_catalog, public, pg_temp" {
			t.Errorf("%s: proconfig %q", fn, cfg)
		}
	}
}
