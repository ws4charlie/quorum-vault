package db_test

import (
	"context"
	"strings"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
)

// PC1 (migration 0065): the zone's verdict on a parked_release is written only by zone_parked_mark, which only the gateway's role may call; the core and the
// worker cannot call it, and even the owner's plain UPDATE of the markers is refused. The view lists only approved, unmarked parked_release changes, for the
// gateway only. parked_resolutions: the gateway cannot write it, and the core's insert is refused before the zone's verified mark.
func TestZoneParkedMarkRules(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	pk, wo := "00000000-0000-0000-0000-0000000000d1", "00000000-0000-0000-0000-0000000000d2"
	for _, q := range []string{
		changeInsertSQL(pk, "parked_release", `{}`, nil),
		changeInsertSQL(wo, "btc_writeoff", `{}`, nil),
		`UPDATE change_requests SET status = 'approved'`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	var listed []string
	rows, err := as(t, pool, gateway).Query(ctx, `SELECT id::text FROM zone_parked_changes`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id string
		_ = rows.Scan(&id)
		listed = append(listed, id)
	}
	rows.Close()
	if strings.Join(listed, ",") != pk {
		t.Fatalf("zone_parked_changes: %v", listed)
	}
	for _, s := range []service{core, worker} {
		denied(t, as(t, pool, s), s.role, `SELECT id FROM zone_parked_changes`)
		denied(t, as(t, pool, s), s.role, `SELECT zone_parked_mark('`+pk+`', true, NULL`+verdictArgs+`)`)
		denied(t, as(t, pool, s), s.role, `UPDATE change_requests SET zone_verdict_sig = '\x00' WHERE id = '`+pk+`'`)
	}
	denied(t, as(t, pool, gateway), gateway.role, `INSERT INTO parked_resolutions (change_id, owner_kind, owner_id, chain, action, reason, tracks) VALUES ('`+pk+`', 'batch', 'B1', 'btc', 'cancel', 'parked: x', ARRAY['batch:B1'])`)
	if _, err := as(t, pool, core).Exec(ctx, `INSERT INTO parked_resolutions (change_id, owner_kind, owner_id, chain, action, reason, tracks) VALUES ('`+pk+`', 'batch', 'B1', 'btc', 'cancel', 'parked: x', ARRAY['batch:B1'])`); err == nil ||
		!strings.Contains(err.Error(), "not approved and verified by the zone") {
		t.Errorf("core insert before the mark: %v", err)
	}
	// the insert guard runs as qv_core and reads the owner through parked_owner_reason: the core may call it (an e2e found the grant missing: the tests
	// here ran the guard only as far as the change check), the gateway and the worker may not
	var r string
	if err := as(t, pool, core).QueryRow(ctx, `SELECT parked_owner_reason('batch', 'B1', 'btc')`).Scan(&r); err != nil || r != "" {
		t.Errorf("the core calls parked_owner_reason: %q %v", r, err)
	}
	for _, s := range []service{gateway, worker} {
		denied(t, as(t, pool, s), s.role, `SELECT parked_owner_reason('batch', 'B1', 'btc')`)
	}
	// the worker reads and ends resolutions (ParkedResolve's activities, the park guard) but never creates one
	if _, err := as(t, pool, worker).Exec(ctx, `SELECT count(*) FROM parked_resolutions`); err != nil {
		t.Errorf("the worker reads parked_resolutions: %v", err)
	}
	if _, err := as(t, pool, worker).Exec(ctx, `UPDATE parked_resolutions SET result = 'x', updated_at = now() WHERE owner_id = 'none'`); err != nil {
		t.Errorf("the worker ends a resolution: %v", err)
	}
	denied(t, as(t, pool, worker), worker.role, `INSERT INTO parked_resolutions (change_id, owner_kind, owner_id, chain, action, reason, tracks) VALUES ('`+pk+`', 'batch', 'B1', 'btc', 'cancel', 'parked: x', ARRAY['batch:B1'])`)
	denied(t, as(t, pool, worker), worker.role, `UPDATE parked_resolutions SET reason = 'x' WHERE owner_id = 'none'`)
	for _, q := range []string{
		`UPDATE change_requests SET zone_applied_at = now() WHERE id = '` + pk + `'`,
		`UPDATE change_requests SET zone_verdict_sig = decode(repeat('ab', 64), 'hex') WHERE id = '` + pk + `'`,
	} {
		if _, err := pool.Exec(ctx, q); err == nil || !strings.Contains(err.Error(), "zone_parked_mark") {
			t.Errorf("owner: %s: %v", q, err)
		}
	}
	// the write-off's flag does not open a parked_release, nor the other way round
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = tx.Exec(ctx, `SELECT set_config('qv.zone_writeoff_mark', $1, true)`, pk)
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET zone_applied_at = now() WHERE id = '`+pk+`'`); err == nil {
		t.Error("the write-off flag marked a parked_release")
	}
	_ = tx.Rollback(ctx)
	// one verified mark needs two operators; the gateway marks once
	g := as(t, pool, gateway)
	if _, err := g.Exec(ctx, `SELECT zone_parked_mark('`+pk+`', true, NULL, now(), ARRAY['alice'], 'zone-1', decode(repeat('ab', 64), 'hex'))`); err == nil {
		t.Error("a verified mark with one operator")
	}
	if _, err := g.Exec(ctx, `SELECT zone_parked_mark('`+wo+`', true, NULL`+verdictArgs+`)`); err != nil {
		t.Fatal(err)
	}
	var marked bool
	if err := g.QueryRow(ctx, `SELECT zone_parked_mark('`+wo+`', true, NULL`+verdictArgs+`)`).Scan(&marked); err != nil || marked {
		t.Errorf("zone_parked_mark marked a btc_writeoff: %v %v", marked, err)
	}
	for i := 0; i < 2; i++ {
		if err := g.QueryRow(ctx, `SELECT zone_parked_mark('`+pk+`', true, NULL`+verdictArgs+`)`).Scan(&marked); err != nil || marked != (i == 0) {
			t.Errorf("mark %d: %v %v", i, marked, err)
		}
	}
}

func TestParkedFunctionsPinSearchPath(t *testing.T) {
	pool := dbtest.New(t)
	for _, fn := range []string{"zone_parked_mark", "parked_owner_reason", "parked_resolutions_insert_guard", "parked_resolutions_update_guard"} {
		var cfg string
		if err := pool.QueryRow(context.Background(), `SELECT COALESCE(array_to_string(proconfig, ';'), '') FROM pg_proc WHERE proname = $1`, fn).Scan(&cfg); err != nil {
			t.Fatal(fn, err)
		}
		if cfg != "search_path=pg_catalog, public, pg_temp" {
			t.Errorf("%s: proconfig %q", fn, cfg)
		}
	}
}
