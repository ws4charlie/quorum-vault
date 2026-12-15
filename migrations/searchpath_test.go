package migrations_test

import (
	"context"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
)

// pinned is the search_path every SECURITY DEFINER function, and every function of the gate-change withdrawal path, runs with (V16d): a caller's search_path
// cannot put another object in front of the ones the function names.
const pinned = "search_path=pg_catalog, public, pg_temp"

// definerGaps are older SECURITY DEFINER functions whose path is pinned but without pg_temp last (Postgres then searches pg_temp FIRST). Reported to the lead in
// V16d, not changed here. A new definer may not join this list: the test fails for any definer not pinned exactly, other than these.
var definerGaps = map[string]string{
	"outbox_prune": "search_path=pg_catalog, public", // 0025
}

func TestDefinerFunctionsPinSearchPath(t *testing.T) {
	pool := dbtest.New(t)
	rows, err := pool.Query(context.Background(), `SELECT p.proname, p.prosecdef, coalesce(array_to_string(p.proconfig, ';'), '')
		FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
		WHERE n.nspname = 'public' AND (p.prosecdef OR p.proname IN ('gate_change_superseded', 'gate_change_withdrawals_guard', 'gate_change_payload_version', 'withdraw_superseded_gate_change', 'gate_change_in_force'))`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var name, cfg string
		var definer bool
		if err := rows.Scan(&name, &definer, &cfg); err != nil {
			t.Fatal(err)
		}
		seen[name] = true
		if want, ok := definerGaps[name]; ok && definer {
			if cfg != want {
				t.Errorf("%s runs with %q; the known gap was %q: pin it to %q and drop it from definerGaps", name, cfg, want, pinned)
			}
			continue
		}
		if cfg != pinned {
			t.Errorf("%s (definer %v) runs with %q, want %q", name, definer, cfg, pinned)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"gate_change_superseded", "gate_change_withdrawals_guard", "gate_change_payload_version", "withdraw_superseded_gate_change", "gate_change_in_force", "outbox_prune"} {
		if !seen[n] {
			t.Errorf("function %s not found: the check did not see the schema", n)
		}
	}
}
