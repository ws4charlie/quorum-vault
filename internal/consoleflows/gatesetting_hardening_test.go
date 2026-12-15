package consoleflows

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ws4charlie/quorum-vault/internal/custody"
	"github.com/ws4charlie/quorum-vault/internal/flow"
)

// V16d. The superseded-change withdrawal (migrations 0054, 0055) as production runs it: the definer function owned by a role that is NOT a superuser (CloudNativePG's
// initdb owner), the callers under their own roles, and a change whose payload version is malformed.

// testOwner is a plain role (no superuser, no BYPASSRLS) that takes over what the migration owner owns for the withdrawal, so FORCE ROW LEVEL SECURITY on
// zone_status binds the definer function as it does in kind and production. Roles are cluster-wide: it is made once and kept.
const testOwner = "qv_test_plain_owner"

// asPlainOwner hands the objects of the withdrawal path to testOwner in this test's database, and the migration owner's own policies on zone_status with them
// (the definer reads the gateway's row only through such a policy: if the migrations lacked it, nothing is moved and the function sees no row).
func asPlainOwner(t *testing.T, r *roleRig) {
	t.Helper()
	ctx := context.Background()
	_, err := r.pool.Exec(ctx, fmt.Sprintf(`CREATE ROLE %s NOLOGIN NOSUPERUSER NOBYPASSRLS`, testOwner))
	var pe *pgconn.PgError
	if err != nil && !(errors.As(err, &pe) && (pe.Code == "42710" || pe.Code == "23505")) { // made by an earlier test (or one running beside this one)
		t.Fatal(err)
	}
	var policies []string
	rows, err := r.pool.Query(ctx, `SELECT policyname FROM pg_policies WHERE schemaname = 'public' AND tablename = 'zone_status' AND current_user::name = ANY (roles)`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			t.Fatal(err)
		}
		policies = append(policies, p)
	}
	rows.Close()
	stmts := []string{
		`ALTER TABLE change_requests OWNER TO ` + testOwner,
		`ALTER TABLE zone_status OWNER TO ` + testOwner,
		`ALTER TABLE gate_change_withdrawals OWNER TO ` + testOwner,
		`ALTER FUNCTION withdraw_superseded_gate_change(uuid) OWNER TO ` + testOwner,
		`ALTER FUNCTION gate_change_superseded(uuid) OWNER TO ` + testOwner,
		`ALTER FUNCTION gate_change_payload_version(jsonb) OWNER TO ` + testOwner,
		`ALTER FUNCTION gate_change_withdrawals_guard() OWNER TO ` + testOwner,
	}
	for _, p := range policies {
		stmts = append(stmts, fmt.Sprintf(`ALTER POLICY %q ON zone_status TO %s`, p, testOwner))
	}
	// the tables' triggers run as the caller of the statement that fires them, here the owner: it calls what they call
	stmts = append(stmts, `GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO `+testOwner, `GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO `+testOwner)
	for _, s := range stmts {
		if _, err := r.pool.Exec(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	var super, bypass bool
	if err := r.pool.QueryRow(ctx, `SELECT r.rolsuper, r.rolbypassrls FROM pg_proc f JOIN pg_roles r ON r.oid = f.proowner WHERE f.proname = 'withdraw_superseded_gate_change'`).Scan(&super, &bypass); err != nil {
		t.Fatal(err)
	}
	if super || bypass {
		t.Fatalf("the definer's owner is a superuser (%v) or bypasses RLS (%v)", super, bypass)
	}
}

// Item 2: with a plain owner both withdrawal paths still work: the core's approval (qv_core) and the worker's await_approval (qv_worker).
func TestSupersededWithdrawalWithAPlainOwner(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T, key string) (*roleRig, *flow.Flow, custody.Change) {
		r := newRoleRig(t)
		asPlainOwner(t, r)
		r.zone(t, 1, "gateway", "cosigner-b", "cosigner-c")
		f := r.until(t, r.start(t, "carol", key).ID, waitingAt("await_approval"))
		c := r.changeOf(t, f)
		r.zone(t, 2, "gateway")
		return r, f, c
	}
	failedWith := func(t *testing.T, f *flow.Flow, want string) {
		t.Helper()
		if st := f.Steps[1]; st.ErrorCode == nil || *st.ErrorCode != want {
			t.Fatalf("await_approval %+v, want %s", st, want)
		}
	}
	t.Run("approval (core)", func(t *testing.T) {
		r, f, c := setup(t, "k-own-1")
		if _, err := r.svc.AddChangeApproval(ctx, c.ID, custody.ChangeApproval{Actor: "eve", Signature: make([]byte, 64)}); !errors.Is(err, custody.ErrGateChangeSuperseded) {
			t.Fatalf("approval of a superseded change with a plain owner: %v", err)
		}
		if r.withdrawals(t, c.ID) != 1 {
			t.Fatalf("%d withdrawal rows", r.withdrawals(t, c.ID))
		}
		failedWith(t, r.until(t, f.ID, status(flow.FlowFailed)), "setting_superseded")
	})
	t.Run("await_approval (worker)", func(t *testing.T) {
		r, f, c := setup(t, "k-own-2")
		failedWith(t, r.until(t, f.ID, status(flow.FlowFailed)), "setting_superseded")
		if got, _ := r.svc.GetChange(ctx, c.ID); got.Status != custody.ChangeCancelled || r.withdrawals(t, c.ID) != 1 {
			t.Fatalf("change %s with %d withdrawal rows", got.Status, r.withdrawals(t, c.ID))
		}
	})
}

// Item 3: a pending gate_setting change whose payload version is not a whole number (the core never stores one; here it is forced past the triggers) is not
// superseded, whatever the gateway reports: the function returns NULL for both roles, the approval is recorded, and the worker's flow keeps waiting without an error.
func TestSupersededWithdrawalMalformedVersion(t *testing.T) {
	ctx := context.Background()
	for i, bad := range []string{`"2"`, `2.5`, `-3`, `99999999999999999999`, `null`} {
		t.Run(bad, func(t *testing.T) {
			r := newRoleRig(t)
			r.zone(t, 1, "gateway", "cosigner-b", "cosigner-c")
			f := r.until(t, r.start(t, "carol", fmt.Sprintf("k-bad-%d", i)).ID, waitingAt("await_approval"))
			c := r.changeOf(t, f)
			tx, err := r.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil { // past the immutability trigger, as a row from elsewhere would be
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `UPDATE change_requests SET payload = jsonb_set(payload, '{version}', $2::jsonb) WHERE id = $1`, c.ID, bad); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			r.zone(t, 1_000_000, "gateway")
			for _, p := range []struct {
				name string
				q    func() (*int64, error)
			}{
				{"core", func() (*int64, error) {
					var v *int64
					return v, r.core.QueryRow(ctx, `SELECT withdraw_superseded_gate_change($1::uuid)`, c.ID).Scan(&v)
				}},
				{"worker", func() (*int64, error) {
					var v *int64
					return v, r.worker.QueryRow(ctx, `SELECT withdraw_superseded_gate_change($1::uuid)`, c.ID).Scan(&v)
				}},
			} {
				if v, err := p.q(); err != nil || v != nil {
					t.Fatalf("%s: %v %v", p.name, v, err)
				}
			}
			// the worker polls await_approval a few times: no error, still waiting
			for k := 0; k < 10; k++ {
				if _, err := r.e.Once(ctx); err != nil {
					t.Fatal(err)
				}
			}
			r.until(t, f.ID, waitingAt("await_approval"))
			got, err := flow.Get(ctx, r.pool, org, f.ID)
			if err != nil {
				t.Fatal(err)
			}
			if st := got.Steps[1]; st.ErrorCode != nil || st.ErrorMsg != nil {
				t.Fatalf("await_approval recorded an error: %+v", st)
			}
			// the core records the approval: not withdrawn
			r.approve(t, c.ID, "eve")
			if ch, _ := r.svc.GetChange(ctx, c.ID); ch.Status != custody.ChangePending || len(ch.Approvals) != 1 || r.withdrawals(t, c.ID) != 0 {
				t.Fatalf("change %s with %d approvals, %d withdrawal rows", ch.Status, len(ch.Approvals), r.withdrawals(t, c.ID))
			}
		})
	}
}

// V16d fix1: an APPROVED change whose payload version is malformed (forced past the triggers) is never in force (gate_change_in_force, 0056), whatever the zone
// reports: the worker's await_apply keeps waiting without an error (it raised 22P02 on every poll), GateProgress reads, and MarkGateChangeApplied says ErrNotYet.
func TestAwaitApplyMalformedVersion(t *testing.T) {
	ctx := context.Background()
	for i, bad := range []string{`"2"`, `2.5`, `99999999999999999999`} {
		t.Run(bad, func(t *testing.T) {
			r := newRoleRig(t)
			r.zone(t, 1, "gateway", "cosigner-b", "cosigner-c")
			f := r.until(t, r.start(t, "carol", fmt.Sprintf("k-apply-bad-%d", i)).ID, waitingAt("await_approval"))
			c := r.changeOf(t, f)
			r.approve(t, c.ID, "eve", "alice")
			r.until(t, f.ID, waitingAt("await_apply"))
			tx, err := r.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, q := range []string{`SET LOCAL session_replication_role = replica`, `UPDATE change_requests SET payload = jsonb_set(payload, '{version}', '` + bad + `'::jsonb) WHERE id = '` + c.ID + `'`} {
				if _, err := tx.Exec(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := r.pool.Exec(ctx, `SELECT zone_gate_change_mark($1::uuid, true, NULL)`, c.ID); err != nil { // the gateway handed it over
				t.Fatal(err)
			}
			r.zone(t, 1_000_000, "gateway", "cosigner-b", "cosigner-c")
			for k := 0; k < 10; k++ {
				if _, err := r.e.Once(ctx); err != nil {
					t.Fatal(err)
				}
			}
			got := r.until(t, f.ID, waitingAt("await_apply"))
			if st := got.Steps[2]; st.ErrorCode != nil || st.ErrorMsg != nil {
				t.Fatalf("await_apply recorded an error: %+v", st)
			}
			p, err := r.wsvc.GateProgress(ctx, c.ID)
			if err != nil || p.InForce || !p.HandedOver || p.Status != custody.ChangeApproved {
				t.Fatalf("progress as the worker: %+v %v", p, err)
			}
			if err := r.wsvc.MarkGateChangeApplied(ctx, c.ID); !errors.Is(err, custody.ErrNotYet) {
				t.Fatalf("mark applied as the worker: %v", err)
			}
		})
	}
}
