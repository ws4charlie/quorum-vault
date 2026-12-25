package custody

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/pki"
	"github.com/ws4charlie/quorum-vault/internal/pki/pkitest"
)

// PC1-fix3 (P1): the parked resolution as the services really run it, for every owner kind: the proposal and the apply as qv_core (the owner locked FOR
// UPDATE, its reason set to "resolving"), ParkedResolve's activities as qv_worker (read the resolution, record a park on it, end it and put the reason
// back). Each connects the way the service does, with its own certificate, so a missing grant fails here (the other tests run as the owner).
func TestParkedResolutionAsTheRealRoles(t *testing.T) {
	for _, kind := range change.ParkedOwnerKinds {
		t.Run(kind, func(t *testing.T) {
			e := newPrEnv(t)
			owner := e.s.Pool
			corePool, workerPool := rolePool(t, owner, "core", dbtest.RoleCore), rolePool(t, owner, "worker", dbtest.RoleWorker)
			defer func() { e.s.Pool = owner }()
			status := "broadcast"
			if kind == OwnerKindBatch {
				status = "signing"
			}
			e.owner(kind, "o1", status, reasonRow1)
			table, col, _, _ := ownerTable(kind)
			// fix3a: the grant on the five move tables is the reason and updated_at only: qv_core still cannot change their status (or anything else)
			if kind != "withdrawal" && kind != OwnerKindBatch {
				for _, set := range []string{"status = status", "chain = chain"} {
					_, err := corePool.Exec(e.ctx, `UPDATE `+table+` SET `+set+` WHERE false`)
					var pe *pgconn.PgError
					if !errors.As(err, &pe) || pe.Code != "42501" {
						t.Fatalf("qv_core: UPDATE %s SET %s: %v, want permission denied", table, set, err)
					}
				}
			}

			// qv_core: the proposal (the route; RequestParkedRelease reads the owner with its row lock)
			e.s.Pool = corePool
			code, out := e.post(kind, "o1", "cancel", "rk-"+kind, map[string]any{"note": "INC-9"})
			if code != 201 {
				t.Fatalf("propose as qv_core: %d %v", code, out)
			}
			cid := out["change"].(string)
			// the approvals and the zone's verdict (the gateway's function) as the test's owner
			e.s.Pool = owner
			pk := &pkEnv{woEnv: e.woEnv, change: cid}
			pk.approve("bob", "carol")
			pk.mark(true, []string{"bob", "carol"}, time.Now().UTC().Truncate(time.Second), e.vkey, pk.goodVerdict([]string{"bob", "carol"}))
			// qv_core: the apply (the owner locked, its reason set to resolving, the resolution inserted)
			e.s.Pool = corePool
			if got, err := e.s.ApplyParkedRelease(e.ctx, cid); err != nil || got != ParkedApplied {
				t.Fatalf("apply as qv_core: %s %v", got, err)
			}
			// qv_worker: ParkedResolve's activities
			e.s.Pool = workerPool
			st, err := e.s.GetResolution(e.ctx, cid)
			if err != nil || !st.Open || !st.Resolving || st.OwnerKind != kind {
				t.Fatalf("LoadResolution as qv_worker: %+v %v", st, err)
			}
			if err := e.s.park(e.ctx, kind, "o1", "the cancel stopped (e2e)"); err != nil {
				t.Fatalf("park as qv_worker: %v", err)
			}
			if err := e.s.EndResolution(e.ctx, cid, ResolutionRefused, "refused by the test"); err != nil {
				t.Fatalf("EndResolution as qv_worker: %v", err)
			}
			e.s.Pool = owner
			if r := e.reasonOf(table, col, "o1"); !strings.HasPrefix(r, reasonRow1) || !strings.Contains(r, "refused") {
				t.Fatalf("the owner's reason after the end: %q", r)
			}
		})
	}
}

// rolePool connects as the service's own role with its certificate (as internal/db's role tests do).
func rolePool(t *testing.T, owner *pgxpool.Pool, cert, role string) *pgxpool.Pool {
	t.Helper()
	dsn := pkitest.WithCert(dbtest.ServiceDSN(t, dbtest.DSN(owner), role), pki.ZoneBusiness, cert, pki.ZoneBusiness)
	p, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}
