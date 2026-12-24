package db_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/db"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	gateway_pkg "github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/pki"
	"github.com/ws4charlie/quorum-vault/internal/pki/pkitest"
)

// These tests connect the way the services do: a login as the service's own role, with the service's own certificate, against the real
// Postgres server whose pg_ident map is in deploy/postgres. SET ROLE from the owner would not test the map.

type service struct{ cert, role string }

var (
	core    = service{"core", dbtest.RoleCore}
	worker  = service{"worker", dbtest.RoleWorker}
	relay   = service{"relay", dbtest.RoleRelay}
	archive = service{"archiver", dbtest.RoleArchive}
	gateway = service{"gateway-link", "qv_gateway"}
	all     = []service{core, worker, relay, archive, gateway}
)

func connect(t *testing.T, pool *pgxpool.Pool, s service) (*pgx.Conn, error) {
	t.Helper()
	var dsn string
	if s == gateway {
		dbtest.GatewayLogin(t)
		dsn = dbtest.GatewayJobsDSN(dbtest.DSN(pool))
	} else {
		dsn = pkitest.WithCert(dbtest.ServiceDSN(t, dbtest.DSN(pool), s.role), pki.ZoneBusiness, s.cert, pki.ZoneBusiness)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := pgx.Connect(ctx, dsn)
	if err == nil {
		t.Cleanup(func() { c.Close(context.Background()) })
	}
	return c, err
}

func as(t *testing.T, pool *pgxpool.Pool, s service) *pgx.Conn {
	t.Helper()
	c, err := connect(t, pool, s)
	if err != nil {
		t.Fatalf("connect as %s with certificate %s: %v", s.role, s.cert, err)
	}
	return c
}

// denied runs q and wants SQLSTATE 42501 (insufficient_privilege).
func denied(t *testing.T, c *pgx.Conn, who, q string) {
	t.Helper()
	_, err := c.Exec(context.Background(), q)
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "42501" {
		t.Errorf("%s: %s: err = %v, want permission denied", who, q, err)
	}
}

func allowed(t *testing.T, c *pgx.Conn, who, q string) {
	t.Helper()
	if _, err := c.Exec(context.Background(), q); err != nil {
		t.Errorf("%s: %s: %v", who, q, err)
	}
}

// A certificate opens its own role and no other.
func TestCertificateMapsToOwnRoleOnly(t *testing.T) {
	pool := dbtest.New(t)
	for _, s := range all {
		as(t, pool, s).Close(context.Background())
	}
	for _, role := range []string{"qv", dbtest.RoleCore, dbtest.RoleWorker, dbtest.RoleRelay, "qv_gateway"} {
		// the relay's certificate may not become any role but its own
		if role == dbtest.RoleRelay {
			continue
		}
		dsn := pkitest.WithCert(dbtest.ServiceDSN(t, dbtest.DSN(pool), dbtest.RoleCore), pki.ZoneBusiness, "relay", pki.ZoneBusiness)
		dsn = db.Rewrite(dsn, role, "")
		if role == "qv_gateway" {
			dbtest.GatewayLogin(t)
		}
		if c, err := pgx.Connect(context.Background(), dsn); err == nil {
			c.Close(context.Background())
			t.Errorf("the relay certificate logged in as %s", role)
		}
	}
	// the owner role is the admin certificate's alone
	dsn := pkitest.WithCert(db.Rewrite(dbtest.DSN(pool), "qv", ""), pki.ZoneBusiness, "worker", pki.ZoneBusiness)
	if c, err := pgx.Connect(context.Background(), dsn); err == nil {
		c.Close(context.Background())
		t.Error("the worker certificate logged in as the owner role")
	}
}

// No service role can change the schema or the cluster, whatever it may read or write.
func TestServiceRolesCannotCreateAlterOrDrop(t *testing.T) {
	pool := dbtest.New(t)
	stmts := []string{
		`CREATE TABLE evil (a int)`,
		`CREATE TEMP TABLE evil (a int)`,
		`CREATE SCHEMA evil`,
		`CREATE FUNCTION evil() RETURNS int LANGUAGE sql AS 'SELECT 1'`,
		`CREATE INDEX evil ON ledger_entries (id)`,
		`CREATE TRIGGER evil BEFORE INSERT ON ledger_entries FOR EACH ROW EXECUTE FUNCTION ledger_entries_zero_sum()`,
		`ALTER TABLE withdrawals ADD COLUMN evil int`,
		`ALTER TABLE ledger_entries DISABLE TRIGGER ALL`,
		`ALTER TABLE ledger_entries OWNER TO qv_relay`,
		`DROP TABLE withdrawals`,
		`DROP TABLE schema_migrations`,
		`DROP TRIGGER ledger_entries_no_update_delete ON ledger_entries`,
		`DROP FUNCTION outbox_prune(interval, int)`,
		`TRUNCATE ledger_entries`,
		`CREATE ROLE evil LOGIN`,
		`ALTER ROLE qv_relay SUPERUSER`,
		`ALTER ROLE qv_core NOLOGIN`,
		`GRANT qv TO qv_core`,
		`SET ROLE qv`,
		`CREATE DATABASE evil`,
	}
	for _, s := range all {
		c := as(t, pool, s)
		for _, q := range stmts {
			_, err := c.Exec(context.Background(), q)
			var pe *pgconn.PgError
			if !errors.As(err, &pe) || (pe.Code != "42501" && !strings.Contains(pe.Message, "must be owner") && !strings.Contains(pe.Message, "permission denied")) {
				t.Errorf("%s: %s: err = %v, want permission denied", s.role, q, err)
			}
		}
	}
}

// The relay moves the outbox and the audit chain and cannot touch a ledger, a withdrawal or a job.
func TestRelayCannotRewriteTheLedger(t *testing.T) {
	pool := dbtest.New(t)
	c := as(t, pool, relay)
	for _, q := range []string{
		`UPDATE ledger_accounts SET id = id`,
		`UPDATE ledger_holds SET amount = amount`,
		`UPDATE withdrawals SET amount = amount`,
		`INSERT INTO ledger_entries (txn_id, account_id, amount) VALUES ('t', 'a', 1)`,
		`DELETE FROM ledger_entries`,
		`DELETE FROM withdrawals`,
		`SELECT * FROM withdrawals`,
		`SELECT * FROM ledger_entries`,
		`SELECT * FROM sign_jobs`,
		`UPDATE sign_jobs SET chain = chain`,
		`SELECT * FROM evm_nonces`,
		`UPDATE evm_nonces SET next_nonce = 0`,
		`INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload) VALUES ('x','p','k','c','{}','\x01','{}')`,
		// an outbox row is immutable apart from its two timestamps, and nobody deletes one by hand
		`UPDATE outbox SET payload = '{}'`,
		`UPDATE outbox SET topic = 'x'`,
		`DELETE FROM outbox`,
		`INSERT INTO outbox (id, topic, key, payload) VALUES (gen_random_uuid(), 't', 'k', '{}')`,
		`UPDATE audit_log SET actor = 'x'`,
		`DELETE FROM audit_log`,
		`TRUNCATE audit_log`,
	} {
		_, err := c.Exec(context.Background(), q)
		var pe *pgconn.PgError
		// the audit trigger may answer before the privilege check only for statements the relay may start; the rest must be a privilege error
		if !errors.As(err, &pe) || pe.Code != "42501" {
			if strings.HasPrefix(q, "UPDATE audit_log") || strings.HasPrefix(q, "DELETE FROM audit_log") || strings.HasPrefix(q, "TRUNCATE audit_log") {
				// not allowed either way: UPDATE/DELETE/TRUNCATE are not granted
				t.Errorf("relay: %s: err = %v, want permission denied", q, err)
				continue
			}
			t.Errorf("relay: %s: err = %v, want permission denied", q, err)
		}
	}
	// what it does need
	allowed(t, c, "relay", `SELECT count(*) FROM outbox`)
	allowed(t, c, "relay", `UPDATE outbox SET published_at = now() WHERE false`)
	allowed(t, c, "relay", `UPDATE outbox SET chained_at = now() WHERE false`)
	allowed(t, c, "relay", `SELECT count(*) FROM audit_log`)
	allowed(t, c, "relay", `SELECT outbox_prune(interval '8 days', 10)`)
}

// The worker cannot prune the outbox, rewrite the audit chain, or take another role.
func TestWorkerCannotPruneOrChangeRoles(t *testing.T) {
	pool := dbtest.New(t)
	for _, s := range []service{core, worker, archive, gateway} {
		c := as(t, pool, s)
		denied(t, c, s.role, `SELECT outbox_prune(interval '8 days', 10)`)
	}
	for _, s := range []service{core, worker} {
		c := as(t, pool, s)
		for _, q := range []string{
			`SET ROLE qv_relay`, `SET ROLE qv`, `CREATE ROLE evil`, `DROP ROLE qv_relay`,
			`UPDATE outbox SET published_at = now()`, `SELECT * FROM outbox`, `DELETE FROM outbox`,
			`INSERT INTO audit_log (at, actor, type, payload, prev_hash, hash) VALUES (now(), 'x', 't', '{}', '\x00', '\x01')`,
			`UPDATE ledger_entries SET amount = 0`, `DELETE FROM ledger_entries`, `TRUNCATE ledger_entries`, `UPDATE ledger_txns SET id = id`, `DELETE FROM ledger_txns`,
		} {
			_, err := c.Exec(context.Background(), q)
			var pe *pgconn.PgError
			if !errors.As(err, &pe) || (pe.Code != "42501" && !strings.Contains(pe.Message, "permission denied") && !strings.Contains(pe.Message, "must be")) {
				t.Errorf("%s: %s: err = %v, want permission denied", s.role, q, err)
			}
		}
		if s == worker {
			denied(t, c, s.role, `SELECT * FROM audit_log`) // only core reads the chain (the verify endpoint)
		}
		if s == core {
			// the console's health reads the chain's lag (0038): three columns of the outbox, never what an event holds
			allowed(t, c, s.role, `SELECT count(*), min(created_at) FROM outbox WHERE topic = 'qv.audit' AND chained_at IS NULL`)
			denied(t, c, s.role, `SELECT payload FROM outbox`)
			// the console's pending signatures: only unchained gate.request events of the audit topic, with real rows to tell
			if _, err := pool.Exec(context.Background(), `INSERT INTO outbox (id, topic, key, payload, chained_at) VALUES
				(gen_random_uuid(), 'qv.audit', 'p-open', '{"type":"gate.request"}', NULL),
				(gen_random_uuid(), 'qv.audit', 'p-done', '{"type":"gate.request"}', now()),
				(gen_random_uuid(), 'qv.audit', 'p-other', '{"type":"withdrawal.requested"}', NULL),
				(gen_random_uuid(), 'other.topic', 'p-topic', '{"type":"gate.request"}', NULL)`); err != nil {
				t.Fatal(err)
			}
			var keys []string
			rows, err := c.Query(context.Background(), `SELECT key FROM gate_request_pending WHERE key LIKE 'p-%' ORDER BY key`)
			if err != nil {
				t.Fatalf("core reads the pending view: %v", err)
			}
			for rows.Next() {
				var k string
				_ = rows.Scan(&k)
				keys = append(keys, k)
			}
			rows.Close()
			if strings.Join(keys, ",") != "p-open" {
				t.Errorf("the view shows %v, want only the unchained gate.request event of the audit topic", keys)
			}
			denied(t, c, s.role, `SELECT payload FROM outbox WHERE payload->>'type' = 'gate.request'`)
			denied(t, c, s.role, `SELECT key FROM outbox`)
		} else {
			denied(t, c, s.role, `SELECT count(*) FROM outbox WHERE chained_at IS NULL`)
		}
		// the console's wallet balance cache (0041): the worker fills it, the core reads it, nobody else sees it
		switch s {
		case worker:
			allowed(t, c, s.role, `INSERT INTO wallet_balances (address, asset, amount, as_of_block) VALUES ('0xr', 'ETH', 1, 1) ON CONFLICT (address, asset) DO UPDATE SET amount = 2`)
			allowed(t, c, s.role, `DELETE FROM wallet_balances WHERE address = '0xr'`)
		case core:
			allowed(t, c, s.role, `SELECT count(*) FROM wallet_balances`)
			denied(t, c, s.role, `INSERT INTO wallet_balances (address, asset, amount, as_of_block) VALUES ('0xr', 'ETH', 1, 1)`)
			denied(t, c, s.role, `UPDATE wallet_balances SET amount = 0`)
		default:
			denied(t, c, s.role, `SELECT count(*) FROM wallet_balances`)
		}
		// the Gate clients' certificates (0042): the core notes them, the worker reads them for its metric and daily check
		switch s {
		case core:
			allowed(t, c, s.role, `INSERT INTO gate_clients (name, cert_not_before, cert_not_after, last_call_at) VALUES ('r', now(), now(), now()) ON CONFLICT (name) DO UPDATE SET last_call_at = now()`)
			denied(t, c, s.role, `DELETE FROM gate_clients`)
		case worker:
			allowed(t, c, s.role, `SELECT count(*) FROM gate_clients`)
			denied(t, c, s.role, `INSERT INTO gate_clients (name, cert_not_before, cert_not_after, last_call_at) VALUES ('w', now(), now(), now())`)
		default:
			denied(t, c, s.role, `SELECT count(*) FROM gate_clients`)
		}
		// change requests (0044): only the core creates, reads and moves them; nobody deletes one; the signed bytes never change
		switch s {
		case core:
			allowed(t, c, s.role, changeInsertSQL("00000000-0000-0000-0000-00000000c0de", "noop", `{}`, nil))
			allowed(t, c, s.role, `SELECT count(*) FROM change_requests`)
			cid := `WHERE id = '00000000-0000-0000-0000-00000000c0de'`
			refused := func(q, want string) {
				t.Helper()
				if _, err := c.Exec(context.Background(), q); err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("%s: %s: err = %v, want %q", s.role, q, err, want)
				}
			}
			// approvals: grow, or replace one's own entry, while pending; never shrink, reorder or change approver
			allowed(t, c, s.role, `UPDATE change_requests SET approvals = '[{"actor":"a","n":1}]' `+cid)
			allowed(t, c, s.role, `UPDATE change_requests SET approvals = '[{"actor":"a","n":2}]' `+cid) // a replaced their own
			allowed(t, c, s.role, `UPDATE change_requests SET approvals = '[{"actor":"a","n":2},{"actor":"b"}]' `+cid)
			refused(`UPDATE change_requests SET approvals = '[{"actor":"a","n":2}]' `+cid, "only grow")
			refused(`UPDATE change_requests SET approvals = '[]' `+cid, "only grow")
			refused(`UPDATE change_requests SET approvals = '[{"actor":"b"},{"actor":"a"}]' `+cid, "changed its approver")
			refused(`UPDATE change_requests SET approvals = '[{"actor":"x"},{"actor":"b"}]' `+cid, "changed its approver")
			refused(`UPDATE change_requests SET approvals = '{}' `+cid, "only grow")
			// status: pending -> approved | rejected | expired | cancelled; approved -> applied | expired
			refused(`UPDATE change_requests SET status = 'applied' `+cid, "may not move from pending to applied")
			allowed(t, c, s.role, `UPDATE change_requests SET status = 'approved' `+cid)
			refused(`UPDATE change_requests SET approvals = '[{"actor":"a"},{"actor":"b"},{"actor":"c"}]' `+cid, "only while the change is pending")
			refused(`UPDATE change_requests SET status = 'pending' `+cid, "may not move from approved to pending")
			refused(`UPDATE change_requests SET status = 'rejected' `+cid, "may not move from approved to rejected")
			allowed(t, c, s.role, `UPDATE change_requests SET status = 'applied' `+cid)
			for _, to := range []string{"pending", "approved", "rejected", "expired", "cancelled"} {
				refused(`UPDATE change_requests SET status = '`+to+`' `+cid, "may not move from applied to "+to)
			}
			allowed(t, c, s.role, `UPDATE change_requests SET updated_at = now() `+cid)
			denied(t, c, s.role, `DELETE FROM change_requests`)
			denied(t, c, s.role, `TRUNCATE change_requests`)
			for _, col := range []string{`payload = '{"x":1}'`, `canonical = '\x03'`, `hash = decode(repeat('01', 32), 'hex')`, `requested_by = 'me'`, `expires_at = now() + interval '9 days'`, `kind = 'other'`, `org = 'p'`} {
				q := `UPDATE change_requests SET ` + col + ` WHERE id = '00000000-0000-0000-0000-00000000c0de'`
				// the core's column grant (0049: UPDATE on status, approvals, updated_at only) refuses first, before any trigger runs: the stronger rule
				if _, err := c.Exec(context.Background(), q); err == nil || !strings.Contains(err.Error(), "permission denied for table change_requests") {
					t.Errorf("%s: UPDATE change_requests SET %s: err = %v, want the column grant to refuse (permission denied)", s.role, col, err)
				}
				// and the trigger, the second line, still refuses the same statement for a role that holds the privilege (the owner)
				if _, err := pool.Exec(context.Background(), q); err == nil || !strings.Contains(err.Error(), "only status, approvals and updated_at may change") {
					t.Errorf("owner: UPDATE change_requests SET %s: err = %v, want the immutability trigger to refuse", col, err)
				}
			}
		case worker:
			// 0046: the worker's flow proposes a change, reads it and may only move its status (the zone's rule for `applied` is in TestZoneApplierGrants)
			allowed(t, c, s.role, `SELECT count(*) FROM change_requests`)
			denied(t, c, s.role, `UPDATE change_requests SET payload = '{}'`)
			denied(t, c, s.role, `DELETE FROM change_requests`)
			denied(t, c, s.role, changeInsertSQL("00000000-0000-0000-0000-00000000c0df", "gate_setting", `{"version":3}`, nil)) // the worker proposes through change_propose, never by writing the table
		default:
			denied(t, c, s.role, `SELECT count(*) FROM change_requests`)
			denied(t, c, s.role, `INSERT INTO change_requests (id, org, kind, payload, canonical, hash, requested_by, created_at, expires_at, idempotency_key, request_hash)
				VALUES (gen_random_uuid(), 'o', 'noop', '{}', '\x01', decode(repeat('00', 32), 'hex'), 'r', now(), now() + interval '1 hour', 'k2', '\x02')`)
		}
		// what it does need
		allowed(t, c, s.role, `SELECT count(*) FROM schema_migrations`)
		allowed(t, c, s.role, `SELECT count(*) FROM ledger_entries`)
		allowed(t, c, s.role, `SELECT count(*) FROM withdrawals`)
		allowed(t, c, s.role, `SELECT count(*) FROM keysets`)
		allowed(t, c, s.role, `UPDATE keysets SET state = state WHERE false`)
		denied(t, c, s.role, `DELETE FROM keysets`)
		allowed(t, c, s.role, `INSERT INTO outbox (id, topic, key, payload) VALUES (gen_random_uuid(), 't', 'k', '{}')`)
		allowed(t, c, s.role, `INSERT INTO outbox (id, topic, key, payload) VALUES (gen_random_uuid(), 't', 'k', '{}') ON CONFLICT (id) DO NOTHING`)
	}
}

// The gateway's link role still sees the job queue and nothing else; the archiver's certificate opens nothing.
func TestRelayAndGatewayAndArchiverHaveNoKeysets(t *testing.T) {
	pool := dbtest.New(t)
	for _, s := range []service{relay, archive, gateway} {
		denied(t, as(t, pool, s), s.role, `SELECT * FROM keysets`)
	}
}

func TestGatewayLinkAndArchiverReachOnlyTheirOwn(t *testing.T) {
	pool := dbtest.New(t)
	g := as(t, pool, gateway)
	allowed(t, g, "gateway", `SELECT count(*) FROM sign_jobs`)
	allowed(t, g, "gateway", `UPDATE sign_jobs SET status = status`)
	for _, tbl := range tables(t, pool) {
		if tbl == "sign_jobs" {
			continue
		}
		denied(t, g, "gateway", `SELECT * FROM `+pgx.Identifier{tbl}.Sanitize())
	}
	a := as(t, pool, archive)
	for _, tbl := range tables(t, pool) {
		denied(t, a, "archiver", `SELECT * FROM `+pgx.Identifier{tbl}.Sanitize())
	}
}

// Every table is out of reach of every service role except where the matrix grants it: a table added later is closed until a migration opens it.
func TestNewTableIsClosedUntilGranted(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	for _, q := range []string{
		`CREATE TABLE later_table (id serial PRIMARY KEY, v text)`,
		`CREATE FUNCTION later_fn() RETURNS int LANGUAGE sql AS 'SELECT 1'`,
		`CREATE SEQUENCE later_seq`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range all {
		c := as(t, pool, s)
		denied(t, c, s.role, `SELECT * FROM later_table`)
		denied(t, c, s.role, `INSERT INTO later_table (v) VALUES ('x')`)
		denied(t, c, s.role, `SELECT later_fn()`)
		denied(t, c, s.role, `SELECT nextval('later_seq')`)
	}
	// and once a migration grants it, it opens
	if _, err := pool.Exec(ctx, `GRANT SELECT ON later_table TO qv_core`); err != nil {
		t.Fatal(err)
	}
	allowed(t, as(t, pool, core), "core", `SELECT * FROM later_table`)
	denied(t, as(t, pool, worker), "worker", `SELECT * FROM later_table`)
}

// Migrations are applied by the owner only; a service only checks.
func TestServicesCheckMigrationsButCannotApplyThem(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	for _, s := range []service{core, worker} {
		c := as(t, pool, s)
		sp := serviceConnPool(t, pool, s)
		if err := db.Check(ctx, sp); err != nil {
			t.Errorf("%s: Check on a migrated database: %v", s.role, err)
		}
		if err := db.Migrate(ctx, sp); err == nil {
			t.Errorf("%s: Migrate must fail for a role that cannot create", s.role)
		}
		_ = c
	}
	// a pending migration: the service refuses and names the file and the command
	if _, err := pool.Exec(ctx, `DELETE FROM schema_migrations WHERE name = '0030_service_roles.sql'`); err != nil {
		t.Fatal(err)
	}
	err := db.Check(ctx, serviceConnPool(t, pool, core))
	if err == nil || !strings.Contains(err.Error(), "0030_service_roles.sql") || !strings.Contains(err.Error(), "qv-migrate") {
		t.Fatalf("Check with a pending migration: err = %v, want it to name the file and qv-migrate", err)
	}
	// a database ahead of the binary
	if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations (name) VALUES ('0030_service_roles.sql'), ('9999_future.sql')`); err != nil {
		t.Fatal(err)
	}
	err = db.Check(ctx, serviceConnPool(t, pool, core))
	if err == nil || !strings.Contains(err.Error(), "9999_future.sql") {
		t.Fatalf("Check with an unknown migration: err = %v", err)
	}
}

func serviceConnPool(t *testing.T, pool *pgxpool.Pool, s service) *pgxpool.Pool {
	t.Helper()
	dsn := pkitest.WithCert(dbtest.ServiceDSN(t, dbtest.DSN(pool), s.role), pki.ZoneBusiness, s.cert, pki.ZoneBusiness)
	p, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func tables(t *testing.T, pool *pgxpool.Pool) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(), `SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		rows.Scan(&n)
		out = append(out, n)
	}
	return out
}

// zone_status (0043): the gateway upserts its OWN row with the very statement the gateway runs, and cannot write a cosigner's row, read a row, delete,
// or touch another table; the core reads; the worker and the others do not see it.
func TestZoneStatusGrants(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	g := as(t, pool, gateway)
	now := time.Now()
	v := int64(3)
	own := gateway_pkg.ZoneStatus{Name: "gateway", At: now, SettingVersion: &v, ApproverSeq: &v, KeysetSeq: &v, GateSetting: []byte(`{"version":3}`)}
	if err := gateway_pkg.UpsertZoneStatus(ctx, g, own); err != nil {
		t.Fatalf("the gateway's own row, with the gateway's statement: %v", err)
	}
	own.At = now.Add(-time.Hour)                                      // the gateway's own clock is not what is stored: the heartbeat is the database's time
	if err := gateway_pkg.UpsertZoneStatus(ctx, g, own); err != nil { // the update path of the upsert
		t.Fatalf("the gateway updating its own row: %v", err)
	}
	var forced bool
	if err := pool.QueryRow(ctx, `SELECT relforcerowsecurity FROM pg_class WHERE relname = 'zone_status'`).Scan(&forced); err != nil || !forced {
		t.Errorf("zone_status does not force row-level security (%v): the owner would bypass the policies", err)
	}
	var age float64
	if err := pool.QueryRow(ctx, `SELECT extract(epoch FROM now() - heartbeat) FROM zone_status WHERE name = 'gateway'`).Scan(&age); err != nil || age < 0 || age > 10 {
		t.Errorf("the gateway's heartbeat is %.0f s old (%v): it must be the database's time at the write, not the checker's clock", age, err)
	}
	for _, name := range []string{"cosigner-b", "cosigner-c"} {
		other := own
		other.Name = name
		if err := gateway_pkg.UpsertZoneStatus(ctx, g, other); err == nil {
			t.Errorf("the gateway wrote the row of %s", name)
		}
		// and the statements themselves, whatever the Go function checks: a cosigner's row by a plain INSERT is refused by the row policy
		if _, err := g.Exec(ctx, `INSERT INTO zone_status (name, heartbeat) VALUES ($1, now())`, name); err == nil {
			t.Errorf("a plain INSERT of the row of %s was accepted", name)
		}
	}
	denied(t, g, "gateway", `SELECT * FROM zone_status`)
	denied(t, g, "gateway", `SELECT name FROM zone_status`)
	denied(t, g, "gateway", `SELECT 1 FROM zone_status`)
	denied(t, g, "gateway", `SELECT gate_setting FROM zone_status`)
	denied(t, g, "gateway", `INSERT INTO zone_status (name, heartbeat) VALUES ('gateway', now()) ON CONFLICT (name) DO NOTHING`) // no ON CONFLICT: it would read the name
	denied(t, g, "gateway", `DELETE FROM zone_status`)
	denied(t, g, "gateway", `TRUNCATE zone_status`)
	// a cosigner's row put there by the owner: the gateway cannot change it either
	if _, err := pool.Exec(ctx, `INSERT INTO zone_status (name, heartbeat, setting_version) VALUES ('cosigner-b', now(), 1)`); err != nil {
		t.Fatal(err)
	}
	// a WHERE that reads the name is refused (no column read at all), and an UPDATE without one reaches only the gateway's own row
	denied(t, g, "gateway", `UPDATE zone_status SET setting_version = 99 WHERE name = 'cosigner-b'`)
	if tag, err := g.Exec(ctx, `UPDATE zone_status SET setting_version = 99`); err != nil || tag.RowsAffected() != 1 {
		t.Errorf("an UPDATE without a WHERE by the gateway: %v rows %d, want its own one row", err, tag.RowsAffected())
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM zone_status WHERE setting_version = 99 AND name <> 'gateway'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("a cosigner row holds the gateway's value: %d %v", n, err)
	}
	c := as(t, pool, core)
	allowed(t, c, "core", `SELECT name, heartbeat, setting_version, approver_seq, keyset_seq, gate_setting FROM zone_status`)
	var rows int
	if err := c.QueryRow(ctx, `SELECT count(*) FROM zone_status`).Scan(&rows); err != nil || rows != 2 {
		t.Errorf("the core sees %d rows (%v), want 2", rows, err)
	}
	denied(t, c, "core", `INSERT INTO zone_status (name, heartbeat) VALUES ('gateway', now()) ON CONFLICT (name) DO UPDATE SET heartbeat = now()`)
	// the worker writes the cosigners' rows (the reader of their Kafka topics), never the gateway's
	w := as(t, pool, worker)
	for _, name := range []string{"cosigner-b", "cosigner-c"} {
		if _, err := w.Exec(ctx, `INSERT INTO zone_status (name, heartbeat, setting_version) VALUES ($1, now(), 7) ON CONFLICT (name) DO UPDATE SET heartbeat = EXCLUDED.heartbeat, setting_version = EXCLUDED.setting_version`, name); err != nil {
			t.Errorf("the worker's upsert of %s: %v", name, err)
		}
	}
	if _, err := w.Exec(ctx, `INSERT INTO zone_status (name, heartbeat, setting_version) VALUES ('gateway', now(), 7) ON CONFLICT (name) DO UPDATE SET heartbeat = EXCLUDED.heartbeat`); err == nil {
		t.Error("the worker wrote the gateway's row")
	}
	if tag, err := w.Exec(ctx, `UPDATE zone_status SET setting_version = 99 WHERE name = 'gateway'`); err != nil || tag.RowsAffected() != 0 {
		t.Errorf("the worker changed the gateway's row: %v %d", err, tag.RowsAffected())
	}
	denied(t, w, "worker", `DELETE FROM zone_status`)
	for _, s := range []service{relay, archive} {
		denied(t, as(t, pool, s), s.role, `SELECT * FROM zone_status`)
	}
}

// flows and flow_steps (0045): the core creates a flow and changes only what an operator's retry or cancel changes; the worker runs it and changes only
// the status, the scheduling and the step outcome. Neither deletes, nobody changes what a flow is (kind, params, who asked, the key) and no other service
// sees the tables. A finished flow does not move again.
func TestFlowGrants(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	c, w := as(t, pool, core), as(t, pool, worker)
	const id = "11111111-1111-4111-8111-111111111111"
	allowed(t, c, "core", `INSERT INTO flows (id, org, kind, params, requested_by, idempotency_key, request_hash) VALUES ('`+id+`', 'o', 'noop', '{}', 'u', 'k', '\x00') ON CONFLICT (requested_by, idempotency_key) DO NOTHING`)
	allowed(t, c, "core", `INSERT INTO flow_steps (flow_id, seq, name) VALUES ('`+id+`', 1, 'a'), ('`+id+`', 2, 'b')`)
	allowed(t, c, "core", `SELECT * FROM flows`)
	allowed(t, c, "core", `SELECT * FROM flow_steps`)
	allowed(t, c, "core", `UPDATE flows SET status = 'running', current_step = 'a', next_run_at = now(), updated_at = now()`)
	allowed(t, c, "core", `UPDATE flow_steps SET status = 'pending', started_at = NULL, finished_at = NULL, error_code = NULL, error_msg = NULL`)
	for _, q := range []string{
		`DELETE FROM flows`, `DELETE FROM flow_steps`, `TRUNCATE flows CASCADE`,
		`UPDATE flows SET params = '{"x":1}'`, `UPDATE flows SET org = 'p'`, `UPDATE flows SET kind = 'x'`, `UPDATE flows SET requested_by = 'v'`,
		`UPDATE flows SET idempotency_key = 'z'`, `UPDATE flows SET request_hash = '\x01'`, `UPDATE flows SET lease_owner = 'me'`, `UPDATE flows SET lease_until = now()`,
		`UPDATE flow_steps SET result = '{}'`, `UPDATE flow_steps SET attempt = 9`, `UPDATE flow_steps SET irreversible = true`, `UPDATE flow_steps SET name = 'q'`,
	} {
		denied(t, c, "core", q)
	}
	allowed(t, w, "worker", `SELECT * FROM flows`)
	allowed(t, w, "worker", `SELECT * FROM flow_steps`)
	allowed(t, w, "worker", `UPDATE flows SET lease_owner = 'w', lease_until = now(), status = 'waiting', current_step = 'b', next_run_at = now(), updated_at = now()`)
	allowed(t, w, "worker", `UPDATE flow_steps SET status = 'running', attempt = 2, started_at = now()`)
	allowed(t, w, "worker", `UPDATE flow_steps SET status = 'done', finished_at = now(), result = '{}', error_code = NULL, error_msg = NULL`)
	for _, q := range []string{
		`INSERT INTO flows (id, org, kind, params, requested_by, idempotency_key, request_hash) VALUES (gen_random_uuid(), 'o', 'noop', '{}', 'u', 'k2', '\x00')`,
		`INSERT INTO flow_steps (flow_id, seq, name) VALUES ('` + id + `', 3, 'c')`,
		`DELETE FROM flows`, `DELETE FROM flow_steps`, `TRUNCATE flows CASCADE`,
		`UPDATE flows SET params = '{"x":1}'`, `UPDATE flows SET org = 'p'`, `UPDATE flows SET requested_by = 'v'`, `UPDATE flows SET idempotency_key = 'z'`,
		`UPDATE flow_steps SET irreversible = true`, `UPDATE flow_steps SET name = 'q'`, `UPDATE flow_steps SET flow_id = flow_id`,
	} {
		denied(t, w, "worker", q)
	}
	for _, s := range []service{relay, archive, gateway} {
		cc := as(t, pool, s)
		denied(t, cc, s.role, `SELECT * FROM flows`)
		denied(t, cc, s.role, `SELECT * FROM flow_steps`)
		denied(t, cc, s.role, `INSERT INTO flows (id, org, kind, params, requested_by, idempotency_key, request_hash) VALUES (gen_random_uuid(), 'o', 'noop', '{}', 'u', 'k3', '\x00')`)
	}
	// even the owner cannot move a finished flow
	if _, err := pool.Exec(ctx, `UPDATE flows SET status = 'succeeded'`); err != nil {
		t.Fatal(err)
	}
	for _, to := range []string{"running", "failed", "cancelled"} {
		if _, err := pool.Exec(ctx, `UPDATE flows SET status = '`+to+`'`); err == nil {
			t.Errorf("a succeeded flow moved to %s", to)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE flows SET status = 'bogus'`); err == nil {
		t.Error("a bogus flow status was accepted")
	}
}

// The state machine of flows and flow_steps (0045): the database refuses a move the role may not make, even though the role may write the column. SQLSTATE
// 23514 is the trigger's refusal.
func TestFlowStateMachine(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	c, w := as(t, pool, core), as(t, pool, worker)
	const id = "11111111-1111-4111-8111-111111111111"
	reset := func() { // a fresh flow with one step (the owner can delete; nobody else can)
		t.Helper()
		if _, err := pool.Exec(ctx, `DELETE FROM flow_steps; DELETE FROM flows; INSERT INTO flows (id, org, kind, params, requested_by, idempotency_key, request_hash) VALUES ('`+id+`', 'o', 'noop', '{}', 'u', 'k', '\x00'); INSERT INTO flow_steps (flow_id, seq, name) VALUES ('`+id+`', 1, 'a')`); err != nil {
			t.Fatal(err)
		}
	}
	col := func(table string) string {
		if table == "flow_steps" {
			return "flow_id"
		}
		return "id"
	}
	set := func(table, status string) {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE `+table+` SET status = '`+status+`' WHERE `+col(table)+` = $1`, id); err != nil {
			t.Fatalf("set %s %s: %v", table, status, err)
		}
	}
	try := func(conn *pgx.Conn, who, table, from, to string, ok bool) {
		t.Helper()
		reset()
		set(table, from)
		_, err := conn.Exec(ctx, `UPDATE `+table+` SET status = '`+to+`' WHERE `+col(table)+` = $1`, id)
		var pe *pgconn.PgError
		switch {
		case ok && err != nil:
			t.Errorf("%s: %s %s -> %s refused: %v", who, table, from, to, err)
		case !ok && !(errors.As(err, &pe) && pe.Code == "23514"):
			t.Errorf("%s: %s %s -> %s: err = %v, want a refusal by the state machine", who, table, from, to, err)
		}
	}
	flowMoves := map[string][]string{"running": {"waiting", "succeeded", "failed", "cancelled"}, "waiting": {"running", "failed", "cancelled", "succeeded"}, "failed": {"running", "cancelled", "waiting", "succeeded"}}
	okCore := map[string]bool{"failed>running": true, "running>cancelled": true, "waiting>cancelled": true, "failed>cancelled": true}
	okWorker := map[string]bool{"running>waiting": true, "running>succeeded": true, "running>failed": true, "waiting>running": true, "waiting>failed": true}
	for from, tos := range flowMoves {
		for _, to := range tos {
			try(c, "core", "flows", from, to, okCore[from+">"+to])
			try(w, "worker", "flows", from, to, okWorker[from+">"+to])
		}
	}
	stepMoves := map[string][]string{"pending": {"running", "waiting", "done", "failed", "skipped"}, "running": {"pending", "waiting", "done", "failed", "skipped"},
		"waiting": {"pending", "running", "done", "failed", "skipped"}, "failed": {"pending", "running", "waiting", "done", "skipped"}, "done": {"pending", "running", "failed", "skipped"}}
	okCoreS := map[string]bool{"failed>pending": true, "failed>skipped": true, "pending>skipped": true, "running>skipped": true, "waiting>skipped": true}
	okWorkerS := map[string]bool{"pending>running": true, "running>waiting": true, "running>done": true, "running>failed": true, "waiting>done": true, "waiting>failed": true}
	for from, tos := range stepMoves {
		for _, to := range tos {
			try(c, "core", "flow_steps", from, to, okCoreS[from+">"+to])
			try(w, "worker", "flow_steps", from, to, okWorkerS[from+">"+to])
		}
	}
	// a final flow and its steps do not move for anyone, the owner included
	for _, final := range []string{"succeeded", "cancelled"} {
		reset()
		set("flow_steps", "running")
		set("flows", final)
		for who, conn := range map[string]*pgx.Conn{"core": c, "worker": w} {
			for _, q := range []string{`UPDATE flows SET updated_at = now()`, `UPDATE flows SET status = 'running'`, `UPDATE flow_steps SET status = 'skipped'`, `UPDATE flow_steps SET attempt = 5`} {
				if _, err := conn.Exec(ctx, q); err == nil {
					t.Errorf("%s: %q on a %s flow was accepted", who, q, final)
				}
			}
		}
		if _, err := pool.Exec(ctx, `UPDATE flow_steps SET status = 'done'`); err == nil {
			t.Errorf("the owner moved a step of a %s flow", final)
		}
		if _, err := pool.Exec(ctx, `UPDATE flows SET status = 'failed'`); err == nil {
			t.Errorf("the owner moved a %s flow", final)
		}
	}
}

// changeInsertSQL is an INSERT of a change whose row says what its canonical bytes say (the insert guard of 0046 refuses any other), with the given id, kind and
// payload. extra adds columns and values (status and the like) for the tests that try to break the rule.
func changeInsertSQL(id, kind, payload string, mutate func(canon []byte, hash []byte) ([]byte, []byte)) string {
	now := time.Now().Truncate(time.Second)
	exp := now.Add(time.Hour)
	canon, err := change.Canonical(change.Header{ID: id, Org: "o", Kind: kind, RequestedBy: "r", CreatedAt: now, ExpiresAt: exp}, []byte(payload))
	if err != nil {
		panic(err)
	}
	h := change.Hash(canon)
	hb := h[:]
	if mutate != nil {
		canon, hb = mutate(canon, hb)
	}
	return fmt.Sprintf(`INSERT INTO change_requests (id, org, kind, payload, canonical, hash, requested_by, created_at, expires_at, idempotency_key, request_hash)
		VALUES ('%s', 'o', '%s', '%s', decode('%x', 'hex'), decode('%x', 'hex'), 'r', to_timestamp(%d), to_timestamp(%d), '%s', '\x02')`, id, kind, payload, canon, hb, now.Unix(), exp.Unix(), id)
}

// The zone applier's rights (0046): the gateway reads approved gate_setting changes through a view and writes one marker through one function; a change is
// `applied` only when the gateway and both cosigners report its version, whoever asks.
func TestZoneApplierGrants(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	gw, w, c := as(t, pool, gateway), as(t, pool, worker), as(t, pool, core)
	ins := func(id, kind, status string) {
		if _, err := pool.Exec(ctx, changeInsertSQL(id, kind, `{"version":3}`, nil)); err != nil {
			t.Fatal(err)
		}
		if status != "pending" {
			if _, err := pool.Exec(ctx, `UPDATE change_requests SET status = $2 WHERE id = $1`, id, status); err != nil {
				t.Fatal(err)
			}
		}
	}
	const a, b, d, e = "00000000-0000-4000-8000-00000000000a", "00000000-0000-4000-8000-00000000000b", "00000000-0000-4000-8000-00000000000d", "00000000-0000-4000-8000-00000000000e"
	ins(a, "gate_setting", "approved")
	ins(b, "gate_setting", "pending")
	ins(d, "noop", "approved")
	ins(e, "gate_setting", "approved")
	// the gateway sees only approved, unmarked gate_setting changes, and only the view's columns
	rows, err := gw.Query(ctx, `SELECT id::text FROM zone_gate_changes ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for rows.Next() {
		var id string
		rows.Scan(&id)
		seen = append(seen, id)
	}
	rows.Close()
	if len(seen) != 2 || seen[0] != a || seen[1] != e {
		t.Errorf("the gateway sees %v, want the two approved gate_setting changes", seen)
	}
	denied(t, gw, "gateway", `SELECT * FROM change_requests`)
	denied(t, gw, "gateway", `SELECT id FROM change_requests`)
	denied(t, gw, "gateway", `UPDATE change_requests SET status = 'applied'`)
	denied(t, gw, "gateway", `UPDATE change_requests SET apply_error = 'x'`)
	denied(t, gw, "gateway", `INSERT INTO change_requests (id) VALUES (gen_random_uuid())`)
	denied(t, gw, "gateway", `DELETE FROM change_requests`)
	if _, err := gw.Exec(ctx, `SELECT canonical, kind FROM zone_gate_changes`); err == nil {
		t.Error("the view shows the change's kind (it is not a column of it)")
	}
	for _, other := range []service{relay, archive} {
		denied(t, as(t, pool, other), other.role, `SELECT * FROM zone_gate_changes`)
	}
	// the marker: only an approved gate_setting change, once, applied or refused with a reason
	var ok bool
	mark := func(id string, applied bool, errText any) bool {
		t.Helper()
		var r bool
		if err := gw.QueryRow(ctx, `SELECT zone_gate_change_mark($1, $2, $3)`, id, applied, errText).Scan(&r); err != nil {
			return false
		}
		return r
	}
	for name, id := range map[string]string{"a pending change": b, "another kind": d} {
		if mark(id, true, nil) {
			t.Errorf("marked %s", name)
		}
	}
	if _, err := gw.Exec(ctx, `SELECT zone_gate_change_mark($1, true, 'both')`, a); err == nil {
		t.Error("a change both applied and refused")
	}
	if _, err := gw.Exec(ctx, `SELECT zone_gate_change_mark($1, false, NULL)`, a); err == nil {
		t.Error("a refusal without a reason")
	}
	if !mark(a, true, nil) {
		t.Fatal("the gateway could not mark an approved gate_setting change")
	}
	if mark(a, true, nil) || mark(a, false, "late") {
		t.Error("a change was marked twice")
	}
	if !mark(e, false, "version 7 is not the next") {
		t.Fatal("a refusal was not recorded")
	}
	if err := pool.QueryRow(ctx, `SELECT apply_error IS NOT NULL FROM change_requests WHERE id = $1`, e).Scan(&ok); err != nil || !ok {
		t.Errorf("the refusal reason is not stored: %v %v", ok, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) = 0 FROM zone_gate_changes`).Scan(&ok); err != nil || !ok {
		t.Error("a marked change is still offered to the gateway")
	}
	// `applied` needs the zone: neither the worker nor the core nor the owner can say it on their own word
	for who, conn := range map[string]*pgx.Conn{"worker": w, "core": c} {
		if _, err := conn.Exec(ctx, `UPDATE change_requests SET status = 'applied', updated_at = now() WHERE id = $1`, a); err == nil {
			t.Errorf("%s marked a change applied with no zone report", who)
		}
	}
	for _, name := range []string{"gateway", "cosigner-b"} {
		if _, err := pool.Exec(ctx, `INSERT INTO zone_status (name, heartbeat, setting_version) VALUES ($1, now(), 3)`, name); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.Exec(ctx, `UPDATE change_requests SET status = 'applied', updated_at = now() WHERE id = $1`, a); err == nil {
		t.Error("applied with the gateway and one cosigner reporting")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO zone_status (name, heartbeat, setting_version) VALUES ('cosigner-c', now(), 2)`); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Exec(ctx, `UPDATE change_requests SET status = 'applied', updated_at = now() WHERE id = $1`, a); err == nil {
		t.Error("applied while a cosigner is on an older version")
	}
	if err := w.QueryRow(ctx, `SELECT gate_change_in_force($1)`, a).Scan(&ok); err != nil || ok {
		t.Errorf("in force before the third checker: %v %v", ok, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE zone_status SET setting_version = 3 WHERE name = 'cosigner-c'`); err != nil {
		t.Fatal(err)
	}
	if err := w.QueryRow(ctx, `SELECT gate_change_in_force($1)`, a).Scan(&ok); err != nil || !ok {
		t.Errorf("not in force with all three at the version: %v %v", ok, err)
	}
	// the worker reads the gateway's row only through that function's use of it; it still cannot write it
	if tag, err := w.Exec(ctx, `UPDATE zone_status SET setting_version = 99 WHERE name = 'gateway'`); err != nil || tag.RowsAffected() != 0 {
		t.Errorf("the worker changed the gateway's zone_status row: %v %d", err, tag.RowsAffected())
	}
	// an unmarked change (not handed to the zone) can never be applied
	pool.Exec(ctx, `UPDATE change_requests SET apply_error = NULL WHERE false`)
	if _, err := w.Exec(ctx, `UPDATE change_requests SET status = 'applied', updated_at = now() WHERE id = $1`, e); err == nil {
		t.Error("a change the zone refused was marked applied")
	}
	if _, err := w.Exec(ctx, `UPDATE change_requests SET status = 'applied', updated_at = now() WHERE id = $1`, a); err != nil {
		t.Errorf("the worker could not mark a change the whole zone reports: %v", err)
	}
	// and nothing else of it
	denied(t, w, "worker", `UPDATE change_requests SET payload = '{}'`)
	denied(t, w, "worker", `UPDATE change_requests SET apply_error = 'x'`)
	denied(t, w, "worker", `DELETE FROM change_requests`)
}

// Guard (0046): a change row starts pending with no approvals or markers, and says what its canonical bytes say; the worker cannot write the table at all and
// proposes through change_propose.
func TestChangeInsertGuardAndPropose(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	w, c := as(t, pool, worker), as(t, pool, core)
	const id1, id2, id3 = "00000000-0000-4000-8000-0000000000a1", "00000000-0000-4000-8000-0000000000a2", "00000000-0000-4000-8000-0000000000a3"
	// the worker: no table INSERT, whatever the row
	denied(t, w, "worker", changeInsertSQL(id1, "gate_setting", `{"version":3}`, nil))
	// the guard binds every role, the owner included
	bad := map[string]func(string) string{
		"a change that starts applied": func(q string) string {
			return strings.Replace(q, "idempotency_key, request_hash)", "idempotency_key, request_hash, status)", 1)
		},
		"zone markers set": func(q string) string {
			return strings.Replace(q, "idempotency_key, request_hash)", "idempotency_key, request_hash, zone_applied_at)", 1)
		},
		"approvals already there": func(q string) string {
			return strings.Replace(q, "idempotency_key, request_hash)", "idempotency_key, request_hash, approvals)", 1)
		},
	}
	vals := map[string]string{"a change that starts applied": "'applied'", "zone markers set": "now()", "approvals already there": `'[{"actor":"x"}]'`}
	for name, f := range bad {
		q := f(changeInsertSQL(id1, "gate_setting", `{"version":3}`, nil))
		q = strings.TrimSuffix(strings.TrimSpace(q), ")") + ", " + vals[name] + ")"
		for who, conn := range map[string]*pgx.Conn{"core": c} {
			if _, err := conn.Exec(ctx, q); err == nil {
				t.Errorf("%s: %s was accepted", who, name)
			}
		}
		if _, err := pool.Exec(ctx, q); err == nil {
			t.Errorf("the owner: %s was accepted", name)
		}
	}
	// a row that is not what its bytes say
	flip := func(canon, hash []byte) ([]byte, []byte) {
		canon[len(canon)-2] ^= 1
		h := change.Hash(canon)
		return canon, h[:]
	} // bytes changed, hash kept in step
	wrongHash := func(canon, hash []byte) ([]byte, []byte) { h := append([]byte{}, hash...); h[0] ^= 1; return canon, h }
	for name, q := range map[string]string{
		"a hash that is not the SHA-256 of the bytes": changeInsertSQL(id2, "gate_setting", `{"version":3}`, wrongHash),
		"bytes that say another payload":              changeInsertSQL(id2, "gate_setting", `{"version":3}`, flip),
		"a payload that differs from the bytes":       strings.Replace(changeInsertSQL(id2, "gate_setting", `{"version":3}`, nil), `'{"version":3}', decode`, `'{"version":4}', decode`, 1),
		"a kind that differs from the bytes":          strings.Replace(changeInsertSQL(id2, "gate_setting", `{"version":3}`, nil), "'o', 'gate_setting',", "'o', 'noop',", 1),
		"an org that differs from the bytes":          strings.Replace(changeInsertSQL(id2, "gate_setting", `{"version":3}`, nil), "VALUES ('"+id2+"', 'o',", "VALUES ('"+id2+"', 'p',", 1),
		"an id that differs from the bytes":           strings.Replace(changeInsertSQL(id2, "gate_setting", `{"version":3}`, nil), "VALUES ('"+id2+"',", "VALUES ('"+id3+"',", 1),
	} {
		if _, err := c.Exec(ctx, q); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// the honest row, by the core's own table INSERT and by the worker's function
	allowed(t, c, "core", changeInsertSQL(id2, "gate_setting", `{"version":3}`, nil))
	now := time.Now().Truncate(time.Second)
	canon, _ := change.Canonical(change.Header{ID: id3, Org: "o", Kind: "gate_setting", RequestedBy: "r", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}, []byte(`{"version":4}`))
	h := change.Hash(canon)
	var ok bool
	if err := w.QueryRow(ctx, `SELECT change_propose($1::uuid, 'o', 'gate_setting', '{"version":4}', $2, $3, 'r', $4, $5, 'key-3', '\x02')`, id3, canon, h[:], now, now.Add(time.Hour)).Scan(&ok); err != nil || !ok {
		t.Fatalf("the worker's propose: %v %v", ok, err)
	}
	if err := w.QueryRow(ctx, `SELECT change_propose($1::uuid, 'o', 'gate_setting', '{"version":4}', $2, $3, 'r', $4, $5, 'key-3', '\x02')`, id3, canon, h[:], now, now.Add(time.Hour)).Scan(&ok); err != nil || ok {
		t.Errorf("a second propose with the same key made another row: %v %v", ok, err)
	}
	// the function inserts nothing the guard refuses
	if err := w.QueryRow(ctx, `SELECT change_propose($1::uuid, 'o', 'gate_setting', '{"version":9}', $2, $3, 'r', $4, $5, 'key-4', '\x02')`, "00000000-0000-4000-8000-0000000000a4", canon, h[:], now, now.Add(time.Hour)).Scan(&ok); err == nil {
		t.Error("the propose function took a payload that is not the bytes'")
	}
	var st string
	if err := pool.QueryRow(ctx, `SELECT status FROM change_requests WHERE id = $1`, id3).Scan(&st); err != nil || st != "pending" {
		t.Errorf("the proposed change is %q (%v)", st, err)
	}
}

// The Gate registry's rights (0047): only the core writes gate_wallets and the registry columns of gate_clients; the worker reads; nobody else sees them; no delete.
func TestGateRegistryGrants(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	const cl = "spiffe://quorumvault/business/agentgate-g"
	c, w := as(t, pool, core), as(t, pool, worker)
	allowed(t, c, "core", `INSERT INTO gate_clients (name, cert_not_before, cert_not_after, last_call_at, org, status, registered_at, registered_by) VALUES ('`+cl+`', 'epoch', 'epoch', 'epoch', 'o', 'active', now(), 'x')`)
	allowed(t, c, "core", `INSERT INTO gate_wallets (wallet_id, org, name, chain, partition, gate_client, created_by) VALUES ('33333333-3333-4333-8333-333333333333', 'o', 'w', 'c', 'p', '`+cl+`', 'x')`)
	allowed(t, c, "core", `UPDATE gate_wallets SET status = 'disabled'`)
	allowed(t, c, "core", `UPDATE gate_clients SET status = 'disabled' WHERE name = '`+cl+`'`)
	denied(t, c, "core", `DELETE FROM gate_wallets`)
	denied(t, c, "core", `DELETE FROM gate_clients`)
	allowed(t, w, "worker", `SELECT count(*) FROM gate_wallets`)
	allowed(t, w, "worker", `SELECT count(*) FROM gate_clients`)
	denied(t, w, "worker", `INSERT INTO gate_wallets (wallet_id, org, name, chain, partition, gate_client, created_by) VALUES ('44444444-4444-4444-8444-444444444444', 'o', 'w2', 'c', 'p2', '`+cl+`', 'x')`)
	denied(t, w, "worker", `UPDATE gate_wallets SET status = 'active'`)
	denied(t, w, "worker", `UPDATE gate_clients SET status = 'active'`)
	denied(t, w, "worker", `DELETE FROM gate_wallets`)
	for _, s := range []service{relay, archive, gateway} {
		cc := as(t, pool, s)
		denied(t, cc, s.role, `SELECT count(*) FROM gate_wallets`)
		denied(t, cc, s.role, `INSERT INTO gate_wallets (wallet_id, org, name, chain, partition, gate_client, created_by) VALUES ('55555555-5555-4555-8555-555555555555', 'o', 'w3', 'c', 'p3', '`+cl+`', 'x')`)
	}
	_ = ctx
}

// The Gate certificate flow's rights (0048): the worker writes the issuance rows (public material, no update, no delete) and nothing on gate_clients; the core reads the issuances; nobody else sees them; a private key cannot be stored.
func TestGateCertIssuanceGrants(t *testing.T) {
	pool := dbtest.New(t)
	const cl = "spiffe://quorumvault/business/agentgate-g"
	c, w := as(t, pool, core), as(t, pool, worker)
	allowed(t, c, "core", `INSERT INTO gate_clients (name, cert_not_before, cert_not_after, last_call_at, org, status, registered_at, registered_by) VALUES ('`+cl+`', 'epoch', 'epoch', 'epoch', 'o', 'active', now(), 'x')`)
	ins := func(id, pemText string) string {
		return `INSERT INTO gate_cert_issuances (flow_id, client, serial, cert_not_before, cert_not_after, cert_pem, ca_pem, csr_sha256, requested_by) VALUES ('` + id + `', '` + cl + `', '01', now(), now() + interval '1 day', '` + pemText + `', 'ca', '\x` + strings.Repeat("ab", 32) + `', 'u')`
	}
	allowed(t, w, "worker", ins("11111111-1111-4111-8111-111111111111", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"))
	if _, err := w.Exec(context.Background(), ins("22222222-2222-4222-8222-222222222222", "-----BEGIN PRIVATE KEY-----\nAAAA")); err == nil { // the check constraint: a private key cannot be stored
		t.Error("worker stored a private key in gate_cert_issuances")
	}
	denied(t, w, "worker", `UPDATE gate_cert_issuances SET serial = 'x'`)
	denied(t, w, "worker", `DELETE FROM gate_cert_issuances`)
	denied(t, w, "worker", `UPDATE gate_clients SET cert_not_after = now() WHERE name = '`+cl+`'`) // an issued certificate is recorded in gate_cert_issuances and nowhere else
	denied(t, w, "worker", `UPDATE gate_clients SET cert_not_before = now() WHERE name = '`+cl+`'`)
	denied(t, w, "worker", `UPDATE gate_clients SET status = 'disabled' WHERE name = '`+cl+`'`)
	denied(t, w, "worker", `UPDATE gate_clients SET last_call_at = now() WHERE name = '`+cl+`'`)
	allowed(t, c, "core", `SELECT count(*) FROM gate_cert_issuances`)
	denied(t, c, "core", `INSERT INTO gate_cert_issuances (flow_id, client, serial, cert_not_before, cert_not_after, cert_pem, ca_pem, csr_sha256, requested_by) VALUES ('33333333-3333-4333-8333-333333333333', '`+cl+`', '01', now(), now() + interval '1 day', '-----BEGIN CERTIFICATE-----', 'ca', '\x`+strings.Repeat("ab", 32)+`', 'u')`)
	for _, s := range []service{relay, archive, gateway} {
		denied(t, as(t, pool, s), s.role, `SELECT count(*) FROM gate_cert_issuances`)
	}
}

// The ceremony runner's rights (0049). As qv_ceremony (SET ROLE from the owner: the pg_ident line for ceremony-link is checked by the catalog test): it reads approved
// dkg_authorization changes through a view and writes one marker through one function, once; a change is `applied` only after that marker, and neither the core nor the worker
// can write the zone markers or call the function. (qv_ceremony is a role of its own; its certificate is issued by the business authority: catalog name ceremony-link.)
func TestCeremonyRunnerGrants(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	w, c := as(t, pool, worker), as(t, pool, core)
	cer, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cer.Release)
	if _, err := cer.Exec(ctx, `SET ROLE qv_ceremony`); err != nil {
		t.Fatalf("SET ROLE qv_ceremony: %v", err)
	}
	t.Cleanup(func() { cer.Exec(context.Background(), `RESET ROLE`) })
	const a, b, d, e, f = "00000000-0000-4000-8000-0000000000a1", "00000000-0000-4000-8000-0000000000b1", "00000000-0000-4000-8000-0000000000d1", "00000000-0000-4000-8000-0000000000e1", "00000000-0000-4000-8000-0000000000f1"
	ins := func(id, kind, keyset, status string) {
		pay := fmt.Sprintf(`{"keyset_id":"%s","scheme":"ecdsa-2of3","domain":"d","issued_unix":1,"expires_unix":3601,"nonce":"%s"}`, keyset, strings.Repeat("ab", 16))
		if kind == "gate_setting" {
			pay = `{"version":3}`
		}
		if _, err := pool.Exec(ctx, changeInsertSQL(id, kind, pay, nil)); err != nil {
			t.Fatal(err)
		}
		if status != "pending" {
			if _, err := pool.Exec(ctx, `UPDATE change_requests SET status = $2 WHERE id = $1`, id, status); err != nil {
				t.Fatal(err)
			}
		}
	}
	ins(a, "dkg_authorization", "ks-a", "approved")
	ins(b, "dkg_authorization", "ks-b", "pending")
	ins(d, "gate_setting", "", "approved")
	ins(e, "dkg_authorization", "ks-e", "approved")
	ins(f, "dkg_authorization", "ks-f", "approved")
	// a change starts with no marker at all: a row seeded with a zone_result (which would sit in the runner's queue, unmarkable) is refused at insert, for the owner too
	seeded := changeInsertSQL("00000000-0000-4000-8000-0000000000c2", "dkg_authorization", fmt.Sprintf(`{"keyset_id":"ks-seed","scheme":"ecdsa-2of3","domain":"d","issued_unix":1,"expires_unix":3601,"nonce":"%s"}`, strings.Repeat("ef", 16)), nil)
	seeded = strings.Replace(seeded, "idempotency_key, request_hash)", "idempotency_key, request_hash, zone_result)", 1)
	seeded = strings.Replace(seeded, `'\x02')`, `'\x02', '{"keyset_id":"ks-seed","public_key":"00"}')`, 1)
	if !strings.Contains(seeded, `"ks-seed","public_key"`) {
		t.Fatalf("the seeding statement was not built: %s", seeded)
	}
	if _, err := pool.Exec(ctx, seeded); err == nil {
		t.Error("a dkg_authorization change was inserted with a zone_result")
	}
	// a keyset id is spent for good
	if _, err := pool.Exec(ctx, changeInsertSQL("00000000-0000-4000-8000-0000000000c1", "dkg_authorization", fmt.Sprintf(`{"keyset_id":"ks-a","scheme":"ecdsa-2of3","domain":"d","issued_unix":1,"expires_unix":3601,"nonce":"%s"}`, strings.Repeat("cd", 16)), nil)); err == nil {
		t.Error("a second dkg_authorization change with a used keyset id")
	}
	// the view: only approved dkg changes, no kind column
	rows, err := cer.Query(ctx, `SELECT id::text FROM zone_dkg_changes ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for rows.Next() {
		var id string
		rows.Scan(&id)
		seen = append(seen, id)
	}
	rows.Close()
	if len(seen) != 3 || seen[0] != a || seen[1] != e || seen[2] != f {
		t.Errorf("the runner sees %v, want the approved dkg changes only", seen)
	}
	if _, err := cer.Exec(ctx, `SELECT kind FROM zone_dkg_changes`); err == nil {
		t.Error("the view shows the kind")
	}
	denied(t, cer.Conn(), "ceremony", `SELECT count(*) FROM change_requests`)
	denied(t, cer.Conn(), "ceremony", `UPDATE change_requests SET zone_applied_at = now()`)
	denied(t, cer.Conn(), "ceremony", `SELECT * FROM zone_gate_changes`)
	// the marker
	res := fmt.Sprintf(`{"keyset_id":"ks-a","public_key":"%s","generation":1}`, strings.Repeat("02", 33))
	mark := func(id string, applied bool, result, errText any) bool {
		t.Helper()
		var r bool
		if err := cer.QueryRow(ctx, `SELECT zone_dkg_change_mark($1, $2, $3::jsonb, $4)`, id, applied, result, errText).Scan(&r); err != nil {
			return false
		}
		return r
	}
	if mark(b, true, res, nil) || mark(d, true, res, nil) {
		t.Error("marked a pending change or one of another kind")
	}
	if mark(a, true, `{"keyset_id":"ks-other","public_key":"00"}`, nil) {
		t.Error("a result that names another keyset")
	}
	if mark(a, true, nil, nil) || mark(a, true, res, "both") || mark(a, false, nil, nil) || mark(a, false, res, "x") {
		t.Error("a malformed marker was taken")
	}
	// before the marker nobody can mark the change applied: not the worker, whose right is the status
	var applied bool
	if _, err := w.Exec(ctx, `UPDATE change_requests SET status = 'applied' WHERE id = $1`, a); err == nil {
		t.Error("the worker marked a dkg change applied before the runner's marker")
	}
	if !mark(a, true, res, nil) {
		t.Fatal("the runner could not mark an approved dkg change")
	}
	if mark(a, true, res, nil) || mark(a, false, nil, "late") {
		t.Error("a change was marked twice")
	}
	if !mark(e, false, nil, "expired at 2026-01-01") {
		t.Fatal("a refusal was not recorded")
	}
	if err := pool.QueryRow(ctx, `SELECT apply_error IS NOT NULL AND zone_result IS NULL FROM change_requests WHERE id = $1`, e).Scan(&applied); err != nil || !applied {
		t.Errorf("the refusal is not stored: %v %v", applied, err)
	}
	// after the marker the worker can apply it; a refused change can never be applied
	if _, err := w.Exec(ctx, `UPDATE change_requests SET status = 'applied' WHERE id = $1`, e); err == nil {
		t.Error("a refused change was applied")
	}
	if _, err := w.Exec(ctx, `UPDATE change_requests SET status = 'applied' WHERE id = $1`, a); err != nil {
		t.Errorf("the worker could not apply a marked change: %v", err)
	}
	// nobody but the runner writes the markers or calls the function: not the core, not the worker, not the gateway
	for _, x := range []struct {
		who  string
		conn *pgx.Conn
	}{{"core", c}, {"worker", w}} {
		denied(t, x.conn, x.who, `UPDATE change_requests SET zone_applied_at = now() WHERE id = '`+f+`'`)
		denied(t, x.conn, x.who, `UPDATE change_requests SET zone_result = '{}' WHERE id = '`+f+`'`)
		denied(t, x.conn, x.who, `UPDATE change_requests SET apply_error = 'x' WHERE id = '`+f+`'`)
		denied(t, x.conn, x.who, `SELECT zone_dkg_change_mark('`+f+`', false, NULL, 'x')`)
		denied(t, x.conn, x.who, `SELECT * FROM zone_dkg_changes`)
	}
	gw := as(t, pool, gateway)
	denied(t, gw, "gateway", `SELECT zone_dkg_change_mark('`+f+`', false, NULL, 'x')`)
	denied(t, gw, "gateway", `SELECT * FROM zone_dkg_changes`)
	// the table trigger holds the rule for any writer, the owner included: the markers only on an approved change, once
	if _, err := pool.Exec(ctx, `UPDATE change_requests SET zone_applied_at = now(), zone_result = '{"keyset_id":"ks-b","public_key":"00"}' WHERE id = $1`, b); err == nil {
		t.Error("the owner wrote markers on a pending change")
	}
	if _, err := pool.Exec(ctx, `UPDATE change_requests SET apply_error = 'again' WHERE id = $1`, a); err == nil {
		t.Error("the owner rewrote the markers of a marked change")
	}
	for _, s := range []service{relay, archive} {
		denied(t, as(t, pool, s), s.role, `SELECT * FROM zone_dkg_changes`)
	}
}

// The assisted-step confirmations (0050): the core writes them (a console-admin's call) and reads them, the worker reads them; neither changes or deletes one; no other service sees the
// table; and the database itself refuses a confirmation of a step that is not assisted, whoever inserts it.
func TestFlowConfirmationGrants(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	const f = "00000000-0000-4000-8000-0000000000f5"
	for _, q := range []string{
		`INSERT INTO flows (id, org, kind, params, requested_by, idempotency_key, request_hash) VALUES ('` + f + `', 'o', 'noop', '{}', 'r', 'k', '\x01')`,
		`INSERT INTO flow_steps (flow_id, seq, name, assisted) VALUES ('` + f + `', 1, 'ask', true), ('` + f + `', 2, 'plain', false)`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	c, w := as(t, pool, core), as(t, pool, worker)
	allowed(t, c, "qv_core", `INSERT INTO flow_confirmations (flow_id, step, confirmed_by) VALUES ('`+f+`', 'ask', 'admin')`)
	allowed(t, c, "qv_core", `SELECT count(*) FROM flow_confirmations`)
	allowed(t, w, "qv_worker", `SELECT count(*) FROM flow_confirmations`)
	for _, x := range []struct {
		c    *pgx.Conn
		role string
	}{{c, "qv_core"}, {w, "qv_worker"}} {
		denied(t, x.c, x.role, `UPDATE flow_confirmations SET confirmed_by = 'someone else'`)
		denied(t, x.c, x.role, `DELETE FROM flow_confirmations`)
	}
	denied(t, w, "qv_worker", `INSERT INTO flow_confirmations (flow_id, step, confirmed_by) VALUES ('`+f+`', 'ask', 'x')`)
	// not an assisted step: refused by the table's own trigger, for the core and for the owner
	if _, err := c.Exec(ctx, `INSERT INTO flow_confirmations (flow_id, step, confirmed_by) VALUES ('`+f+`', 'plain', 'admin')`); err == nil || !strings.Contains(err.Error(), "not an assisted step") {
		t.Errorf("the core confirmed a step that is not assisted: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO flow_confirmations (flow_id, step, confirmed_by) VALUES ('`+f+`', 'plain', 'admin')`); err == nil || !strings.Contains(err.Error(), "not an assisted step") {
		t.Errorf("the owner confirmed a step that is not assisted: %v", err)
	}
	for _, s := range []service{gateway, archive, relay} {
		denied(t, as(t, pool, s), s.role, `SELECT count(*) FROM flow_confirmations`)
	}
}

// The worker has NO door into the Gate registry (V13b fix1: the core registers, at the admin's confirmation) and cannot rewrite what its steps committed: it has no INSERT on the registry
// tables, the old function gate_onboarding_register is gone, a done step's result cannot change, and an assisted step cannot be done without a confirmation (0050).
func TestWorkerHasNoDoorIntoTheRegistryAndCannotRewriteDoneSteps(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	w := as(t, pool, worker)
	const f = "00000000-0000-4000-8000-0000000000a1"
	if _, err := pool.Exec(ctx, `INSERT INTO flows (id, org, kind, params, requested_by, idempotency_key, request_hash, status) VALUES ($1::uuid, 'org-1', 'gate_onboarding', '{}', 'carol', $1::text, '\x01', 'running')`, f); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO flow_steps (flow_id, seq, name, status, assisted, result) VALUES ($1::uuid, 1, 'plain', 'done', false, '{"a":1}'), ($1::uuid, 2, 'ask', 'running', true, NULL)`, f); err != nil {
		t.Fatal(err)
	}
	denied(t, w, "qv_worker", `INSERT INTO gate_clients (name, cert_not_before, cert_not_after, last_call_at, org, status, registered_at, registered_by) VALUES ('spiffe://quorumvault/business/agentgate-x', 'epoch', 'epoch', 'epoch', 'o', 'active', now(), 'w')`)
	denied(t, w, "qv_worker", `INSERT INTO gate_wallets (wallet_id, org, name, chain, partition, gate_client, created_by) VALUES ('11111111-1111-4111-8111-111111111111', 'o', 'n', 'c', 'p', 'x', 'w')`)
	if _, err := w.Exec(ctx, `SELECT gate_onboarding_register('`+f+`')`); err == nil {
		t.Error("the old registration function still exists for the worker")
	}
	if _, err := w.Exec(ctx, `UPDATE flow_steps SET result = '{"a":2}' WHERE flow_id = $1 AND name = 'plain'`, f); err == nil || !strings.Contains(err.Error(), "its result cannot change") {
		t.Errorf("the worker changed a done step's result: %v", err)
	}
	if _, err := w.Exec(ctx, `UPDATE flow_steps SET status = 'done', result = '{"forged":true}' WHERE flow_id = $1 AND name = 'ask'`, f); err == nil || !strings.Contains(err.Error(), "not done until a console-admin confirms") {
		t.Errorf("the worker marked an assisted step done without a confirmation: %v", err)
	}
	// with the core's confirmation row the same move is allowed (the core writes it)
	c := as(t, pool, core)
	allowed(t, c, "qv_core", `INSERT INTO flow_confirmations (flow_id, step, confirmed_by) VALUES ('`+f+`', 'ask', 'admin')`)
	allowed(t, w, "qv_worker", `UPDATE flow_steps SET status = 'done', result = '{"ok":true}' WHERE flow_id = '`+f+`' AND name = 'ask'`)
	// and it is frozen after
	if _, err := w.Exec(ctx, `UPDATE flow_steps SET result = '{"ok":false}' WHERE flow_id = $1 AND name = 'ask'`, f); err == nil {
		t.Error("a confirmed, done step's result changed")
	}
}

// Guard (0051): the business side of shard records. Only the gateway sees and marks an approved shard_activation change (never another kind, never twice); `applied` needs the gateway, both
// cosigners AND every gateway replica reporting within 60 s to be at or past the record on the chain the core recomputes from the records it handed over; the worker cannot write the gateway's
// rows; no one but the gateway can call the marker or the replica report.
func TestShardRecordApplierGrants(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	gw, w, c := as(t, pool, gateway), as(t, pool, worker), as(t, pool, core)
	id := func(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-0000000005a%d", n) }
	ins := func(n int, kind string, version int) {
		if _, err := pool.Exec(ctx, changeInsertSQL(id(n), kind, fmt.Sprintf(`{"version":%d}`, version), nil)); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE change_requests SET status = 'approved' WHERE id = $1`, id(n)); err != nil {
			t.Fatal(err)
		}
	}
	ins(1, "shard_activation", 1)
	ins(2, "shard_activation", 2)
	ins(3, "shard_activation", 3)
	ins(4, "gate_setting", 1)
	ins(5, "shard_activation", 4) // the zone will refuse this one
	var n int
	if err := gw.QueryRow(ctx, `SELECT count(*) FROM zone_shard_changes`).Scan(&n); err != nil || n != 4 {
		t.Fatalf("the gateway sees %d shard changes (%v), want the four approved shard_activation ones", n, err)
	}
	vr, err := gw.Query(ctx, `SELECT version FROM zone_shard_changes ORDER BY version`) // the view carries the payload's version: records are applied in that order
	if err != nil {
		t.Fatal(err)
	}
	var versions []int64
	for vr.Next() {
		var v int64
		vr.Scan(&v)
		versions = append(versions, v)
	}
	vr.Close()
	if len(versions) != 4 || versions[0] != 1 || versions[3] != 4 {
		t.Errorf("versions in the view: %v", versions)
	}
	for _, other := range []struct {
		who  string
		conn *pgx.Conn
	}{{"worker", w}, {"core", c}} {
		denied(t, other.conn, other.who, `SELECT * FROM zone_shard_changes`)
		denied(t, other.conn, other.who, `SELECT zone_shard_change_mark('`+id(1)+`', true, NULL)`)
		denied(t, other.conn, other.who, `SELECT zone_shard_replica_report('r1', 1, 'x')`)
	}
	mark := func(i int, applied bool, errText any) bool {
		t.Helper()
		var r bool
		if err := gw.QueryRow(ctx, `SELECT zone_shard_change_mark($1, $2, $3)`, id(i), applied, errText).Scan(&r); err != nil {
			return false
		}
		return r
	}
	if mark(4, true, nil) {
		t.Error("marked another kind of change")
	}
	if _, err := gw.Exec(ctx, `SELECT zone_shard_change_mark($1, false, NULL)`, id(1)); err == nil {
		t.Error("a refusal without a reason")
	}
	if !mark(1, true, nil) || mark(1, true, nil) || mark(1, false, "late") {
		t.Error("the marker must work once")
	}
	if !mark(5, false, "a keyset the parties do not hold") {
		t.Error("a refusal was not recorded")
	}
	apply := func(i int) error {
		_, err := w.Exec(ctx, `UPDATE change_requests SET status = 'applied', updated_at = now() WHERE id = $1`, id(i))
		return err
	}
	inForce := func(i int) bool {
		t.Helper()
		var ok bool
		if err := w.QueryRow(ctx, `SELECT shard_change_in_force($1)`, id(i)).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if apply(1) == nil {
		t.Fatal("applied with no zone report")
	}
	// the chain the core recomputes: sha256(previous || the change's hash), from the empty string, over the records handed to the zone
	hashes := map[int][]byte{}
	for i := 1; i <= 3; i++ {
		var h []byte
		if err := pool.QueryRow(ctx, `SELECT hash FROM change_requests WHERE id = $1`, id(i)).Scan(&h); err != nil {
			t.Fatal(err)
		}
		hashes[i] = h
	}
	chain := func(upto int) string {
		var prev []byte
		for i := 1; i <= upto; i++ {
			sum := sha256.Sum256(append(append([]byte{}, prev...), hashes[i]...))
			prev = sum[:]
		}
		return hex.EncodeToString(prev)
	}
	var got string
	if err := w.QueryRow(ctx, `SELECT shard_chain_hash(1)`).Scan(&got); err != nil || got != chain(1) {
		t.Fatalf("the core's chain hash at 1: %q (%v), want %q", got, err, chain(1))
	}
	if err := w.QueryRow(ctx, `SELECT coalesce(shard_chain_hash(3), 'null')`).Scan(&got); err != nil || got != "null" {
		t.Fatalf("a chain with versions not yet handed over must be NULL: %q %v", got, err)
	}
	if !mark(2, true, nil) || !mark(3, true, nil) {
		t.Fatal("marking 2 and 3")
	}
	report := func(name string, v int, h string) {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO zone_status (name, heartbeat, shard_version, shard_hash) VALUES ($1, now(), $2, $3)
			ON CONFLICT (name) DO UPDATE SET heartbeat = now(), shard_version = $2, shard_hash = $3`, name, v, h); err != nil {
			t.Fatal(err)
		}
	}
	// the gateway and a cosigner are at 3, the other cosigner at 1: records 2 and 3 are not in force, record 1 is
	report("gateway", 3, chain(3))
	report("cosigner-b", 3, chain(3))
	report("cosigner-c", 1, chain(1))
	if !inForce(1) || inForce(2) || inForce(3) {
		t.Errorf("in force with a cosigner at 1: %v %v %v", inForce(1), inForce(2), inForce(3))
	}
	if apply(2) == nil {
		t.Error("applied while a cosigner is behind")
	}
	// record 3 applied at two checkers BEFORE the core saw record 2 in force: record 2 is still in force once the third catches up to 2 or past (the chain, not "version equal")
	report("cosigner-c", 2, chain(2))
	if !inForce(1) || !inForce(2) || inForce(3) {
		t.Errorf("a cosigner at 2, the others at 3: %v %v %v", inForce(1), inForce(2), inForce(3))
	}
	// a checker on ANOTHER chain at the version (a split) is at nothing
	report("cosigner-c", 3, strings.Repeat("0", 64))
	if inForce(1) || inForce(2) || inForce(3) {
		t.Errorf("in force with a checker on another chain: %v %v %v", inForce(1), inForce(2), inForce(3))
	}
	if apply(3) == nil {
		t.Error("applied while a checker holds another chain")
	}
	report("cosigner-c", 3, chain(3))
	if !inForce(1) || !inForce(2) || !inForce(3) {
		t.Errorf("all three at 3: %v %v %v", inForce(1), inForce(2), inForce(3))
	}
	if tag, err := w.Exec(ctx, `UPDATE zone_status SET shard_version = 99 WHERE name = 'gateway'`); err != nil || tag.RowsAffected() != 0 {
		t.Errorf("the worker changed the gateway's row: %v %d", err, tag.RowsAffected())
	}
	// gateway replicas: each reports its own row through the gateway's function; a replica behind (heartbeat fresh) holds the change back, a silent one (older than 60 s) does not
	if _, err := gw.Exec(ctx, `SELECT zone_shard_replica_report('gw-0', 3, $1)`, chain(3)); err != nil {
		t.Fatal(err)
	}
	if _, err := gw.Exec(ctx, `SELECT zone_shard_replica_report('gw-1', 1, $1)`, chain(1)); err != nil {
		t.Fatal(err)
	}
	if !inForce(1) || inForce(2) || inForce(3) {
		t.Errorf("a replica at 1: %v %v %v", inForce(1), inForce(2), inForce(3))
	}
	if _, err := pool.Exec(ctx, `UPDATE zone_status SET heartbeat = now() - interval '5 minutes' WHERE name = 'gateway/gw-1'`); err != nil {
		t.Fatal(err)
	}
	if !inForce(3) {
		t.Error("a replica silent for 5 minutes still holds the change back")
	}
	if _, err := gw.Exec(ctx, `SELECT zone_shard_replica_report('bad name!', 1, 'x')`); err == nil {
		t.Error("a replica name that is not a name was accepted")
	}
	denied(t, w, "worker", `INSERT INTO zone_status (name, heartbeat) VALUES ('gateway/x', now())`)
	denied(t, gw, "gateway", `INSERT INTO zone_status (name, heartbeat) VALUES ('gateway/x', now())`) // the gateway writes replica rows only through the function
	if err := apply(3); err != nil {
		t.Errorf("the whole zone reports the record: %v", err)
	}
	if apply(2) != nil || apply(1) != nil {
		t.Error("the earlier records, in force, were not marked applied")
	}
	if err := apply(5); err == nil {
		t.Error("a record the zone refused was marked applied")
	}
	var next int64
	if err := w.QueryRow(ctx, `SELECT shard_next_version()`).Scan(&next); err != nil || next != 4 {
		t.Errorf("next version %d %v", next, err)
	}
}

// outbox_prune is SECURITY DEFINER. Two lines of defence against a caller shadowing `outbox` with a temp table: the service roles cannot create temp tables at all (0030), and the function's
// search_path ends with pg_temp (0059; 0025 as it was lacked it, and Postgres then searches pg_temp FIRST). The second is tested with a session that CAN make temp tables (the owner's).
func TestOutboxPruneIgnoresATempTableNamedOutbox(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	denied(t, as(t, pool, relay), "relay", `CREATE TEMP TABLE outbox (seq bigint)`)

	var seq int64
	if err := pool.QueryRow(ctx, `INSERT INTO outbox (id, topic, key, payload, created_at, published_at)
		VALUES (gen_random_uuid(), 'qv.deposits', 'k', '{}', now() - interval '400 days', now() - interval '60 days') RETURNING seq`).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	c, err := pool.Acquire(ctx) // one session: the temp table lives in it
	if err != nil {
		t.Fatal(err)
	}
	defer c.Release()
	// the shadow: same columns, one row the real table does not have, old enough to be pruned
	for _, q := range []string{
		`CREATE TEMP TABLE outbox (seq bigint, topic text, published_at timestamptz, chained_at timestamptz)`,
		`INSERT INTO pg_temp.outbox VALUES (-1, 'qv.deposits', now() - interval '60 days', NULL)`,
	} {
		if _, err := c.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	var n int64
	if err := c.QueryRow(ctx, `SELECT outbox_prune(interval '30 days', 10)`).Scan(&n); err != nil {
		t.Fatalf("outbox_prune with a temp table named outbox: %v", err)
	}
	var real, shadow int
	if err := c.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.outbox WHERE seq = $1), (SELECT count(*) FROM pg_temp.outbox)`, seq).Scan(&real, &shadow); err != nil {
		t.Fatal(err)
	}
	if n != 1 || real != 0 || shadow != 1 {
		t.Errorf("deleted %d (want 1), real row left %d (want 0), shadow rows %d (want 1): the function acted on the caller's table", n, real, shadow)
	}
}
