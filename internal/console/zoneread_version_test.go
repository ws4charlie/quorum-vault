package console

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/change"
	"github.com/ws4charlie/quorum-vault/internal/console/zoneread"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/pki"
	"github.com/ws4charlie/quorum-vault/internal/pki/pkitest"
)

// insertAppliedGatePayload is insertAppliedGateChange with the id and the whole payload given (the payload may be one the core would never store).
func insertAppliedGatePayload(t *testing.T, pool *pgxpool.Pool, id, payload string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	canon, err := change.Canonical(change.Header{ID: id, Org: "o", Kind: "gate_setting", RequestedBy: "r", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}, []byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	h := change.Hash(canon)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	for _, q := range []string{
		`SET LOCAL session_replication_role = replica`, // the insert guard and the state machine are bypassed on purpose: the test is of the reader
		fmt.Sprintf(`INSERT INTO change_requests (id, org, kind, payload, canonical, hash, requested_by, created_at, expires_at, idempotency_key, request_hash, status)
			VALUES ('%s', 'o', 'gate_setting', '%s', decode('%x', 'hex'), decode('%x', 'hex'), 'r', to_timestamp(%d), to_timestamp(%d), 'k-%s', '\x02', 'applied')`,
			id, payload, canon, h[:], now.Unix(), now.Add(time.Hour).Unix(), id),
	} {
		if _, err := tx.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// V16d fix1: the console's gate base reads an applied change's version the way the database does (gate_change_payload_version), as the core's own role: an
// applied row with a malformed version neither fails the read (it raised 22P02 in ORDER BY ... ::bigint) nor is taken as the base.
func TestGateBaseSkipsAMalformedVersion(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	core, err := pgxpool.New(ctx, pkitest.WithCert(dbtest.ServiceDSN(t, dbtest.DSN(pool), dbtest.RoleCore), pki.ZoneBusiness, "core", pki.ZoneBusiness))
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	for _, n := range []string{"gateway", "cosigner-b", "cosigner-c"} {
		zoneRow1(t, pool, n, 1, ip(3), gj(3))
	}
	// only a malformed applied change: the base is the gateway's published setting
	insertAppliedGatePayload(t, pool, "00000000-0000-4000-8000-0000000000e1", `{"version":"x","setting":{"audience":"aud-bad","wallets":[]}}`)
	b, err := zoneread.GateBase(ctx, core)
	if err != nil || b.Version != 3 || b.Audience == "aud-bad" {
		t.Fatalf("base with only a malformed applied change: %+v %v", b, err)
	}
	// a valid applied change at 3 beside it: that one is the base
	insertAppliedGatePayload(t, pool, "00000000-0000-4000-8000-0000000000e2", `{"version":3,"setting":{"audience":"aud-ok","wallets":[]}}`)
	insertAppliedGatePayload(t, pool, "00000000-0000-4000-8000-0000000000e3", `{"version":99999999999999999999,"setting":{"audience":"aud-big","wallets":[]}}`)
	b, err = zoneread.GateBase(ctx, core)
	if err != nil || b.Version != 3 || b.Audience != "aud-ok" {
		t.Fatalf("base with a valid and two malformed applied changes: %+v %v", b, err)
	}
}
