#!/usr/bin/env bash
# make test-db: the tests that need Postgres, run the way CI's `test` job runs them, and never skipped for want of a database.
#   - the PKI (scripts/pki.sh, OpenBao) and both Postgres servers (ci/infra.sh start --postgres, free host ports), exactly the CI set-up
#   - DATABASE_URL, QV_SIGNING_DB_URL, QV_PKI_DIR exported, QV_REQUIRE_DB=1: the DB helper (internal/db/dbtest) FAILS a test that cannot get a database instead of skipping it
#   - go test -json over every package whose tests use dbtest (not e2e/: those need chains and HSMs, make test-e2e-*), then a second line of defence: any skipped test whose
#     reason names a database (DATABASE_URL, dbtest, QV_SIGNING_DB_URL, QV_REQUIRE_DB) fails the run, for a skip that does not go through the helper
# Rule: a change that touches the database, a migration, a role, a grant or a service that reads or writes it runs this before it is pushed (CONTRIBUTING.md, "Testing").
# Environment: QV_TEST_DB_KEEP=1 leaves the containers up; QV_TEST_DB_PKGS="./internal/db ./internal/flow" narrows the packages; extra arguments go to go test.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
export QV_PKI_DIR="${QV_PKI_DIR:-$ROOT/data/pki}"
export QV_BAO_STATE="${QV_BAO_STATE:-$ROOT/data/openbao}"
trap '[ -n "${QV_TEST_DB_KEEP:-}" ] || docker compose down > /dev/null 2>&1 || true' EXIT

echo "== certificates (scripts/pki.sh)"
./scripts/pki.sh > /tmp/qv-test-db-pki.log 2>&1 || { cat /tmp/qv-test-db-pki.log; echo "test-db: scripts/pki.sh failed (a stale data/openbao from an earlier OpenBao volume: delete data/openbao and data/pki)" >&2; exit 1; }

echo "== Postgres (ci/infra.sh)"
P="$QV_PKI_DIR"
export DATABASE_URL="postgres://qv@localhost:55432/quorumvault?sslmode=verify-full&sslrootcert=$P/business/admin/ca.crt&sslcert=$P/business/admin/tls.crt&sslkey=$P/business/admin/tls.key"
export QV_SIGNING_DB_URL="postgres://qv@localhost:55433/qv_signing?sslmode=verify-full&sslrootcert=$P/signing/admin/ca.crt&sslcert=$P/signing/admin/tls.crt&sslkey=$P/signing/admin/tls.key"
while IFS= read -r l; do export "$l"; done < <(ci/infra.sh ports)   # free ports, the URLs rewritten to them
export QV_PG_PORT_PREFERRED="$QV_PG_PORT" QV_SIGNING_DB_PORT_PREFERRED="$QV_SIGNING_DB_PORT"
ci/infra.sh start --postgres > /dev/null
ci/infra.sh wait > /dev/null
echo "postgres on $QV_PG_PORT, signing-db on $QV_SIGNING_DB_PORT"
export QV_REQUIRE_DB=1

if [ -n "${QV_TEST_DB_PKGS:-}" ]; then pkgs=($QV_TEST_DB_PKGS)
else
  pkgs=(); while IFS= read -r d; do pkgs+=("./$d"); done < <(grep -rl 'db/dbtest"' --include='*_test.go' . | xargs -n1 dirname | sed 's#^\./##' | grep -v '^e2e/' | sort -u)
fi
echo "== go test (${#pkgs[@]} packages, QV_REQUIRE_DB=1)"
out="$(mktemp)"; rc=0
go test -json -count=1 -p 3 -timeout 20m "$@" "${pkgs[@]}" > "$out" || rc=$?
python3 ci/test-db-report.py "$out" || rc=$?
[ "$rc" = 0 ] || { echo "test-db: FAILED (go test or a skipped DB test; the log is $out)"; exit 1; }
rm -f "$out"; echo "test-db: ok"
