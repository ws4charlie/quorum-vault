#!/usr/bin/env bash
# Test of ci/test-db-report.py (the second line of defence of `make test-db`) and of the first (the DB helper fails under QV_REQUIRE_DB=1): a test skipped for want of a database fails the report; an
# unrelated skip does not; and the helper turns "no DATABASE_URL" into a failure with the flag and a skip without it.
set -u
cd "$(dirname "$0")/.."
fail=0; ok() { echo "ok: $*"; }; bad() { echo "FAIL: $*"; fail=1; }
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
ev() { printf '{"Action":"%s","Package":"p","Test":"%s","Output":"%s"}\n' "$1" "$2" "$3"; }
{ ev run TestA ""; ev output TestA "    x_test.go:9: dbtest: DATABASE_URL is not set (see .env.example; \`make db-up\`)\\n"; ev skip TestA ""; ev pass TestB ""; } > "$T/db.json"
python3 ci/test-db-report.py "$T/db.json" > "$T/o" 2>&1 && bad "a test skipped for want of a database passed the report" || { grep -q 'skipped for want of a database' "$T/o" && ok "a DB skip fails the report"; }
{ ev run TestC ""; ev output TestC "    y_test.go:3: needs a local chain\\n"; ev skip TestC ""; ev pass TestB ""; } > "$T/other.json"
python3 ci/test-db-report.py "$T/other.json" > "$T/o" 2>&1 && ok "an unrelated skip is reported and does not fail" || bad "an unrelated skip failed the report: $(cat "$T/o")"
( unset DATABASE_URL; QV_REQUIRE_DB=1 go test -count=1 -run 'TestDefaultPoolIsOpenable|TestMigrate|Test' ./internal/flow 2>&1 | grep 'QV_REQUIRE_DB=1' > /dev/null ) && ok "QV_REQUIRE_DB=1: a missing database fails the DB helper" || bad "QV_REQUIRE_DB=1 did not fail on a missing database"
( unset DATABASE_URL QV_REQUIRE_DB; go test -count=1 -v -run 'Test' ./internal/flow 2>&1 | grep -- '--- SKIP' > /dev/null ) && ok "without the flag the same tests skip (the slip this guards)" || bad "without the flag nothing skipped?"
exit $fail
