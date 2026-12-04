#!/usr/bin/env bash
# Test of ci/infra.sh's choice of the Postgres host ports (the fixed 55432 was taken on a runner more than once): with the default ports occupied by strangers the choice moves, DATABASE_URL and
# QV_SIGNING_DB_URL follow it (in GITHUB_ENV too), and with the ports free nothing changes. No docker needed.
set -uo pipefail
cd "$(dirname "$0")/.."
fail=0; ok() { echo "ok: $*"; }; bad() { echo "FAIL: $*"; fail=1; }
T="$(mktemp -d)"; trap '{ kill ${L1:-} ${L2:-}; wait ${L1:-} ${L2:-}; } 2>/dev/null; rm -rf "$T"' EXIT
URL='postgres://qv@localhost:55432/quorumvault?sslmode=verify-full'; SURL='postgres://qv@localhost:55433/qv_signing?sslmode=verify-full'
base=$((20000 + RANDOM % 20000))   # a block of ports of this test's own, as the "defaults", so a real 55432 on the machine does not matter
export QV_PG_PORT_PREFERRED=$base QV_SIGNING_DB_PORT_PREFERRED=$((base + 1))
URL="${URL/55432/$base}"; SURL="${SURL/55433/$((base + 1))}"

out="$(DATABASE_URL=$URL QV_SIGNING_DB_URL=$SURL ci/infra.sh ports)"
grep -q "^QV_PG_PORT=$base\$" <<< "$out" && grep -q "^QV_SIGNING_DB_PORT=$((base + 1))\$" <<< "$out" && ok "free ports: the defaults are kept" || bad "free ports: $out"

occupy() { python3 -c 'import socket,sys,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(1); time.sleep(60)' "$1" & }
occupy "$base"; L1=$!; occupy "$((base + 1))"; L2=$!
sleep 1
out="$(DATABASE_URL=$URL QV_SIGNING_DB_URL=$SURL GITHUB_ENV=$T/env ci/infra.sh ports)"
pg="$(sed -n 's/^QV_PG_PORT=//p' <<< "$out")"; sg="$(sed -n 's/^QV_SIGNING_DB_PORT=//p' <<< "$out")"
{ [ -n "$pg" ] && [ "$pg" != "$base" ] && [ "$pg" != "$((base + 1))" ]; } && ok "the business port moved from $base to $pg" || bad "the busy port $base was chosen again: $out"
{ [ -n "$sg" ] && [ "$sg" != "$pg" ] && [ "$sg" != "$((base + 1))" ]; } && ok "the signing port moved from $((base + 1)) to $sg (and differs from the business one)" || bad "the signing port: $out"
grep -q "^DATABASE_URL=.*localhost:$pg/quorumvault" <<< "$out" && grep -q "^QV_SIGNING_DB_URL=.*localhost:$sg/qv_signing" <<< "$out" && ok "the URLs follow the ports" || bad "the URLs: $out"
grep -q "sslmode=verify-full" <<< "$out" || bad "the rewrite lost the rest of the URL: $out"
[ -s "$T/env" ] && grep -q "^QV_PG_PORT=$pg\$" "$T/env" && grep -q "^DATABASE_URL=.*:$pg/" "$T/env" && ok "GITHUB_ENV carries the choice" || bad "GITHUB_ENV: $(cat "$T/env" 2>/dev/null)"
bash -c 'set -u; profiles=(); echo ${profiles[@]+"${profiles[@]}"}' > /dev/null 2>&1 && ok "the empty-array form infra.sh uses works under set -u in this bash ($BASH_VERSION)" || bad "the empty-array form fails in this bash"
exit $fail
