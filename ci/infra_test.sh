#!/usr/bin/env bash
# Test of ci/infra.sh's choice of the Postgres host ports (the fixed 55432 was taken on a runner more than once): with the default ports occupied by strangers the choice moves, DATABASE_URL and
# QV_SIGNING_DB_URL follow it (in GITHUB_ENV too), and with the ports free nothing changes. Also: a port inside the kernel's ephemeral range is never chosen (an outbound connection can hold it
# and make bind() fail while every connect probe says free), a port held as the SOURCE of an outbound connection is seen as busy where the kernel says so, and a retry avoids the ports that failed.
# No docker needed.
set -uo pipefail
cd "$(dirname "$0")/.."
fail=0; ok() { echo "ok: $*"; }; bad() { echo "FAIL: $*"; fail=1; }
T="$(mktemp -d)"; trap '{ kill ${L1:-} ${L2:-}; wait ${L1:-} ${L2:-}; } 2>/dev/null; rm -rf "$T"' EXIT
URL='postgres://qv@localhost:55432/quorumvault?sslmode=verify-full'; SURL='postgres://qv@localhost:55433/qv_signing?sslmode=verify-full'
base=$((20000 + RANDOM % 10000))   # a block of ports of this test's own, as the "defaults", so a real 55432 on the machine does not matter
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

# the ephemeral range: a preferred port inside it is not chosen
out="$(QV_EPHEMERAL_RANGE="$((base - 10)) $((base + 50))" DATABASE_URL=$URL QV_SIGNING_DB_URL=$SURL ci/infra.sh ports)"
pg="$(sed -n 's/^QV_PG_PORT=//p' <<< "$out")"; sg="$(sed -n 's/^QV_SIGNING_DB_PORT=//p' <<< "$out")"
{ [ -n "$pg" ] && [ "$pg" -gt $((base + 50)) ] && [ -n "$sg" ] && [ "$sg" -gt $((base + 50)) ] && [ "$pg" != "$sg" ]; } && ok "ports inside the ephemeral range are skipped ($pg, $sg)" || bad "a port in the ephemeral range was chosen: $out"
# the defaults themselves are below the kernel's usual range (an outbound connection cannot hold them)
out="$(env -u QV_PG_PORT_PREFERRED -u QV_SIGNING_DB_PORT_PREFERRED QV_EPHEMERAL_RANGE="32768 60999" ci/infra.sh ports)"
pg="$(sed -n 's/^QV_PG_PORT=//p' <<< "$out")"
{ [ -n "$pg" ] && [ "$pg" -lt 32768 ]; } && ok "the default business port ($pg) is below the ephemeral range" || bad "the default port is in the ephemeral range: $out"
# a retry avoids the ports that failed
out="$(QV_PORTS_AVOID="$base $((base + 1))" DATABASE_URL=$URL QV_SIGNING_DB_URL=$SURL ci/infra.sh ports)"
pg="$(sed -n 's/^QV_PG_PORT=//p' <<< "$out")"
{ [ -n "$pg" ] && [ "$pg" != "$base" ] && [ "$pg" != "$((base + 1))" ]; } && ok "ports that just failed are not taken again ($pg)" || bad "a failed port was taken again: $out"
# a port that is the SOURCE of an outbound connection is not listening (connect says free), but binding it fails on Linux: the choice must see it. Where this kernel lets the bind succeed the test says so.
src=$((base + 200)); lport=$((base + 201))
python3 - "$src" "$lport" <<'PY' &
import socket, sys, time
src, lport = int(sys.argv[1]), int(sys.argv[2])
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(("127.0.0.1", lport)); l.listen(1)
c = socket.socket(); c.bind(("127.0.0.1", src)); c.connect(("127.0.0.1", lport))
time.sleep(30)
PY
L3=$!; sleep 1
if python3 -c 'import socket,sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(1)
except OSError:
    sys.exit(1)' "$src" 2> /dev/null; then
  ok "skipped the outbound-source-port case: this kernel ($(uname -s)) lets a listener bind a port an outbound connection uses (Linux does not)"
else
  out="$(QV_PG_PORT_PREFERRED=$src QV_SIGNING_DB_PORT_PREFERRED=$((src + 5)) ci/infra.sh ports)"
  pg="$(sed -n 's/^QV_PG_PORT=//p' <<< "$out")"
  [ -n "$pg" ] && [ "$pg" != "$src" ] && ok "a port held as the source of an outbound connection is skipped ($src -> $pg)" || bad "the port held by an outbound connection was chosen: $out"
fi
kill $L3 2> /dev/null; wait $L3 2> /dev/null
exit $fail
