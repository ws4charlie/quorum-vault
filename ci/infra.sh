#!/usr/bin/env bash
# The services a CI job's tests talk to, started in the background so the job can do its other set-up meanwhile, and waited for right before the tests.
#   ci/infra.sh start [--anvil] [--infra] [--bitcoind] [--solana]   returns at once
#                                                         --postgres picks free host ports (25432 and 25433 when they can be bound: below the kernel's ephemeral range, which an outbound connection can hold) and hands them to the later steps of a job
#                                                         through GITHUB_ENV (QV_PG_PORT, QV_SIGNING_DB_PORT, DATABASE_URL, QV_SIGNING_DB_URL); a compose failure is retried up to three times after a teardown, with a growing wait and new ports
#   ci/infra.sh ports                                     prints the ports --postgres would take (ci/infra_test.sh)
#   ci/infra.sh wait                                      blocks until everything started is ready (5 minutes at most); logs on failure
#     --anvil     anvil, chain id 11155111, on 127.0.0.1:18545 (EVM jobs and the signing job)
#     --infra     Temporal and Redpanda (docker compose profile infra)
#     --bitcoind  bitcoind in regtest on 127.0.0.1:18443 (docker compose profile btc)
#     --solana    solana-test-validator on 127.0.0.1:18899 (docker compose profile solana; the image is built from ci/solana)
#     --postgres  the business Postgres on 127.0.0.1:55432 and the signing zone's on 55433, TLS with client certificates only (needs scripts/pki.sh first: OpenBao PKI; QV_PKI_DIR)
#     --keycloak  the dev Keycloak on 127.0.0.1:8180 (docker compose profile identity; the realm in deploy/keycloak)
# Run from the checkout, on the host (compose reads docker-compose.yml). State is in $QV_INFRA_DIR (default $RUNNER_TEMP/qv-infra).
set -uo pipefail
cd "$(dirname "$0")/.."
DIR="${QV_INFRA_DIR:-${RUNNER_TEMP:-/tmp}/qv-infra}"
FOUNDRY=ghcr.io/foundry-rs/foundry:v1.8.5

bg() { # bg <name> <command...>: runs in the background; <name>.status holds the exit code when it is over
  local name=$1; shift
  ( "$@" >"$DIR/$name.log" 2>&1; echo $? >"$DIR/$name.status" ) </dev/null &
  disown
}

start_anvil() {
  docker run -d --name anvil -p 127.0.0.1:18545:8545 "$FOUNDRY" "anvil --host 0.0.0.0 --chain-id 11155111" || return 1
  for _ in $(seq 1 60); do
    curl -sf -X POST -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' http://127.0.0.1:18545 && { echo; return 0; }
    sleep 1
  done
  docker logs anvil
  return 1
}

# A host port that can be BOUND: the Postgres containers publish on the host (the tests and the services dial 127.0.0.1:<port>), and a fixed 55432 failed on a runner more than once ("failed to
# set up container networking: driver failed programming external connectivity ... address already in use"), three times in a row on the same ports although every check said they were free.
# The cause is the kernel's ephemeral port range (32768-60999 by default), which holds 55432 and 55433: an OUTBOUND connection of any process on the runner (a pull, a test client) can have one of
# them as its source port. That socket is not listening, so a connect probe and `docker ps` read the port as free, but bind() (what docker-proxy does) fails with EADDRINUSE until the
# connection ends. So: (1) the defaults are below the ephemeral range, (2) a candidate is tested by BINDING it, with SO_REUSEADDR as docker does, and by `ss` for a socket in any state, and
# (3) a retry never takes a port that has just failed.
EPHEMERAL_LOW=32768 EPHEMERAL_HIGH=60999
read_ephemeral() { # QV_EPHEMERAL_RANGE ("LOW HIGH") overrides /proc (tests)
  local r="${QV_EPHEMERAL_RANGE:-$(cat /proc/sys/net/ipv4/ip_local_port_range 2>/dev/null || true)}"
  # shellcheck disable=SC2086
  set -- $r
  if [ $# -eq 2 ] && [ "$1" -gt 0 ] 2>/dev/null && [ "$2" -ge "$1" ] 2>/dev/null; then EPHEMERAL_LOW=$1 EPHEMERAL_HIGH=$2; fi
}
in_ephemeral() { [ "$1" -ge "$EPHEMERAL_LOW" ] && [ "$1" -le "$EPHEMERAL_HIGH" ]; }
port_busy() { # PORT
  (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
  docker ps --format '{{.Ports}}' 2>/dev/null | grep -Eq "(^|[ ,:])$1->" && return 0
  if command -v ss > /dev/null 2>&1 && [ -n "$(ss -Htan "( sport = :$1 )" 2>/dev/null)" ]; then return 0; fi # any socket on the port, whatever its state (an outbound connection from it, TIME-WAIT)
  if command -v python3 > /dev/null 2>&1; then # the bind itself, as docker-proxy does it
    python3 -c 'import socket,sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(1)
except OSError:
    sys.exit(1)' "$1" 2>/dev/null || return 0
  fi
  return 1
}
free_port() { # PREFERRED [AVOID...]: the preferred port when it can be bound, else the next one that can; never one outside 1024-65535, in the ephemeral range, in QV_PORTS_AVOID or in AVOID
  local p=$1 a; shift
  read_ephemeral
  while :; do
    [ "$p" -le 65535 ] || { echo "infra: no free port from $1 up" >&2; return 1; }
    if ! in_ephemeral "$p" && ! port_busy "$p"; then
      case " ${QV_PORTS_AVOID:-} $* " in *" $p "*) ;; *) echo "$p"; return 0 ;; esac
    fi
    p=$((p + 1))
  done
}
# pick_ports chooses QV_PG_PORT and QV_SIGNING_DB_PORT (the compose file's variables), exports them and, in a GitHub job, hands the choice to the later steps: GITHUB_ENV sets the two
# variables and rewrites DATABASE_URL and QV_SIGNING_DB_URL (the jobs set them with the default ports) to the chosen ones. Outside a job it prints the assignments.
pick_ports() {
  local pg sg
  pg=$(free_port "${QV_PG_PORT_PREFERRED:-25432}") || return 1; sg=$(free_port "${QV_SIGNING_DB_PORT_PREFERRED:-25433}" "$pg") || return 1
  export QV_PG_PORT=$pg QV_SIGNING_DB_PORT=$sg
  echo "infra: postgres on 127.0.0.1:$pg, signing-db on 127.0.0.1:$sg"
  local url=${DATABASE_URL:-} surl=${QV_SIGNING_DB_URL:-}
  url=$(printf '%s' "$url" | sed -E "s#(localhost|127\.0\.0\.1):[0-9]+/#\1:$pg/#"); surl=$(printf '%s' "$surl" | sed -E "s#(localhost|127\.0\.0\.1):[0-9]+/#\1:$sg/#")
  if [ -n "${GITHUB_ENV:-}" ]; then
    { echo "QV_PG_PORT=$pg"; echo "QV_SIGNING_DB_PORT=$sg"
      [ -z "$url" ] || echo "DATABASE_URL=$url"; [ -z "$surl" ] || echo "QV_SIGNING_DB_URL=$surl"; } >> "$GITHUB_ENV"
  fi
  if [ -n "${QV_INFRA_PRINT:-}" ]; then echo "QV_PG_PORT=$pg"; echo "QV_SIGNING_DB_PORT=$sg"; echo "DATABASE_URL=$url"; echo "QV_SIGNING_DB_URL=$surl"; fi
}

compose_up() { # compose_up <profile flags...> -- <services...>: the Solana validator image is pulled (built once by the `changes` job), not built here
  local flags=()
  while [ "$1" != "--" ]; do flags+=("$1"); shift; done
  shift
  for s in "$@"; do
    if [ "$s" = solana ]; then
      QV_SOLANA_IMAGE="$(cd "$(dirname "$0")/.." && ci/image-tag.sh solana)"
      export QV_SOLANA_IMAGE
      "$(dirname "$0")/ensure-image.sh" use solana || return 1
    fi
  done
  # at most three more tries, each after a teardown of these services, a wait that grows (5 s, 15 s, 30 s: the kernel and docker need time to let go of a port or a network) and a NEW choice of
  # ports that never repeats the ports that failed: a failure to bind or to program the container networking is the runner's, not the test's
  local try=0 rc=0 waits=(5 15 30)
  while :; do
    docker compose ${flags[@]+"${flags[@]}"} up -d --wait "$@" && return 0
    rc=$?
    try=$((try + 1))
    [ "$try" -le 3 ] || return "$rc"
    echo "infra: docker compose up failed (exit $rc); retry $try of 3 in ${waits[$((try - 1))]} s after a teardown" >&2
    case " $* " in *" postgres "*)
      # who holds the ports we had (a diagnosis for the next person): any socket on them, in any state
      command -v ss > /dev/null 2>&1 && ss -tanp "( sport = :${QV_PG_PORT:-0} or sport = :${QV_SIGNING_DB_PORT:-0} )" >&2 || true
      QV_PORTS_AVOID="${QV_PORTS_AVOID:-} ${QV_PG_PORT:-} ${QV_SIGNING_DB_PORT:-}"; export QV_PORTS_AVOID ;;
    esac
    docker compose ${flags[@]+"${flags[@]}"} rm -sf "$@" >&2 || true
    docker network prune -f >&2 || true # a network left by the failed attempt (the project's own, in use, stays)
    sleep "${waits[$((try - 1))]}"
    case " $* " in *" postgres "*) pick_ports >&2 || return 1 ;; esac
  done
}

case "${1:-}" in
ports) # prints the ports the Postgres containers would get (tests: ci/infra_test.sh); QV_PG_PORT_PREFERRED and QV_SIGNING_DB_PORT_PREFERRED move the starting point
  QV_INFRA_PRINT=1 pick_ports | grep -E '^(QV_|DATABASE_URL)'
  ;;
start)
  shift
  rm -rf "$DIR"; mkdir -p "$DIR"
  anvil=0; services=(); profiles=()
  for a in "$@"; do
    case "$a" in
      --anvil) anvil=1 ;;
      --infra) profiles+=(--profile infra); services+=(temporal-db temporal temporal-gate redpanda) ;;
      --bitcoind) profiles+=(--profile btc); services+=(bitcoind) ;;
      --solana) profiles+=(--profile solana); services+=(solana) ;;
      --postgres) services+=(postgres signing-db); pick_ports ;;
      --keycloak) scripts/keycloak-env.sh; profiles+=(--profile identity); services+=(keycloak) ;;
      *) echo "unknown flag $a" >&2; exit 2 ;;
    esac
  done
  [ "$anvil" = 1 ] && bg anvil start_anvil
  # One compose command for everything it starts: two at once would race to create the project's network.
  [ "${#services[@]}" -gt 0 ] && bg compose compose_up ${profiles[@]+"${profiles[@]}"} -- "${services[@]}"
  echo "started in the background; logs in $DIR"
  ;;
wait)
  deadline=$((SECONDS + 300))
  failed=0
  for name in anvil compose; do
    [ -e "$DIR/$name.log" ] || continue
    while [ ! -e "$DIR/$name.status" ]; do
      if [ "$SECONDS" -gt "$deadline" ]; then echo "timed out waiting for $name"; failed=1; break; fi
      sleep 0.5
    done
    rc="$(cat "$DIR/$name.status" 2>/dev/null || echo timeout)"
    echo "---- $name: exit $rc ----"
    if [ "$rc" != 0 ]; then failed=1; cat "$DIR/$name.log"; fi
  done
  if [ "$failed" != 0 ]; then
    docker ps -a || true
    docker compose --profile infra --profile btc --profile solana --profile identity logs --tail 80 || true
    exit 1
  fi
  echo "services are ready"
  ;;
*)
  echo "usage: $0 start [--anvil] [--infra] [--postgres] [--bitcoind] [--solana] [--keycloak] | wait" >&2
  exit 2
  ;;
esac
