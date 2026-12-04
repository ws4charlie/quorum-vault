#!/usr/bin/env bash
# The services a CI job's tests talk to, started in the background so the job can do its other set-up meanwhile, and waited for right before the tests.
#   ci/infra.sh start [--anvil] [--infra] [--bitcoind] [--solana]   returns at once
#                                                         --postgres picks free host ports (55432 and 55433 when free) and hands them to the later steps of a job
#                                                         through GITHUB_ENV (QV_PG_PORT, QV_SIGNING_DB_PORT, DATABASE_URL, QV_SIGNING_DB_URL); a compose failure is retried twice after a teardown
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

# A host port that nothing listens on and no container publishes: the preferred one when it is free, else the next free one. The Postgres containers publish on the host (the tests
# and the services dial 127.0.0.1:<port>), and a fixed 55432 was taken more than once on a runner ("port is already allocated", "failed to set up container networking: driver
# failed programming external connectivity"): a leftover container of an earlier step, a second compose project, or a stranger on the host.
port_busy() { # PORT
  (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
  docker ps --format '{{.Ports}}' 2>/dev/null | grep -Eq "(^|[ ,:])$1->" && return 0
  return 1
}
free_port() { # PREFERRED [AVOID]
  local p=$1
  while port_busy "$p" || [ "$p" = "${2:-}" ]; do p=$((p + 1)); done
  echo "$p"
}
# pick_ports chooses QV_PG_PORT and QV_SIGNING_DB_PORT (the compose file's variables), exports them and, in a GitHub job, hands the choice to the later steps: GITHUB_ENV sets the two
# variables and rewrites DATABASE_URL and QV_SIGNING_DB_URL (the jobs set them with the default ports) to the chosen ones. Outside a job it prints the assignments.
pick_ports() {
  local pg sg
  pg=$(free_port "${QV_PG_PORT_PREFERRED:-55432}"); sg=$(free_port "${QV_SIGNING_DB_PORT_PREFERRED:-55433}" "$pg")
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
  # at most two more tries, each after a teardown of these services and a new choice of ports: a failure to bind or to program the container networking is the runner's, not the test's
  local try=0 rc=0
  while :; do
    docker compose ${flags[@]+"${flags[@]}"} up -d --wait "$@" && return 0
    rc=$?
    try=$((try + 1))
    [ "$try" -le 2 ] || return "$rc"
    echo "infra: docker compose up failed (exit $rc); retry $try of 2 after a teardown" >&2
    docker compose ${flags[@]+"${flags[@]}"} rm -sf "$@" >&2 || true
    case " $* " in *" postgres "*) pick_ports >&2 ;; esac
    sleep 3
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
