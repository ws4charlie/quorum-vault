#!/usr/bin/env bash
# Onboards one AgentGate into this checkout's kind cluster (after `make kind-up`) and writes everything Gate needs into an output directory, one file per value
# (README, "AgentGate onboarding"). Idempotent: run it again and it changes nothing (no second client, wallet or token; funding tops up to --fund).
#   ci/kind/gate.sh --pubkey FILE --kid KID [--namespace agentgate] --fund ATOMIC_USDC --out DIR
#   make kind-gate PUBKEY=FILE KID=KID NAMESPACE=agentgate FUND=ATOMIC_USDC OUT=DIR [KEEP=1]
#   ci/kind/gate.sh --chain base-sepolia --pubkey FILE --kid KID [--namespace agentgate] --out DIR [--rpc-url-file FILE]
#   make kind-gate CHAIN=base-sepolia PUBKEY=FILE KID=KID NAMESPACE=agentgate OUT=DIR [RPC_URL_FILE=FILE]
# --chain base-sepolia (gate-sepolia.sh, README "Gate on Base Sepolia"): Gate's shard 1 pays real Circle USDC on Base Sepolia through a second EVM chain and
# a second qv-business release; no --fund (nothing is minted: the human funds the printed address from Circle's faucet), keep mode implied.
# --chain base (gate-base.sh, README "Gate on Base mainnet (pilot)"): the same on Base mainnet, a small, capped mainnet pilot: --rpc-url-file required, keyset
# hot-main-1, release qv-business-base, and a key no other mode ever uses.
# A lane stopped by make kind-gate-pause (pause.sh) stays stopped: gate.sh keeps the pause setting, only make kind-gate-resume lifts it.
# QV_KIND_KEEP_GATE=1 (make KEEP=1): keep mode, keyset hot-1 is kept in a keep dir outside .work and restored after kind-down / kind-up (keep.sh, README "Keep mode").
# Relative paths are read against the caller's directory, so another repository can call "$QV_REPO/ci/kind/gate.sh" from its own. QV_KIND_NAME names the cluster.
#
# What it does, all kind-only and from the lane's gitignored work dir (nothing secret is printed or written outside it and OUT):
#   - Gate's own hot shard 1: an ECDSA 2-of-3 keyset `hot-1` on the three parties (DKG once, as dkg.sh makes hot-0). The lane's shard 0 stays Vault's: Gate
#     governs a whole shard (every asset), so Vault's withdrawals and sweeps keep working next to Gate
#   - the mock USDC with EIP-3009 on anvil (deployed once, its address kept in the work dir) and the Gate wallet (shard 1) holding --fund of it
#   - the zone: shard 1 (its address and signer), USDC with x402 on it and two operators (keys made once in the work dir) in the gateway's and the cosigners' config; the gate setting
#     (Gate's key, the wallet, small fast-lane limits) signed by both operators and applied to the three guard databases with qv-approvers
#   - Keycloak: realm role `gate` and the confidential client `agentgate` (client credentials only) with that role; its secret goes to OUT/client_secret only
#   - the core: the gate section, shard 1 and USDC in the custody config, `agentgate.enabled` and the client in oidc.serviceClients (an overlay values file in
#     the work dir, lib.sh biz_values: values-kind.yaml stays as it is), and the books' USDC on the wallet topped up to --fund
#   - the certificate: Gate's client certificate (qv-certs catalog entry `agentgate`, Secret qv-agentgate-tls) copied to OUT
#   - the network: NetworkPolicies that let --namespace reach the core's port, Keycloak's port and anvil's port, nothing else; a Service `qv-core` (the name in
#     the core's server certificate) so Gate dials a name that the certificate carries
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
usage() { echo "usage: gate.sh --pubkey FILE --kid KID [--namespace agentgate] --fund ATOMIC_USDC --out DIR" >&2
  echo "       gate.sh --chain base-sepolia --pubkey FILE --kid KID [--namespace agentgate] --out DIR [--rpc-url-file FILE] [--rpc-log-chunk BLOCKS]" >&2
  echo "       gate.sh --chain base --pubkey FILE --kid KID [--namespace agentgate] --out DIR --rpc-url-file FILE [--rpc-log-chunk BLOCKS]   (Base mainnet)" >&2; exit 2; }
abs() { case "$1" in /*) printf %s "$1";; *) printf %s "$PWD/$1";; esac; }
PUBKEY="" KID="" GNS=agentgate FUND="" OUT="" CHAIN="" RPC_URL_FILE="" LOG_CHUNK=""
while [ $# -gt 0 ]; do
  case "$1" in
    --pubkey) PUBKEY="$(abs "${2:?}")"; shift 2;;
    --kid) KID="${2:?}"; shift 2;;
    --namespace) GNS="${2:?}"; shift 2;;
    --fund) FUND="${2:?}"; shift 2;;
    --out) OUT="$(abs "${2:?}")"; shift 2;;
    --chain) CHAIN="${2:?}"; shift 2;;
    --rpc-url-file) RPC_URL_FILE="$(abs "${2:?}")"; shift 2;;
    --rpc-log-chunk) LOG_CHUNK="${2:?}"; shift 2;;
    *) usage;;
  esac
done
case "$CHAIN" in
  ""|evm-kind) CHAIN=""; [ -z "$RPC_URL_FILE" ] || { echo "gate.sh: --rpc-url-file is for --chain base-sepolia and --chain base" >&2; exit 2; } ;;
  base-sepolia)
    # the real chain: no mock token, no mint, no setBalance. Gate's wallet is funded by a person from Circle's faucet
    [ -z "$FUND" ] || { echo "gate.sh: --fund is refused with --chain base-sepolia: nothing is minted there; fund the address it prints from Circle's faucet" >&2; exit 2; }
    [ -z "$RPC_URL_FILE" ] || [ -s "$RPC_URL_FILE" ] || { echo "gate.sh: no RPC URL file $RPC_URL_FILE" >&2; exit 2; }
    FUND=0 ;;
  base)
    # Base mainnet: real money. Nothing is minted, and there is no default RPC (whose it is, the operator says)
    [ -z "$FUND" ] || { echo "gate.sh: --fund is refused with --chain base: nothing is minted on Base mainnet; send USDC yourself to the address it prints" >&2; exit 2; }
    [ -n "$RPC_URL_FILE" ] || { echo "gate.sh: --chain base needs --rpc-url-file (RPC_URL_FILE): a 0600 file with an https URL of a Base mainnet node; there is no default" >&2; exit 2; }
    [ -s "$RPC_URL_FILE" ] || { echo "gate.sh: no RPC URL file $RPC_URL_FILE" >&2; exit 2; }
    FUND=0 ;;
  *) echo "gate.sh: --chain must be evm-kind (the lane's anvil, default), base-sepolia or base" >&2; exit 2 ;;
esac
# RPC_LOG_CHUNK: blocks per eth_getLogs call of the core on a real chain, at most what its RPC provider allows (the core's log_chunk_blocks)
[ -z "$LOG_CHUNK" ] || [ -n "$CHAIN" ] || { echo "gate.sh: --rpc-log-chunk (RPC_LOG_CHUNK) is for --chain base-sepolia and --chain base" >&2; exit 2; }
LOG_CHUNK="${LOG_CHUNK:-2000}"
[[ "$LOG_CHUNK" =~ ^[1-9][0-9]{0,4}$ ]] && [ "$LOG_CHUNK" -le 10000 ] || { echo "gate.sh: --rpc-log-chunk (RPC_LOG_CHUNK) must be 1 to 10000 blocks" >&2; exit 2; }
[ -n "$PUBKEY" ] && [ -n "$KID" ] && [ -n "$FUND" ] && [ -n "$OUT" ] || usage
[ -s "$PUBKEY" ] || { echo "gate.sh: no public key file $PUBKEY" >&2; exit 2; }
[[ "$FUND" =~ ^[0-9]+$ ]] || { echo "gate.sh: --fund must be atomic USDC units (an integer)" >&2; exit 2; }
[[ "$KID" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || { echo "gate.sh: --kid must be 1-64 of [A-Za-z0-9._-]" >&2; exit 2; }
[[ "$GNS" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] || { echo "gate.sh: --namespace is not a namespace name" >&2; exit 2; }
. "$here/lib.sh"
trace_failures
cd "$QV_KIND_ROOT"
S="$WORK/secrets"; C="$WORK/cfg"; G="$WORK/gate"; mkdir -p "$G"; chmod 700 "$G"
[ -d "$OUT" ] || { mkdir -p "$OUT"; chmod 700 "$OUT"; }   # a directory the caller made keeps its own mode
. "$here/gate-sepolia.sh"; . "$here/gate-base.sh"
[ "$CHAIN" != "$MAIN_CHAIN" ] || base_profile
# Base mainnet: a URL that is not one is refused before anything else, also with no cluster. Every other mode first refuses a cluster or keep dir that holds
# the mainnet key, and base mode one that holds another mode's
if [ "$CHAIN" = "$MAIN_CHAIN" ]; then
  mkdir -p "$G/url.$$"; chmod 700 "$G/url.$$"
  [ ! -x "$G/kindgate" ] || cp -p "$G/kindgate" "$G/url.$$/kindgate"   # an earlier run's, if it is current: go build then links nothing
  go build -o "$G/url.$$/kindgate" ./ci/kind/tools/kindgate && ( umask 077; tr -d '\r' < "$RPC_URL_FILE" | sed -n '/./{p;q;}' | tr -d ' \t' > "$G/url.$$/u" ) \
    && url_info="$("$G/url.$$/kindgate" urlinfo -chain "$CHAIN" -file "$G/url.$$/u")" || { rm -rf "${G:?}/url.$$"; exit 2; }
  rm -rf "${G:?}/url.$$"
  if [ "$(jq -r .stand_in <<< "$url_info")" = true ]; then
    main_refuse_other gate.sh "base mode with a stand-in" sim || exit 1
    SEP_KEEP_MARK=$MAIN_SIM_MARK
    [ "${QV_KIND_BASE_SIM_KEEP:-}" != 1 ] || base_refuse_keep || exit 1
  else base_refuse_keep && base_refuse_work || exit 1; fi
else main_refuse_other gate.sh "${CHAIN:-evm-kind} mode" || exit 1; fi
[ -s "$C/signing.json" ] && [ -s "$C/custody-evm.json" ] || { echo "gate.sh: no lane configs in $C: run make kind-up first (cluster $QV_KIND_NAME)" >&2; exit 1; }
# one run at a time per cluster (macOS has no flock): a lock dir with the owner's pid; a lock whose owner is gone is taken over
LOCK="$G/lock"
# a stale lock is first renamed to a name of this run's own, then removed: two waiters that both see it stale cannot remove each other's fresh lock
# (only one rename of the stale dir succeeds; the other finds the name gone and tries mkdir again). A lock with no pid file yet is fresh for 10 s.
until mkdir "$LOCK" 2>/dev/null; do
  owner=""; [ ! -s "$LOCK/pid" ] || owner="$(cat "$LOCK/pid" 2>/dev/null || true)"
  stale=""
  if [ -n "$owner" ]; then kill -0 "$owner" 2>/dev/null || stale="pid $owner is gone"
  elif [ -d "$LOCK" ] && [ $(( $(date +%s) - $(file_mtime "$LOCK" 2>/dev/null || date +%s) )) -gt 10 ]; then stale="no pid after 10 s"; fi
  if [ -n "$stale" ] && mv "$LOCK" "$LOCK.stale.$$" 2>/dev/null; then echo "gate.sh: taking over a stale lock ($stale)" >&2; rm -rf "$LOCK.stale.$$"; continue; fi
  echo "gate.sh: another run (pid ${owner:-?}) holds $LOCK; waiting" >&2; sleep 2
done
echo $$ > "$LOCK/pid"
# a lane whose zone base kind-gate-flow made or began (gate-flow.sh, no gate.sh Gate; checked under the lock gate-flow.sh takes too): gate.sh's shard 1 would take
# the index of the flow's first shard, which the core's registry already holds (a flow's shards come after the config's). One lane is one or the other
for m in base.json base.pending; do
  [ ! -e "$WORK/gate-flow/$m" ] || { echo "gate.sh: kind-gate-flow onboarded this lane's Gates without gate.sh, or began to ($WORK/gate-flow/$m): gate.sh refuses here; kind-down and kind-up for kind-gate" >&2; rm -rf "$LOCK"; exit 1; }
done
AUDIENCE=qv-kind CLIENT=agentgate
PF_PIDS=() PF_LOGS=()
fwd() { pf_start "$2" "$3" "$4"; PF_PIDS+=("$PF_PID"); PF_LOGS+=("$PF_LOG"); printf -v "$1" %s "$PF_PORT"; }
fwd_stop() { local p; for p in "${PF_PIDS[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null || true; done; for p in "${PF_LOGS[@]:-}"; do [ -z "$p" ] || rm -f "$p"; done; PF_PIDS=() PF_LOGS=(); }
cleanup() { [ -z "${KEEP_MODE:-}" ] || keep_cleanup; fwd_stop; rm -rf "$G/tmp" "$LOCK"; }
trap cleanup EXIT
mkdir -p "$G/tmp"; chmod 700 "$G/tmp"
log "build the lane's gate helper"
go build -o "$G/kindgate" ./ci/kind/tools/kindgate
if [ "$CHAIN" = "$MAIN_CHAIN" ]; then
  sep_init "$RPC_URL_FILE"
  # the real chain: keep mode, as on Base Sepolia; the checks above again, now under the lock. The stand-in keeps its key only when the test says so
  if [ -z "$SEP_SIM" ]; then base_refuse_keep; base_refuse_work; export QV_KIND_KEEP_GATE=1
  elif [ "${QV_KIND_BASE_SIM_KEEP:-}" = 1 ]; then export QV_KIND_KEEP_GATE=1
  else unset QV_KIND_KEEP_GATE; fi
elif [ -n "$CHAIN" ]; then
  sep_init "$RPC_URL_FILE"
  # the real chain: keep mode is implied (a funded address must survive kind-down), and never with a key another mode made. The in-cluster stand-in
  # never reads or writes any keep dir, whatever the caller's QV_KIND_KEEP_GATE / KEEP=1 says
  if [ -z "$SEP_SIM" ]; then sep_refuse_used_key; export QV_KIND_KEEP_GATE=1; else unset QV_KIND_KEEP_GATE; fi
fi
# test hook of the lane (gate-sepolia_test.sh): stop after the mode is decided, before anything touches the cluster
[ "${QV_KIND_GATE_STOP_AFTER:-}" != mode ] || { echo "gate.sh: mode ${CHAIN:-evm-kind}${SEP_SIM:+ (stand-in)}, keep ${QV_KIND_KEEP_GATE:-off}; stopping (QV_KIND_GATE_STOP_AFTER=mode)" >&2; exit 3; }

MODE_NAME="${CHAIN:-evm-kind} mode"
[ "$CHAIN" = "$MAIN_CHAIN" ] && [ -z "$SEP_SIM" ] || main_refuse_other gate.sh "$MODE_NAME" "${SEP_SIM:+sim}"   # again, under the lock
# Base mainnet (and its stand-in): the node and the token are checked before a key exists: the chain id, code at the address, name, version, decimals and the
# DOMAIN_SEPARATOR recomputed from them
if [ "$CHAIN" = "$MAIN_CHAIN" ]; then
  log "$SEP_TITLE${SEP_SIM:+ (stand-in)}: the node and the token $SEP_USDC (read only)"
  sep_host_url "$G/tmp/host_rpc"
  # also that the provider answers eth_getLogs over LOG_CHUNK blocks: without it no payment would be booked
  "$G/kindgate" chaininfo -chain "$SEP_CHAIN" -rpc-file "$G/tmp/host_rpc" -usdc "$SEP_USDC" -probe-log-chunk "$LOG_CHUNK" ${SEP_SIM:+-stand-in} > "$G/tmp/info.json"
  echo "token: $(jq -r '"\(.name) version \(.version), \(.decimals) decimals, DOMAIN_SEPARATOR recomputed: equal"' "$G/tmp/info.json")" >&2
fi

# ---- 1. Gate's hot shard 1: keyset hot-1 (once; kindctl rebuilds its public result from the party's keyset status if a run lost the file). In keep mode
# (QV_KIND_KEEP_GATE=1, keep.sh) a keep dir that holds hot-1 is restored into the parties instead of a DKG, so the address survives kind-down / kind-up.
KEEP_MODE=""; [ "${QV_KIND_KEEP_GATE:-}" != 1 ] || { KEEP_MODE=1; . "$here/keep.sh"; keep_open; }
# real mode: the keep dir carries the base-sepolia mark from the start, before any backup lands in it (sep_refuse_used_key accepted it above)
if [ -n "$CHAIN" ] && { [ -z "$SEP_SIM" ] || [ -n "$KEEP_MODE" ]; }; then sep_mark_keep; fi
HOT="$G/$GATE_KEYSET.json"   # hot-1, or Base mainnet's hot-main-1
if [ ! -s "$HOT" ] || { [ -n "$KEEP_MODE" ] && [ -s "$KEEP/$GATE_KEYSET.json" ]; }; then
  # the cluster's own mark, before a key is made or restored in it (gate-base.sh)
  if [ "$CHAIN" = "$MAIN_CHAIN" ] && [ -z "$SEP_SIM" ]; then base_claim_cluster
  else main_refuse_cluster gate.sh "$MODE_NAME"; [ "$CHAIN" != "$MAIN_CHAIN" ] || main_mark_cluster "$MAIN_SIM_MARK"; fi
  g() { kn "$NS_SIGN" get secret qv-signing-gateway-party-tls -o jsonpath="{.data.$1}" | base64 -d; }
  g 'tls\.crt' > "$G/tmp/gwp.crt"; ( umask 077; g 'tls\.key' > "$G/tmp/gwp.key" )
  go build -o "$G/kindctl" ./ci/kind/tools/kindctl
  if [ -n "$KEEP_MODE" ] && [ -s "$KEEP/$GATE_KEYSET.json" ]; then
    # keep mode with a kept hot-1, on every run: each party (A, B, C) must hold it, and the ones that lack it restore it (keep.sh keep_sync: status
    # calls and restores only, never a DKG). The address check below compares the result with the keep dir.
    keep_sync "$G/tmp/hot.json"
    [ -s "$HOT" ] || mv "$G/tmp/hot.json" "$HOT"
  else
    PA="$(kn "$NS_SIGN" get secret qv-signing-mpc-party-a-tls -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -hex | awk '{print $NF}')"
    fwd P_A "$NS_SIGN" svc/qv-party-a-caller 7001
    # real mode makes hot-1 only where none exists: a hot-1 party A already holds (the work dir lost its record) came from another mode (kindctl dkg
    # would hand back that existing keyset)
    if [ -n "$CHAIN" ] && [ -z "$SEP_SIM" ]; then
      # Base mainnet: hot-1 must not be there either (another mode used this cluster)
      for ks in "$GATE_KEYSET" $([ "$CHAIN" != "$MAIN_CHAIN" ] || echo hot-1); do
        rc=0; "$G/kindctl" status -addr "127.0.0.1:$P_A" -cert "$G/tmp/gwp.crt" -key "$G/tmp/gwp.key" -pin "$PA" -id "$ks" > "$G/tmp/hot.status" 2>&1 || rc=$?
        case "$rc" in
          3) ;;   # not on party A: make it here
          0|4) echo "gate.sh: refusing $CHAIN mode: party A already holds a $ks ($(jq -r .address "$G/tmp/hot.status" 2>/dev/null)) that no $CHAIN keep dir holds: it $USED_KEY_MSG" >&2; exit 1 ;;
          *) echo "gate.sh: cannot read party A's keyset $ks (kindctl status rc=$rc): $(tail -1 "$G/tmp/hot.status")" >&2; exit 1 ;;
        esac
      done
    fi
    log "DKG: keyset $GATE_KEYSET (Gate's hot shard 1) on parties A, B, C"
    # as dkg.sh: a pod is Ready before its peer port takes calls, so a DKG that fails before it starts is tried again
    for i in 1 2 3 4 5 6; do
      "$G/kindctl" dkg -addr "127.0.0.1:$P_A" -cert "$G/tmp/gwp.crt" -key "$G/tmp/gwp.key" -pin "$PA" -id "$GATE_KEYSET" -seed "$S/admin.seed" -scheme ecdsa-2of3 > "$G/tmp/hot.json" && break
      [ "$i" = 6 ] && { echo "gate.sh: DKG $GATE_KEYSET failed 6 times" >&2; exit 1; }
      sleep 10
    done
    mv "$G/tmp/hot.json" "$HOT"
  fi
fi

# real mode: the work dir records the key the parties now hold as the real-mode key, before the backup (sep_mark_work: forget cannot clear it)
if [ -n "$CHAIN" ] && [ -z "$SEP_SIM" ]; then sep_mark_work "$(jq -r .address "$HOT")"; fi

# dkg_keyset ID FILE: a DKG of keyset ID through party A (retried as dkg.sh does). base-sepolia mode makes sep-0 with it (gate-sepolia.sh)
dkg_keyset() {
  local i pin port
  if [ ! -s "$G/tmp/gwp.key" ]; then
    kn "$NS_SIGN" get secret qv-signing-gateway-party-tls -o jsonpath='{.data.tls\.crt}' | base64 -d > "$G/tmp/gwp.crt"
    ( umask 077; kn "$NS_SIGN" get secret qv-signing-gateway-party-tls -o jsonpath='{.data.tls\.key}' | base64 -d > "$G/tmp/gwp.key" )
  fi
  [ -x "$G/kindctl" ] || go build -o "$G/kindctl" ./ci/kind/tools/kindctl
  pin="$(kn "$NS_SIGN" get secret qv-signing-mpc-party-a-tls -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -hex | awk '{print $NF}')"
  fwd port "$NS_SIGN" svc/qv-party-a-caller 7001
  for i in 1 2 3 4 5 6; do
    "$G/kindctl" dkg -addr "127.0.0.1:$port" -cert "$G/tmp/gwp.crt" -key "$G/tmp/gwp.key" -pin "$pin" -id "$1" -seed "$S/admin.seed" -scheme ecdsa-2of3 > "$2" && break
    [ "$i" = 6 ] && { echo "gate.sh: DKG $1 failed 6 times" >&2; exit 1; }
    sleep 10
  done
}

# ---- 2. the wallet and the token
[ -z "$KEEP_MODE" ] || [ ! -s "$KEEP/wallet_id" ] || [ -s "$G/wallet_id" ] || cp "$KEEP/wallet_id" "$G/wallet_id"   # keep mode: the kept wallet id
[ -s "$G/wallet_id" ] || { h="$(openssl rand -hex 16)"; printf '%s-%s-4%s-%x%s-%s\n' "${h:0:8}" "${h:8:4}" "${h:13:3}" "$(( (0x${h:16:1} & 3) | 8 ))" "${h:17:3}" "${h:20:12}" > "$G/wallet_id"; }
WALLET_ID="$(cat "$G/wallet_id")"
WALLET="$(jq -r .address "$HOT")"
# keep mode: a keep dir that holds hot-1 must hold THIS address (a restored key, or one kept from this cluster); one that does not yet gets this keyset
if [ -n "$KEEP_MODE" ]; then
  if [ -s "$KEEP/$GATE_KEYSET.json" ]; then
    keep_check_address "$HOT"
    [ ! -s "$KEEP/wallet_id" ] || [ "$(cat "$KEEP/wallet_id")" = "$WALLET_ID" ] || { echo "gate.sh: keep: wallet id $WALLET_ID differs from the kept $(cat "$KEEP/wallet_id")" >&2; exit 1; }
  else
    keep_save
  fi
fi
# a key a real-mode run funded on Base Sepolia never signs anywhere else (anvil, the stand-in), although both have private chain ids: gate-sepolia.sh
if [ -n "$CHAIN" ] && [ -z "$SEP_SIM" ]; then sep_mark_keep; elif [ "$CHAIN" != "$MAIN_CHAIN" ]; then sep_guard_real_key "$HOT" "$MODE_NAME"; fi
# the Base mainnet key's cluster mark, on every run of another mode (its other marks were read at the start)
[ "$CHAIN" = "$MAIN_CHAIN" ] && [ -z "$SEP_SIM" ] || main_refuse_cluster gate.sh "$MODE_NAME"
if [ -z "$CHAIN" ]; then
  log "mock USDC on anvil ($QV_KIND_CHAIN_ID), wallet $WALLET topped up to $FUND"
  fwd P_ANVIL "$NS_BIZ" svc/anvil 8545
  USDC="$("$G/kindgate" usdc -rpc "http://127.0.0.1:$P_ANVIL" -chain-id "$QV_KIND_CHAIN_ID" -state "$G/usdc.json" -to "$WALLET" -fund "$FUND" -pending "$G/usdc-mints")"

  # ---- 3. the configs: the zone's and the core's, and the gate setting (validated by the services' own parsers)
  "$G/kindgate" cfg -in "$C" -out "$G" -usdc "$USDC" -wallet-id "$WALLET_ID" -audience "$AUDIENCE" -kid "$KID" -pubkey "$PUBKEY" -ops "$S" -hot1 "$HOT" > "$G/tmp/cfg.json"
  # `cfg` starts from the lane's base configs (shards 0 and 1). A shard recorded in $G/added-shards/<index>.json (kept for lanes that added one by a config patch before V14c; today's flows add shards by signed records, which live in the zone's and the core's registries and need no config) is added again, in index order: the
  # core's books keep its keyset and partitions for good, so a config without it would give its index to the next shard and the core could not register that one.
  i=2
  while [ -s "$G/added-shards/$i.json" ]; do
    "$G/kindgate" addshard -in "$G" -out "$G/tmp/added" -hot "$G/added-shards/$i.json" > /dev/null
    cp "$G/tmp/added/signing.json" "$G/tmp/added/cosigner.json" "$G/tmp/added/custody.json" "$G/"
    i=$((i + 1))
  done
else
  # base-sepolia: shard 0 is Vault's own sweep destination there, a keyset of its own (sep-0, never funded, never kept), not the lane's hot-0 that signs
  # on anvil. Base mainnet the same: main-0
  if [ ! -s "$G/$SEP_SHARD0.json" ]; then
    log "DKG: keyset $SEP_SHARD0 ($SEP_CHAIN shard 0, Vault's sweep destination, unfunded)"
    dkg_keyset "$SEP_SHARD0" "$G/tmp/$SEP_SHARD0.json"; mv "$G/tmp/$SEP_SHARD0.json" "$G/$SEP_SHARD0.json"
  fi
  log "$SEP_CHAIN: the node, Circle USDC $SEP_USDC and the wallet's balance (read only)"
  sep_host_url "$G/tmp/host_rpc"
  "$G/kindgate" chaininfo -chain "$SEP_CHAIN" -rpc-file "$G/tmp/host_rpc" -usdc "$SEP_USDC" -wallet "$WALLET" ${SEP_SIM:+-stand-in} > "$G/tmp/info.json"
  USDC="$SEP_USDC"
  [ -s "$G/$SEP_START" ] || jq -r .block "$G/tmp/info.json" > "$G/$SEP_START"   # the scan starts at the head the mode was set up at (no deposits)
  if [ -n "$SEP_SIM" ]; then l1=none conf=0; else l1="" conf="$SEP_CONFIRMATIONS"; fi   # anvil reports no OP-stack l1Fee; Base and Base Sepolia do (custody l1_fee default)
  "$G/kindgate" cfg-sepolia -chain "$SEP_CHAIN" -in "$C" -out "$G" -rpc-url-file "$SEP_URL_FILE" -wallet-id "$WALLET_ID" -audience "$AUDIENCE" -kid "$KID" -pubkey "$PUBKEY" -ops "$S" \
    -hot1 "$HOT" -sep0 "$G/$SEP_SHARD0.json" -name "$(jq -r .name "$G/tmp/info.json")" -version "$(jq -r .version "$G/tmp/info.json")" \
    -l1-fee "$l1" -confirmations "$conf" -start-height "$(cat "$G/$SEP_START")" -log-chunk "$LOG_CHUNK" > "$G/tmp/cfg.json"
fi
PART="$(jq -r .partition "$G/tmp/cfg.json")"

# ---- 4. the zone: the gateway and both cosigners get the configs with the token, x402 and the operators (no change: helm replaces no pod)
log "signing zone: gateway and cosigners with shard 1, USDC x402 and the operators section"
jq '{cosigner:{config:.}}' "$G/cosigner.json" > "$G/tmp/cosigner-config.yaml"
pids=()
hm upgrade --install qv-signing-core deploy/helm/qv-signing-core -n "$NS_SIGN" $(kind_values qv-signing-core) $(trust_args "$NS_SIGN") --set hsm.mode=none \
  --set-file config.signing="$G/signing.json" --wait --timeout 6m > /dev/null & pids+=("$!")
for r in b c; do
  ns="$NS_B"; [ "$r" = c ] && ns="$NS_C"
  hm upgrade --install "qv-party-$r" deploy/helm/qv-party -n "$ns" --set role="$(echo $r | tr a-z A-Z)" $(kind_values qv-party) $(trust_args "$ns") \
    -f "$WORK/party-$r.yaml" -f "$G/tmp/cosigner-config.yaml" --wait --timeout 6m > /dev/null & pids+=("$!")
done
wait_all "${pids[@]}"

# ---- 5. the gate setting: signed by an Ed25519 operator and a passkey operator, applied to every guard database (skipped when the same setting is in force everywhere)
log "gate setting: sign (op1 Ed25519, op3 passkey) and apply to gateway, cosigner-b, cosigner-c"
go build -o "$G/qv-approvers" ./cmd/qv-approvers
GS_TMP="$G/tmp"; . "$here/gate-setting.sh"   # guards_up, approvers, gs_sign and the pause mark, shared with pause.sh
approvers gate-show > "$G/tmp/show.txt"   # not in $(...): the forwards it opens must stay this shell's, to be closed by pid
show="$(cat "$G/tmp/show.txt")"
# a paused lane (kind-gate-pause) stays paused: the setting kept in force is the pause, made again from the lane's wallets (a new KID or wallet changes nothing)
SETTING="$G/setting.json"
# a database that shows the pause counts as the mark does: whatever became of the mark, only kind-gate-resume lifts a pause
if gs_paused || "$G/kindgate" pause -show "$G/tmp/show.txt" -check any-paused 2> /dev/null; then
  gs_mark_paused
  "$G/kindgate" pause -show "$G/tmp/show.txt" -setting "$G/setting.json" -out "$G/setting.paused.json"; SETTING="$G/setting.paused.json"
  echo "PAUSED: this lane was stopped with kind-gate-pause: the Gate wallet signs nothing, and this run does not lift it (make kind-gate-resume does)" >&2
else gs_own; fi
want="$(jq -cS . "$SETTING")"
if [ -s "$G/applied.json" ] && [ "$(jq -cS .setting "$G/applied.json")" = "$want" ] && \
   [ "$(sed -n 's/.*(next version \([0-9]*\)).*/\1/p' <<< "$show" | sort -u)" = "$(( $(jq .version "$G/applied.json") + 1 ))" ]; then
  echo "gate setting version $(jq .version "$G/applied.json") is in force everywhere: nothing to apply" >&2
else
  v="$(gs_next "$G/tmp/show.txt")"
  gs_sign "$SETTING" "$v" "$G/tmp/gate-v.json"
  approvers gate-apply "$G/tmp/gate-v.json" >&2
  jq -n --argjson v "$v" --argjson s "$want" '{version:$v, setting:$s}' > "$G/applied.json"
fi

# ---- 6. Keycloak: realm role `gate`, client `agentgate` (client credentials only) with only that role
log "Keycloak: client $CLIENT with role gate"
fwd P_KC "$NS_BIZ" svc/keycloak 8443
KC="https://keycloak.$NS_BIZ.svc:$P_KC"
# the admin token goes to curl in a header file, never on a command line (ps shows those)
kc() { curl -sS --fail-with-body --cacert "$S/ca-business.crt" --resolve "keycloak.$NS_BIZ.svc:$P_KC:127.0.0.1" -H @"$G/tmp/kc-auth" "$@"; }
tr -d '\n' < "$S/kc-admin" > "$G/tmp/kc-admin"   # the bootstrap admin's password, without the newline the work dir file ends in
( umask 077; curl -sS --fail-with-body --cacert "$S/ca-business.crt" --resolve "keycloak.$NS_BIZ.svc:$P_KC:127.0.0.1" "$KC/realms/master/protocol/openid-connect/token" \
  --data-urlencode grant_type=password --data-urlencode client_id=admin-cli --data-urlencode username=admin --data-urlencode password@"$G/tmp/kc-admin" | jq -r '"Authorization: Bearer " + .access_token' > "$G/tmp/kc-auth" )
R="$KC/admin/realms/quorumvault"
kc -o /dev/null "$R/roles/gate" 2>/dev/null || kc -H 'Content-Type: application/json' -d '{"name":"gate","description":"AgentGate: POST /v2/gate/signatures only"}' "$R/roles"
CID="$(kc "$R/clients?clientId=$CLIENT" | jq -r '.[0].id // empty')"
if [ -z "$CID" ]; then
  jq -n --arg c "$CLIENT" '{clientId:$c, name:"Service identity: AgentGate (client credentials)", enabled:true, protocol:"openid-connect", publicClient:false,
    clientAuthenticatorType:"client-secret", serviceAccountsEnabled:true, standardFlowEnabled:false, directAccessGrantsEnabled:false, implicitFlowEnabled:false,
    defaultClientScopes:["basic","qv-roles","qv-core-audience"], optionalClientScopes:[]}' | kc -H 'Content-Type: application/json' -d @- "$R/clients"
  CID="$(kc "$R/clients?clientId=$CLIENT" | jq -r '.[0].id')"
fi
SA="$(kc "$R/clients/$CID/service-account-user" | jq -r .id)"
if ! kc "$R/users/$SA/role-mappings/realm" | jq -e 'any(.[]; .name=="gate")' > /dev/null; then
  kc "$R/roles/gate" | jq -c '[{id,name}]' | kc -H 'Content-Type: application/json' -d @- "$R/users/$SA/role-mappings/realm"
fi
# only `gate`: the realm's default roles (offline_access, uma_authorization) are taken off the service account, so the token carries the one role
kc "$R/users/$SA/role-mappings/realm" | jq -c '[.[] | select(.name!="gate") | {id,name}]' > "$G/tmp/extra-roles.json"
[ "$(jq length "$G/tmp/extra-roles.json")" = 0 ] || kc -X DELETE -H 'Content-Type: application/json' -d @"$G/tmp/extra-roles.json" "$R/users/$SA/role-mappings/realm"
( umask 077; kc "$R/clients/$CID/client-secret" | jq -r .value > "$OUT/client_secret" )
[ -s "$OUT/client_secret" ] && [ "$(cat "$OUT/client_secret")" != null ] || { echo "gate.sh: Keycloak gave no client secret" >&2; exit 1; }

# ---- 7. the core: custody config with the gate section, agentgate on, the client a service client
if [ -n "$CHAIN" ]; then
  # base-sepolia (Base mainnet the same, release qv-business-base): release qv-business serves the lane's anvil chain with its plain config again (no gate section, no shard 1, agentgate off); the
  # second release serves base-sepolia with Gate's wallet. Restart gating as below, per release (gate-sepolia.sh sep_apply_custody)
  log "core: qv-business back to the lane's plain config; release $SEP_REL for $SEP_CHAIN with the gate section"
  sep_apply_custody qv-business qv-custody-config "$C/custody-evm.json" "$G/custody.restarted-hash"
  [ "${QV_KIND_GATE_STOP_AFTER:-}" != secret ] || { echo "gate.sh: stopping after the Secret apply (QV_KIND_GATE_STOP_AFTER=secret)" >&2; exit 3; }
  if [ -e "$WORK/values-business-gate.yaml" ]; then
    rm -f "$WORK/values-business-gate.yaml"
    hm upgrade --install qv-business deploy/helm/qv-business -n "$NS_BIZ" $(biz_values) $(trust_args "$NS_BIZ") --wait --timeout 6m > /dev/null
  fi
  sep_restart qv-business "$G/custody.restarted-hash"
  # the other chain's release goes, if this cluster ran that mode (one Gate shard, one chain at a time)
  if [ "$CHAIN" = "$MAIN_CHAIN" ]; then sep_remove_release base-sepolia; else sep_remove_release "$MAIN_CHAIN"; fi
  sep_apply_custody "$SEP_REL" "$SEP_SECRET" "$G/custody-$SEP_CHAIN.json" "$G/custody-$SEP_CHAIN.restarted-hash"
  sep_values "$G/values-$SEP_CHAIN.yaml"; sep_egress_values "$G/values-$SEP_CHAIN-egress.json"
  sep_idp_policy
  hm upgrade --install "$SEP_REL" deploy/helm/qv-business -n "$NS_BIZ" $(kind_values qv-business) -f "$G/values-$SEP_CHAIN.yaml" \
    -f "$G/values-$SEP_CHAIN-egress.json" $(trust_args "$NS_BIZ") --wait --timeout 6m > /dev/null
  sep_restart "$SEP_REL" "$G/custody-$SEP_CHAIN.restarted-hash"
  CORE_REL="$SEP_REL"

  log "books: what $SEP_CHAIN holds on the shards and the books do not (the human's $([ "$CHAIN" = "$MAIN_CHAIN" ] && echo transfer || echo 'faucet funding'): the operator's seed)"
  fwd P_DB "$NS_BIZ" svc/qv-business-db-rw 5432
  d="$G/tmp/core"; mkdir -p "$d"
  for f in tls.crt tls.key ca.crt; do kn "$NS_BIZ" get secret qv-core-tls -o jsonpath="{.data.${f//./\\.}}" | base64 -d > "$d/$f"; done; chmod 600 "$d/tls.key"
  "$G/kindgate" seed -cfg "$G/custody-$SEP_CHAIN.json" -rpc-file "$G/tmp/host_rpc" \
    -dsn "postgres://qv_core@127.0.0.1:$P_DB/quorumvault?sslmode=verify-ca&sslrootcert=$d/ca.crt&sslcert=$d/tls.crt&sslkey=$d/tls.key" >&2
else
  sep_remove_release base-sepolia; sep_remove_release "$MAIN_CHAIN"   # a cluster that ran base-sepolia mode or base's stand-in: that release goes (gate-sepolia.sh)
  CORE_REL=qv-business
  log "core: gate section, agentgate.enabled, service client $CLIENT"
  want_hash="$(shasum < "$G/custody.json" | cut -c1-40)"
  old="$(kn "$NS_BIZ" get secret qv-custody-config -o jsonpath='{.data.config\.json}' | base64 -d | shasum | cut -c1-40)"
  # the record of the last finished restart goes BEFORE the Secret changes: a run that dies right after the apply leaves no record that says the pods run it
  [ "$old" = "$want_hash" ] || rm -f "$G/custody.restarted-hash"
  kn "$NS_BIZ" create secret generic qv-custody-config --from-file=config.json="$G/custody.json" --dry-run=client -o yaml | k apply -f - > /dev/null
  # test hook of the lane (KG1 restart test): stop here, as a run killed after the Secret apply would
  [ "${QV_KIND_GATE_STOP_AFTER:-}" != secret ] || { echo "gate.sh: stopping after the Secret apply (QV_KIND_GATE_STOP_AFTER=secret)" >&2; exit 3; }
  # the chart values: an overlay registered in the work dir (lib.sh biz_values), so every later upgrade of the chart in the lane keeps them
  printf 'agentgate: { enabled: true }\noidc: { serviceClients: "%s" }\n' "$CLIENT" > "$WORK/values-business-gate.yaml"
  hm upgrade --install qv-business deploy/helm/qv-business -n "$NS_BIZ" $(biz_values) $(trust_args "$NS_BIZ") --wait --timeout 6m > /dev/null
  # The custody config is a Secret, read at start only: restart unless the pods are known to run this config. "Known" is what the last restart that
  # finished recorded, not the Secret: a run that dies after the Secret is applied and before the restart is done leaves no record for it, so the next
  # run restarts. (Another writer of the Secret, smoke/wd-lib.sh use_custody, changes it: old != want clears the record, so that restarts too.)
  done_hash=""; [ ! -s "$G/custody.restarted-hash" ] || done_hash="$(cat "$G/custody.restarted-hash")"
  if [ "$done_hash" != "$want_hash" ]; then
    kn "$NS_BIZ" rollout restart deploy/qv-business-core deploy/qv-business-worker deploy/qv-business-relay > /dev/null
    for d in core worker relay; do kn "$NS_BIZ" rollout status deploy/qv-business-$d --timeout=180s > /dev/null; done
    echo "$want_hash" > "$G/custody.restarted-hash"
  fi
  for d in core worker relay; do kn "$NS_BIZ" rollout status deploy/qv-business-$d --timeout=180s > /dev/null; done

  log "books: each USDC mint on hot:$PART (the books follow the chain mint by mint)"
  fwd P_DB "$NS_BIZ" svc/qv-business-db-rw 5432
  d="$G/tmp/core"; mkdir -p "$d"
  for f in tls.crt tls.key ca.crt; do kn "$NS_BIZ" get secret qv-core-tls -o jsonpath="{.data.${f//./\\.}}" | base64 -d > "$d/$f"; done; chmod 600 "$d/tls.key"
  "$G/kindgate" book -cfg "$G/custody.json" -rpc "http://127.0.0.1:$P_ANVIL" -pending "$G/usdc-mints" \
    -dsn "postgres://qv_core@127.0.0.1:$P_DB/quorumvault?sslmode=verify-ca&sslrootcert=$d/ca.crt&sslcert=$d/tls.crt&sslkey=$d/tls.key" >&2
fi

# ---- 8. the network: the Gate namespace reaches three ports, nothing else; the core under the name its certificate carries
if [ -z "$CHAIN" ]; then log "network: $GNS may reach core:8443, keycloak:8443, anvil:8545"; else log "network: $GNS may reach core:8443 ($SEP_REL), keycloak:8443 (Gate reads $SEP_CHAIN through its own RPC)"; fi
k create namespace "$GNS" --dry-run=client -o yaml | k apply -f - > /dev/null
# an earlier onboarding into another namespace: its rules go (only one Gate namespace has access)
kn "$NS_BIZ" delete networkpolicy -l "quorumvault.io/gate-onboarding,quorumvault.io/gate-onboarding!=$GNS" > /dev/null
core_sel="{\"app.kubernetes.io/name\":\"qv\",\"app.kubernetes.io/instance\":\"$CORE_REL\",\"app.kubernetes.io/component\":\"core\"}"
np() { # name selector port
  jq -n --arg n "qv-gate-$GNS-$1" --arg ns "$NS_BIZ" --arg g "$GNS" --argjson sel "$2" --argjson p "$3" \
    '{apiVersion:"networking.k8s.io/v1",kind:"NetworkPolicy",metadata:{name:$n,namespace:$ns,labels:{"quorumvault.io/gate-onboarding":$g}},
      spec:{podSelector:{matchLabels:$sel},policyTypes:["Ingress"],ingress:[{from:[{namespaceSelector:{matchLabels:{"kubernetes.io/metadata.name":$g}}}],ports:[{port:$p,protocol:"TCP"}]}]}}'
}
# the anvil rule only in anvil mode (base-sepolia: Gate reads the chain through its own RPC, and its egress is its own)
[ -z "$CHAIN" ] || kn "$NS_BIZ" delete networkpolicy "qv-gate-$GNS-anvil" --ignore-not-found > /dev/null
{ np core "$core_sel" 8443; np keycloak '{"app":"keycloak"}' 8443; [ -n "$CHAIN" ] || np anvil '{"app":"chain-stub","chain":"anvil"}' 8545
  jq -n --arg ns "$NS_BIZ" --argjson sel "$core_sel" '{apiVersion:"v1",kind:"Service",metadata:{name:"qv-core",namespace:$ns},
    spec:{type:"ClusterIP",selector:$sel,ports:[{name:"https",port:8443,targetPort:"https",protocol:"TCP"}]}}'
} | jq -s '{apiVersion:"v1",kind:"List",items:.}' | k apply -f - > /dev/null

# ---- 9. the output directory (PHASE2 contract: one file per value)
log "output: $OUT"
for f in tls.crt tls.key; do kn "$NS_BIZ" get secret qv-agentgate-tls -o jsonpath="{.data.${f//./\\.}}" | base64 -d > "$OUT/$f"; done
chmod 600 "$OUT/tls.key"
cp "$S/ca-business.crt" "$OUT/ca.crt"; cp "$S/ca-business.crt" "$OUT/token_ca.crt"
w() { printf '%s\n' "$2" > "$OUT/$1"; }
w vault_url "https://qv-core.$NS_BIZ.svc:8443"
w token_url "https://keycloak.$NS_BIZ.svc:8443/realms/quorumvault/protocol/openid-connect/token"
w client_id "$CLIENT"
w audience "$AUDIENCE"
w wallet_id "$WALLET_ID"
w wallet_address "$WALLET"
if [ -z "$CHAIN" ]; then
  w chain_id "$QV_KIND_CHAIN_ID"
  w rpc_url "http://anvil.$NS_BIZ.svc:8545"
else
  w chain_id "$SEP_CHAIN_ID"
  ( umask 077; cp "$SEP_URL_FILE" "$OUT/rpc_url" ); chmod 600 "$OUT/rpc_url"   # it may carry an API key: 0600, and never printed
fi
w usdc_address "$USDC"
log "done: Gate $KID onboarded, wallet $WALLET_ID ($WALLET), USDC $USDC"
if [ -n "$CHAIN" ]; then
  "$G/kindgate" chaininfo -chain "$SEP_CHAIN" -rpc-file "$G/tmp/host_rpc" -usdc "$SEP_USDC" -wallet "$WALLET" ${SEP_SIM:+-stand-in} > "$G/tmp/info.json"
  echo "$SEP_CHAIN: $WALLET holds $(jq -r .usdc_balance "$G/tmp/info.json") USDC base units (block $(jq -r .block "$G/tmp/info.json"))"
  if [ "$CHAIN" = "$MAIN_CHAIN" ]; then
    echo "limits: 0.05 USDC per payment, 0.50 per hour, 1.00 per day"
    echo "before any funds: make kind-gate-backup OUT=<file>, then make kind-gate-backup-check IN=<file>"
    echo "then send a small amount of USDC on $SEP_TITLE to $WALLET yourself and run the same kind-gate again: it books the transfer"
  else
    echo "fund $WALLET with ~1 USDC (Circle faucet), then run the same kind-gate again: it books the funding"
  fi
fi
if gs_paused; then echo "PAUSED: the Gate wallet signs nothing until make kind-gate-resume"; fi
