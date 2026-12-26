#!/usr/bin/env bash
# Onboards one AgentGate into this checkout's kind cluster (after `make kind-up`) the way an operator does: through the console flow gate_onboarding (V13b), with
# the lane's approvers approving each step, and writes the same output directory as gate.sh (README "AgentGate onboarding by the console flow"). Mock lane only.
#   ci/kind/gate-flow.sh --pubkey FILE --kid KID --out DIR [--namespace agentgate] [--fund ATOMIC_USDC] [--slug SLUG]
#   make kind-gate-flow PUBKEY=FILE KID=KID OUT=DIR [NAMESPACE=agentgate] [FUND=ATOMIC_USDC] [SLUG=...]
# --fund (default 1000000 = 1 USDC): the flow's await_funding minimum; the lane mints it from anvil to the new address. 0: no await_funding, nothing minted.
# --slug (default from the kid: lower case, . and _ as -): the Gate's name; its client is agentgate-<slug>, its certificate business/agentgate-<slug>.
# Idempotent: the flow is recorded per kid in the work dir and in OUT/flow_id; a second run with the same OUT and KID starts no second flow: a finished flow
# rewrites OUT from its result, a running one is resumed (each waiting step's action runs again where it was not done).
#
# What it needs of the lane, and sets up itself (no gate.sh Gate is onboarded for it):
#   - the zone base: on a lane where gate.sh never ran, `kindgate cfg-base` adds USDC (the mock EIP-3009 token, deployed once on anvil) with x402, the zone's
#     operators (op1, op2, op3, op-bob, op-carol: bob and carol approve in the console with their passkeys) and the change org to the gateway's and the cosigners'
#     configs, and the core's gate section (audience qv-kind, no wallet: a flow's wallets live in the core's registry); the realm role gate. The base is marked in the
#     work dir (gate-flow/base.pending before anything changes, base.json when done; a run that stops halfway is finished by the next): gate.sh then refuses on this lane (its shard 1 would take the index of the flow's first shard). On a lane where gate.sh
#     onboarded a Gate (anvil mode) that Gate's zone is the base, and the core's record of the gate setting is first brought up to date by a console change.
#   - the zone's first gate setting, when it has none: the flow's setting is the one in force plus its Gate (audience, skew and TTL come from it), so a console
#     gate_setting change first puts in force the audience and THIS Gate's key with no wallet; bob and carol approve it
#   - the overlays, kept while the Gate lives: the ceremony runner (values-signing-zgateflow.yaml) and the core's DKG settings, agentgate on and every client of
#     this entry a service client (values-business-zgateflow.yaml)
#   - the Gate namespace's NetworkPolicies and the Service qv-core, as gate.sh makes them
# Refused: --chain base-sepolia (exit 2), and a lane in base-sepolia mode or whose core does not serve gate.sh's config (exit 1: run make kind-gate first).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
usage() { echo "usage: gate-flow.sh --pubkey FILE --kid KID --out DIR [--namespace agentgate] [--fund ATOMIC_USDC] [--slug SLUG]" >&2; exit 2; }
abs() { case "$1" in /*) printf %s "$1";; *) printf %s "$PWD/$1";; esac; }
PUBKEY="" KID="" GNS=agentgate FUND=1000000 OUT="" SLUG="" CHAIN="${CHAIN:-}"   # CHAIN from the environment counts too (make passes its variables)
while [ $# -gt 0 ]; do
  case "$1" in
    --pubkey) PUBKEY="$(abs "${2:?}")"; shift 2;;
    --kid) KID="${2:?}"; shift 2;;
    --namespace) GNS="${2:?}"; shift 2;;
    --fund) FUND="${2:?}"; shift 2;;
    --out) OUT="$(abs "${2:?}")"; shift 2;;
    --slug) SLUG="${2:?}"; shift 2;;
    --chain) CHAIN="${2:?}"; shift 2;;
    *) usage;;
  esac
done
# mock only, in depth: any chain but the lane's anvil, the funded lane's cluster name, and (below) a lane whose parties hold a real-chain key are refused
mock_only() { echo "gate-flow.sh: Sepolia stays on kind-gate (keep mode); kind-gate-flow is mock only${1:+ ($1)}" >&2; exit 2; }
case "$CHAIN" in
  ""|evm-kind) ;;
  *) mock_only "CHAIN=$CHAIN" ;;
esac
[ "${QV_KIND_NAME:-}" != allowra-sepolia ] || mock_only "QV_KIND_NAME=allowra-sepolia"
[ -n "$PUBKEY" ] && [ -n "$KID" ] && [ -n "$OUT" ] || usage
[ -s "$PUBKEY" ] || { echo "gate-flow.sh: no public key file $PUBKEY" >&2; exit 2; }
[[ "$FUND" =~ ^[0-9]+$ ]] || { echo "gate-flow.sh: --fund must be atomic USDC units (an integer)" >&2; exit 2; }
[[ "$KID" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || { echo "gate-flow.sh: --kid must be 1-64 of [A-Za-z0-9._-]" >&2; exit 2; }
[[ "$GNS" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] || { echo "gate-flow.sh: --namespace is not a namespace name" >&2; exit 2; }
[ -n "$SLUG" ] || SLUG="$(printf %s "$KID" | tr 'A-Z._' 'a-z--' | cut -c1-32)"
[[ "$SLUG" =~ ^[a-z0-9-]{1,32}$ ]] || { echo "gate-flow.sh: --slug must be 1-32 of [a-z0-9-] (default: from the kid)" >&2; exit 2; }
. "$here/lib.sh"
trace_failures
cd "$QV_KIND_ROOT"
S="$WORK/secrets"; C="$WORK/cfg"; G="$WORK/gate"; ST="$WORK/gate-flow"; KST="$ST/kid-$KID"
[ "$QV_KIND_NAME" != allowra-sepolia ] || mock_only "cluster allowra-sepolia"
. "$here/gate-sepolia.sh"   # SEP_REAL_MARK (constants and functions only)
. "$here/gate-base.sh"
main_refuse_other gate-flow.sh "kind-gate-flow" || exit 1   # Base mainnet's key (or its stand-in's keep dir): gate-base.sh
[ ! -e "$G/$SEP_REAL_MARK" ] || mock_only "this lane's parties hold a real-chain key ($G/$SEP_REAL_MARK)"
mkdir -p "$G" "$ST" "$KST"; chmod 700 "$G" "$ST" "$KST"
[ -s "$C/signing.json" ] && [ -s "$C/custody-evm.json" ] || { echo "gate-flow.sh: no lane configs in $C: run make kind-up first (cluster $QV_KIND_NAME)" >&2; exit 1; }
for i in 0 1 2; do [ -s "$S/admin.seed.$i" ] || { echo "gate-flow.sh: no $S/admin.seed.$i (the lane's admin seeds): run make kind-up first" >&2; exit 1; }; done
# OUT belongs to one kid: a flow_id there that is not this kid's flow is another Gate's output
if [ -s "$OUT/flow_id" ] && { [ ! -s "$KST/flow_id" ] || [ "$(cat "$OUT/flow_id")" != "$(cat "$KST/flow_id")" ]; }; then
  echo "gate-flow.sh: $OUT holds flow $(cat "$OUT/flow_id"), not this kid's ($KID): give another OUT" >&2; exit 1
fi
# an OUT with files but no flow_id is another Gate's output (kind-gate's, or another tool's): never written over; an empty or missing OUT is fine
# (except the OUT this kid's last run began to write and was stopped in: its path is recorded in the kid dir, $KST/out_path, before gf_out writes a file)
if [ -d "$OUT" ] && [ ! -e "$OUT/flow_id" ] && { [ ! -s "$KST/out_path" ] || [ "$(cat "$KST/out_path")" != "$(cd "$OUT" && pwd -P)" ]; } && [ -n "$(ls -A "$OUT" 2>/dev/null)" ]; then
  echo "gate-flow.sh: $OUT holds files but no flow_id (another Gate's output?): give an empty or new OUT" >&2; exit 1
fi
# one run at a time per cluster, and never next to gate.sh: gate.sh's lock (a lock dir with the owner's pid; one whose owner is gone is taken over, as gate.sh does)
LOCK="$G/lock"
until mkdir "$LOCK" 2>/dev/null; do
  owner=""; [ ! -s "$LOCK/pid" ] || owner="$(cat "$LOCK/pid" 2>/dev/null || true)"
  stale=""
  if [ -n "$owner" ]; then kill -0 "$owner" 2>/dev/null || stale="pid $owner is gone"
  elif [ -d "$LOCK" ] && [ $(( $(date +%s) - $(file_mtime "$LOCK" 2>/dev/null || date +%s) )) -gt 10 ]; then stale="no pid after 10 s"; fi
  if [ -n "$stale" ] && mv "$LOCK" "$LOCK.stale.$$" 2>/dev/null; then echo "gate-flow.sh: taking over a stale lock ($stale)" >&2; rm -rf "$LOCK.stale.$$"; continue; fi
  echo "gate-flow.sh: another run (pid ${owner:-?}) holds $LOCK; waiting" >&2; sleep 2
done
echo $$ > "$LOCK/pid"
d="$KST/tmp"; rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
. "$here/gate-flow-lib.sh"
cleanup() { gf_stop; rm -rf "$d" "$LOCK"; }
trap cleanup EXIT
die() { echo "gate-flow.sh: $*" >&2; exit 1; }
# a slug belongs to one kid on the lane: the flow's idempotency key is kind-gate-flow-<slug>, so another kid's flow under the same slug would come back from the core
# as 409 (a different request under a used key). Said here, before any work (V16d, #217 review P3). Another kid "has" the slug once its params are written.
for p in "$ST"/kid-*/params.json; do
  [ -s "$p" ] && [ "$(dirname "$p")" != "$KST" ] || continue
  [ "$(jq -r .slug "$p" 2>/dev/null)" != "$SLUG" ] || die "slug $SLUG is taken on this lane by kid $(jq -r .gate_kid "$p") ($(dirname "$p")): give this kid another --slug"
done

log "build the lane's tools"
gf_tools "$ST/bin" || die "tools"

main_refuse_cluster gate-flow.sh "kind-gate-flow" || exit 1

# ---- 1. the lane's mode: the zone base is gate.sh's, this entry's own, or made now
custody_now() { kn "$NS_BIZ" get secret qv-custody-config -o jsonpath='{.data.config\.json}' | base64 -d; }
hm status qv-business-base-sepolia -n "$NS_BIZ" > /dev/null 2>&1 && die "the lane is in base-sepolia mode (kind-gate CHAIN=base-sepolia or its smoke case): run make kind-gate (anvil) first, or kind-down and kind-up"
hm status qv-business-base -n "$NS_BIZ" > /dev/null 2>&1 && die "the lane is in base mode (kind-gate CHAIN=base or its smoke case): run make kind-gate (anvil) first, or kind-down and kind-up"
if [ ! -e "$ST/base.pending" ] && custody_now | jq -e '.gate != null and (.chain.x402.USDC != null)' > /dev/null; then
  if [ -s "$ST/base.json" ]; then echo "zone base: this entry's (made $(jq -r .at "$ST/base.json"))" >&2; else echo "zone base: gate.sh's Gate (anvil mode)" >&2; fi
elif [ ! -e "$ST/base.pending" ] && { [ -s "$G/hot-1.json" ] || [ -s "$G/applied.json" ]; }; then
  die "gate.sh onboarded a Gate on this lane, but the core no longer serves its config (a smoke case switched it): run make kind-gate (anvil) again first, or kind-down and kind-up"
else
  # also a base an earlier run began and did not finish (base.pending): every step below converges, so it is done again whole
  if [ -e "$ST/base.pending" ]; then log "zone base: finishing the one an earlier run began ($ST/base.pending)"; else log "zone base (no Gate on this lane): USDC with x402, the operators, the core's gate section"; fi
  # the pending mark goes BEFORE the zone or the core changes: a base that failed halfway still makes gate.sh refuse, and the next run of this entry finishes it
  [ -e "$ST/base.pending" ] || jq -n --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '{at:$at, note:"kind-gate-flow began the zone base: gate.sh refuses on this lane"}' > "$ST/base.pending"
  gf_fwd P_ANVIL "$NS_BIZ" svc/anvil 8545
  hot0="$(jq -r '.chain.hot_shards[0]' "$C/custody-evm.json")"
  USDC="$("$GFB/kindgate" usdc -rpc "http://127.0.0.1:$P_ANVIL" -chain-id "$QV_KIND_CHAIN_ID" -state "$G/usdc.json" -to "$hot0" -fund 0 -pending "$ST/usdc-mints-base")" || die "deploy the mock USDC"
  "$GFB/kindgate" cfg-base -in "$C" -out "$ST/base" -usdc "$USDC" -audience qv-kind -ops "$S" > /dev/null || die "kindgate cfg-base"
  # the zone: the gateway and both cosigners with USDC, x402 and the operators (as gate.sh step 4)
  jq '{cosigner:{config:.}}' "$ST/base/cosigner.json" > "$d/cosigner-config.yaml"
  pids=()
  # shellcheck disable=SC2046
  hm upgrade --install qv-signing-core deploy/helm/qv-signing-core -n "$NS_SIGN" $(sign_values) $(trust_args "$NS_SIGN") --set hsm.mode=none \
    --set-file config.signing="$ST/base/signing.json" --wait --timeout 6m > /dev/null & pids+=("$!")
  for r in b c; do
    ns="$NS_B"; [ "$r" = c ] && ns="$NS_C"
    # shellcheck disable=SC2046
    hm upgrade --install "qv-party-$r" deploy/helm/qv-party -n "$ns" --set role="$(echo $r | tr a-z A-Z)" $(kind_values qv-party) $(trust_args "$ns") \
      -f "$WORK/party-$r.yaml" -f "$d/cosigner-config.yaml" --wait --timeout 6m > /dev/null & pids+=("$!")
  done
  wait_all "${pids[@]}" || die "helm upgrade of the zone"
  # the core: the custody config (a Secret, read at start), then a restart
  kn "$NS_BIZ" create secret generic qv-custody-config --from-file=config.json="$ST/base/custody.json" --dry-run=client -o yaml | k apply -f - > /dev/null
  kn "$NS_BIZ" rollout restart deploy/qv-business-core deploy/qv-business-worker deploy/qv-business-relay > /dev/null
  for x in core worker relay; do kn "$NS_BIZ" rollout status deploy/qv-business-$x --timeout=180s > /dev/null; done
  # test hook (V15 fix1): stop as a failure halfway through the base would: the zone and the core changed, the realm role not made, no base.json
  [ "${QV_KIND_GATE_FLOW_STOP_AFTER:-}" != base ] || { echo "gate-flow.sh: stopping in the zone base (QV_KIND_GATE_FLOW_STOP_AFTER=base)" >&2; exit 3; }
  # Keycloak: the realm role gate (the flow's IdP adapter may not create roles)
  gf_fwd P_KCA "$NS_BIZ" svc/keycloak 8443
  KC="https://keycloak.$NS_BIZ.svc:$P_KCA"
  kca() { curl -sS --fail-with-body --cacert "$S/ca-business.crt" --resolve "keycloak.$NS_BIZ.svc:$P_KCA:127.0.0.1" -H @"$d/kc-auth" "$@"; }
  tr -d '\n' < "$S/kc-admin" > "$d/kc-admin"
  ( umask 077; curl -sS --fail-with-body --cacert "$S/ca-business.crt" --resolve "keycloak.$NS_BIZ.svc:$P_KCA:127.0.0.1" "$KC/realms/master/protocol/openid-connect/token" \
    --data-urlencode grant_type=password --data-urlencode client_id=admin-cli --data-urlencode username=admin --data-urlencode password@"$d/kc-admin" | jq -r '"Authorization: Bearer " + .access_token' > "$d/kc-auth" )
  R="$KC/admin/realms/quorumvault"
  kca -o /dev/null "$R/roles/gate" 2>/dev/null || kca -H 'Content-Type: application/json' -d '{"name":"gate","description":"AgentGate: POST /v2/gate/signatures only"}' "$R/roles"
  rm -f "$d/kc-auth" "$d/kc-admin"
  gf_stop
  jq -n --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg usdc "$USDC" '{at:$at, usdc:$usdc, note:"kind-gate-flow made the zone base: gate.sh refuses on this lane"}' > "$ST/base.json.tmp"
  mv "$ST/base.json.tmp" "$ST/base.json"; rm -f "$ST/base.pending"
fi

# ---- 2. the overlays: the ceremony runner, the DKG settings, agentgate on, every client of this entry a service client
log "overlays: the ceremony runner, the DKG settings, client agentgate-$SLUG a service client"
touch "$ST/clients"; grep -qx "agentgate-$SLUG" "$ST/clients" || echo "agentgate-$SLUG" >> "$ST/clients"
gf_ceremony_values > "$d/sig.yaml" || die "the ceremony overlay"
# the clients line: agentgate (gate.sh's, harmless where there is none) and every slug this entry onboarded on the lane
{ echo "agentgate: { enabled: true }"; printf 'oidc: { serviceClients: "%s" }\n' "$( { echo agentgate; cat "$ST/clients"; } | paste -sd, -)"; gf_dkg_values; } > "$d/biz.yaml"
mv "$d/sig.yaml" "$WORK/values-signing-zgateflow.yaml"; mv "$d/biz.yaml" "$WORK/values-business-zgateflow.yaml"
gf_apply_overlays || die "the overlays"
log "network: $GNS may reach core:8443, keycloak:8443, anvil:8545"
gf_network "$GNS" || die "the network"

# ---- 3. the console: login, the setting's record, the flow
log "console login (console-admin-1)"
gf_login || die "console login"
gf_reconcile "$ST/reconcile" || die "the gate setting's record"
FLOW=""
[ ! -s "$KST/flow_id" ] || FLOW="$(cat "$KST/flow_id")"
if [ -z "$FLOW" ]; then
  # Gate's TLS key stays here (the CSR is made here), the sealing key opens the client secret; both kept per kid so a resumed run can use the flow's result
  if [ ! -s "$KST/params.json" ]; then
    # each file is made under a temp name and renamed when whole, and a file that exists is kept: a run stopped anywhere here is taken up by the next one
    if [ ! -s "$KST/gate-tls.key" ]; then
      rm -f "$KST/gate-tls.key.tmp"; ( umask 077; openssl ecparam -name prime256v1 -genkey -noout -out "$KST/gate-tls.key.tmp" 2>/dev/null ) || die "openssl ecparam"
      mv "$KST/gate-tls.key.tmp" "$KST/gate-tls.key"
    fi
    openssl req -new -key "$KST/gate-tls.key" -subj "/CN=gate" -out "$KST/gate.csr.tmp" 2>/dev/null || die "openssl req"
    mv "$KST/gate.csr.tmp" "$KST/gate.csr"
    if [ ! -s "$KST/seal.key" ] || [ ! -s "$KST/seal.pub" ]; then
      rm -f "$KST/seal.key" "$KST/seal.key.tmp" "$KST/seal.pub"   # no params yet: nothing was sealed to an earlier key
      ( umask 077; "$GFB/qv-seal" keygen -out "$KST/seal.key.tmp" > "$KST/seal.pub.tmp" ) || die "qv-seal keygen"
      [ -s "$KST/seal.pub.tmp" ] || die "qv-seal keygen printed no public key"
      mv "$KST/seal.key.tmp" "$KST/seal.key"; mv "$KST/seal.pub.tmp" "$KST/seal.pub"
    fi
    gf_params "$d/params.json" "$SLUG" "$KID" "$PUBKEY" "$KST/gate.csr" "$(cat "$KST/seal.pub")" "$FUND" || die "params"
    mv "$d/params.json" "$KST/params.json"
  fi
  # test hook (V15 fix1): stop as a Ctrl-C would, right after the kid's keys
  [ "${QV_KIND_GATE_FLOW_STOP_AFTER:-}" != keys ] || { echo "gate-flow.sh: stopping after the kid's keys (QV_KIND_GATE_FLOW_STOP_AFTER=keys)" >&2; exit 3; }
  [ "$(jq -r .gate_public_key "$KST/params.json")" = "$(tr -d '\n' < "$PUBKEY")" ] || die "kid $KID was started with another public key (work dir $KST): give another KID"
  [ "$(jq -r .slug "$KST/params.json")" = "$SLUG" ] || die "kid $KID was started with slug $(jq -r .slug "$KST/params.json"), not $SLUG"
  log "start the flow gate_onboarding (slug $SLUG, kid $KID)"
  gf_start "$KST/params.json" "kind-gate-flow-$SLUG" || die "start"
  echo "$FLOW" > "$KST/flow_id"
else
  echo "flow $FLOW (recorded for kid $KID): resuming or rewriting OUT from its result" >&2
fi
echo "flow $FLOW" >&2
log "drive the flow: the admins sign the DKG, bob, carol and the approver approve the shard record, bob and carol the setting, anvil funds the address"
gf_drive "$FLOW" "$FUND" "$KST/usdc-mints" || {
  s="$(jq -r '.status // empty' "$d/f.json" 2>/dev/null || true)"
  case "$s" in
    failed|cancelled) die "flow $FLOW is $s (a failed step was retried once). To start over: cancel the flow in the console if it can be, then run again with another KID and another SLUG (the core keeps the key kind-gate-flow-$SLUG of this flow, so the same slug is answered 409 even after $KST and $OUT are removed)" ;;
    *) die "the flow did not finish (status ${s:-unknown}): run again to resume it" ;;
  esac
}

# ---- 4. the result: the certificate, the client secret, the books, OUT
log "output: $OUT"
gf_collect "$FLOW" "$KST/seal.key" "$d/res" || die "collect"
gf_book "$KST/usdc-mints" || die "book"
# before any file: a stopped write is taken up by the next run with this OUT only (the path resolved: /tmp and /private/tmp are one)
[ -d "$OUT" ] || { mkdir -p "$OUT"; chmod 700 "$OUT"; }
(cd "$OUT" && pwd -P) > "$KST/out_path" || die "record OUT's path"
gf_out "$OUT" "$d/res" "$KST/gate-tls.key" || die "write OUT"
log "done: Gate $KID onboarded by flow $FLOW, wallet $GF_WALLET ($GF_ADDR) on shard $GF_SHARD, client $GF_CLIENT"
echo "$FLOW"   # stdout: the flow id (also in OUT/flow_id)
