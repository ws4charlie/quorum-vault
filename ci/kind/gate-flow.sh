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
#     work dir (gate-flow/base.json): gate.sh then refuses on this lane (its shard 1 would take the index of the flow's first shard). On a lane where gate.sh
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
PUBKEY="" KID="" GNS=agentgate FUND=1000000 OUT="" SLUG="" CHAIN=""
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
case "$CHAIN" in
  ""|evm-kind) ;;
  base-sepolia) echo "gate-flow.sh: Sepolia stays on kind-gate (keep mode); kind-gate-flow is mock only" >&2; exit 2 ;;
  *) echo "gate-flow.sh: --chain must be evm-kind (the lane's anvil, the only one)" >&2; exit 2 ;;
esac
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
mkdir -p "$G" "$ST" "$KST"; chmod 700 "$G" "$ST" "$KST"
[ -s "$C/signing.json" ] && [ -s "$C/custody-evm.json" ] || { echo "gate-flow.sh: no lane configs in $C: run make kind-up first (cluster $QV_KIND_NAME)" >&2; exit 1; }
for i in 0 1 2; do [ -s "$S/admin.seed.$i" ] || { echo "gate-flow.sh: no $S/admin.seed.$i (the lane's admin seeds): run make kind-up first" >&2; exit 1; }; done
# OUT belongs to one kid: a flow_id there that is not this kid's flow is another Gate's output
if [ -s "$OUT/flow_id" ] && { [ ! -s "$KST/flow_id" ] || [ "$(cat "$OUT/flow_id")" != "$(cat "$KST/flow_id")" ]; }; then
  echo "gate-flow.sh: $OUT holds flow $(cat "$OUT/flow_id"), not this kid's ($KID): give another OUT" >&2; exit 1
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

log "build the lane's tools"
gf_tools "$ST/bin" || die "tools"

# ---- 1. the lane's mode: the zone base is gate.sh's, this entry's own, or made now
custody_now() { kn "$NS_BIZ" get secret qv-custody-config -o jsonpath='{.data.config\.json}' | base64 -d; }
hm status qv-business-base-sepolia -n "$NS_BIZ" > /dev/null 2>&1 && die "the lane is in base-sepolia mode (kind-gate CHAIN=base-sepolia or its smoke case): run make kind-gate (anvil) first, or kind-down and kind-up"
if custody_now | jq -e '.gate != null and (.chain.x402.USDC != null)' > /dev/null; then
  if [ -s "$ST/base.json" ]; then echo "zone base: this entry's (made $(jq -r .at "$ST/base.json"))" >&2; else echo "zone base: gate.sh's Gate (anvil mode)" >&2; fi
elif [ -s "$G/hot-1.json" ] || [ -s "$G/applied.json" ]; then
  die "gate.sh onboarded a Gate on this lane, but the core no longer serves its config (a smoke case switched it): run make kind-gate (anvil) again first, or kind-down and kind-up"
else
  log "zone base (no Gate on this lane): USDC with x402, the operators, the core's gate section"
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
  jq -n --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg usdc "$USDC" '{at:$at, usdc:$usdc, note:"kind-gate-flow made the zone base: gate.sh refuses on this lane"}' > "$ST/base.json"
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
gf_reconcile || die "the gate setting's record"
gf_bootstrap_setting "$KID" "$(tr -d '\n' < "$PUBKEY")" || die "the zone's first gate setting"
FLOW=""
[ ! -s "$KST/flow_id" ] || FLOW="$(cat "$KST/flow_id")"
if [ -z "$FLOW" ]; then
  # Gate's TLS key stays here (the CSR is made here), the sealing key opens the client secret; both kept per kid so a resumed run can use the flow's result
  if [ ! -s "$KST/params.json" ]; then
    ( umask 077; openssl ecparam -name prime256v1 -genkey -noout -out "$KST/gate-tls.key" 2>/dev/null )
    openssl req -new -key "$KST/gate-tls.key" -subj "/CN=gate" -out "$KST/gate.csr" 2>/dev/null || die "openssl req"
    sealpub="$("$GFB/qv-seal" keygen -out "$KST/seal.key")" || die "qv-seal keygen"
    gf_params "$d/params.json" "$SLUG" "$KID" "$PUBKEY" "$KST/gate.csr" "$sealpub" "$FUND" || die "params"
    mv "$d/params.json" "$KST/params.json"
  fi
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
gf_drive "$FLOW" "$FUND" "$KST/usdc-mints" || die "the flow did not finish"

# ---- 4. the result: the certificate, the client secret, the books, OUT
log "output: $OUT"
gf_collect "$FLOW" "$KST/seal.key" "$d/res" || die "collect"
gf_book "$KST/usdc-mints" || die "book"
gf_out "$OUT" "$d/res" "$KST/gate-tls.key" || die "write OUT"
log "done: Gate $KID onboarded by flow $FLOW, wallet $GF_WALLET ($GF_ADDR) on shard $GF_SHARD, client $GF_CLIENT"
echo "$FLOW"   # stdout: the flow id (also in OUT/flow_id)
