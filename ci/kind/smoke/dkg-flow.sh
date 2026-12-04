#!/usr/bin/env bash
# Case: a DKG authorized by party admins who sign offline, run by the ceremony runner in the signing zone (V13a). Mock mode, the lane's own admin seeds (three admin keys, two must sign):
#   1. the lane enables the runner (qv-signing-core ceremony.*, overlay values-signing-dkg.yaml, lib.sh sign_values) and the core's and worker's DKG settings (overlay values-business-zdkg.yaml)
#   2. a console-admin starts the flow `dkg`: it proposes a change dkg_authorization and waits; GET .../party-request gives the exact request the admins sign
#   3. refusals and counting: a signature of a key nobody configured is a 400; one admin's signature alone does nothing (the flow waits, no keyset on the parties); the same signature again counts once
#   4. a second admin signs offline (qv-party-admin sign) and uploads: the change is approved, the RUNNER (not the core, not the worker) runs the DKG on party A, the flow ends with the keyset's public key and addresses
#   5. all three parties report the keyset with that public key; the flow starting again with the same Idempotency-Key makes nothing new; a restarted runner does nothing (generation unchanged)
#   6. the runner's certificate is refused Sign, Node, Derive, Refresh, Unfreeze, AdminSet and RecoveryKey on A, B and C by the parties' per-pin allow-list (DKG and Health on A, Health on B and C); the gateway's is not
#   7. the runner's log holds no admin seed
. "$(dirname "${BASH_SOURCE[0]}")/wd-lib.sh"; set +e
rc=0; bad() { echo "FAIL: $*"; rc=1; }
chart=deploy/helm/qv-business; sigchart=deploy/helm/qv-signing-core
RUN="$(date +%s)"
d="$WORK/dkg-flow-smoke"; rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
PFS=()
trap 'for p in "${PFS[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null; done; wd_down; rm -f "$WORK/values-signing-dkg.yaml" "$WORK/values-business-zdkg.yaml"; rm -rf "$d"; if [ -n "${CEREMONY_ON:-}" ]; then hm upgrade qv-signing-core $sigchart -n "$NS_SIGN" --reuse-values --set ceremony.enabled=false --wait --timeout 6m > /dev/null 2>&1; fi' EXIT
t0=$SECONDS
for i in 0 1 2; do [ -s "$S/admin.seed.$i" ] || { bad "no $S/admin.seed.$i (the lane's admin seeds)"; exit 1; }; done
KEYS=()
while read -r k; do KEYS+=("$k"); done < <(go run ./ci/kind/tools/kindctl adminkey -seed "$S/admin.seed")
[ ${#KEYS[@]} = 3 ] || { bad "adminkey: ${#KEYS[@]} keys"; exit 1; }
( cd mpc-party && go build -o "$d/qpa" ./cmd/qv-party-admin ) || { bad "build qv-party-admin"; exit 1; }
go build -o "$d/kindctl" ./ci/kind/tools/kindctl || { bad "build kindctl"; exit 1; }

echo "-- the runner and the DKG settings (overlays)"
pin() { kn "$1" get secret "$2" -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -hex | awk '{print $NF}'; }
PA="$(pin "$NS_SIGN" qv-signing-mpc-party-a-tls)"; PB="$(pin "$NS_B" qv-signing-mpc-party-b-tls)"; PC="$(pin "$NS_C" qv-signing-mpc-party-c-tls)"
{ echo "ceremony:"; echo "  enabled: true"; echo "  adminThreshold: 2"; echo "  pollSeconds: 3"; echo "  adminKeys:"; for k in "${KEYS[@]}"; do echo "    - \"$k\""; done
  echo "  parties:"; echo "    - \"A=qv-party-a-caller.$NS_SIGN.svc:7001@$PA\""; echo "    - \"B=qv-party-b-caller.$NS_B.svc:7001@$PB\""; echo "    - \"C=qv-party-c-caller.$NS_C.svc:7001@$PC\""; } > "$WORK/values-signing-dkg.yaml"
{ echo "dkg:"; echo "  threshold: 2"; echo "  adminKeys:"; for k in "${KEYS[@]}"; do echo "    - \"$k\""; done; } > "$WORK/values-business-zdkg.yaml"
hm upgrade --install qv-business $chart -n "$NS_BIZ" $(biz_values) $(trust_args "$NS_BIZ") --wait --timeout 6m > /dev/null || { bad "helm upgrade qv-business"; exit 1; }
# --reuse-values: keep the zone's config as the lane has it NOW (gate.sh upgrades qv-signing-core with its own signing config: a plain re-install from the lane's base config would revert it)
CEREMONY_ON=1; hm upgrade qv-signing-core $sigchart -n "$NS_SIGN" --reuse-values -f "$WORK/values-signing-dkg.yaml" --wait --timeout 6m > "$d/signing.log" 2>&1 || { cat "$d/signing.log"; bad "helm upgrade qv-signing-core"; exit 1; }
for x in core worker; do kn "$NS_BIZ" rollout status deploy/qv-business-$x --timeout=180s > /dev/null; done
kn "$NS_SIGN" rollout status deploy/qv-signing-core-ceremony --timeout=180s > /dev/null || { bad "the ceremony runner did not start"; kn "$NS_SIGN" get pods; exit 1; }

echo "-- console login (console-admin-1)"
CR=http://localhost:5173/callback CORG=tenant-kind-smoke ISS=https://keycloak.localhost:8443/realms/quorumvault OUT="$d/console"
ci/kind/console.sh --redirects "$CR" --org "$CORG" --out "$OUT" > "$d/console.log" 2>&1 || { cat "$d/console.log"; bad "console.sh failed"; exit 1; }
pf_start "$NS_BIZ" svc/keycloak 8443; PFS+=("$PF_PID"); P_KC="$PF_PORT"
pf_start "$NS_BIZ" svc/qv-business-core 8443; PFS+=("$PF_PID"); P_CORE="$PF_PORT"
R1="$CR"; . "$(dirname "${BASH_SOURCE[0]}")/console-lib.sh"
pwfile console-admin-1
login console-admin-1 "$R1" && [ "$(exchange "$VERIFIER")" = 200 ] || { bad "could not log in as console-admin-1"; exit 1; }
jq -r '"Authorization: Bearer " + .access_token' "$d/tok.json" > "$d/auth.h"
con() { curl -sS --cacert "$S/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -H @"$d/auth.h" "$@"; }
API=https://qv-core.qv.svc:8443/console/v1
# the party-admin routes are /v2 (a page token, not a console token): the zone operator "ops" of the dev realm calls them, as a person who carries the admins' files would
kw() { go run ./ci/kind/tools/kindwd -core "127.0.0.1:$P_CORE" -kc "127.0.0.1:$P_KC" -ca "$S/ca-business.crt" -secrets "$S" -rpc http://127.0.0.1:1 -btc http://127.0.0.1:1 "$@"; }
v2() { # METHOD PATH [DATAFILE] -> http code in stdout, body in $d/v2.body
  local o; o="$(kw v2 -user ops -method "$1" -path "$2" ${3:+-data "$3"} 2> "$d/v2.err")" || { cat "$d/v2.err" >&2; echo 000; return; }
  printf '%s' "$o" | sed '1d' > "$d/v2.body"; printf '%s' "$o" | head -n1
}

echo "-- 2. the flow dkg"
IK="dkg-flow-$RUN"
mk() { con -o "$d/flow.json" -w '%{http_code}' -H "Idempotency-Key: $IK" -H 'Content-Type: application/json' -d '{"kind":"dkg","params":{"scheme":"ecdsa-2of3"}}' "$API/flows"; }
code="$(mk)"; { [ "$code" = 201 ] || [ "$code" = 200 ]; } || { bad "flow create: $code $(head -c 300 "$d/flow.json")"; exit 1; }
FLOW="$(jq -r .id "$d/flow.json")"
CHG=""
for _ in $(seq 1 30); do
  con -o "$d/flow.json" "$API/flows/$FLOW"
  CHG="$(jq -r '.steps[0].result.change_id // empty' "$d/flow.json")"; [ -n "$CHG" ] && break; sleep 2
done
[ -n "$CHG" ] || { bad "the flow made no change: $(jq -c '.steps' "$d/flow.json" | head -c 400)"; exit 1; }
KS="$(jq -r '.steps[0].result.keyset_id' "$d/flow.json")"
echo "change $CHG, keyset $KS"
[ "$(jq -r '.steps[0].result.signatures_required' "$d/flow.json")" = 2 ] || bad "signatures_required is not 2"
c="$(v2 GET "/v2/changes/$CHG/party-request")"; [ "$c" = 200 ] || { bad "party-request: $c $(head -c 300 "$d/v2.body")"; exit 1; }
cp "$d/v2.body" "$d/request.json"
upload() { # SIGNED-FILE INDEX KEY -> http code
  local pub="${3:-$(jq -r --argjson i "$2" '.signatures[$i].public_key' "$1")}" sig; sig="$(jq -r --argjson i "$2" '.signatures[$i].signature' "$1")"
  jq -nc --arg p "$pub" --arg s "$sig" '{admin_pubkey:$p, signature:$s}' > "$d/up.json"
  v2 POST "/v2/changes/$CHG/party-signatures" "$d/up.json"; cp "$d/v2.body" "$d/up.out"
}
sign() { "$d/qpa" sign -key "$S/admin.seed.$1" -in "$d/request.json" -out "$d/signed-$1.json" 2> /dev/null; }

echo "-- 3. refusals and counting"
# an unknown key's signature: a stranger signs the real request
openssl rand -hex 32 > "$d/stranger.seed"; chmod 600 "$d/stranger.seed"
"$d/qpa" sign -key "$d/stranger.seed" -in "$d/request.json" -out "$d/signed-x.json" 2> /dev/null
c="$(upload "$d/signed-x.json" 0)"; [ "$c" = 400 ] || bad "a stranger's signature: $c $(head -c 200 "$d/up.out")"
# a configured admin's signature over other bytes
sign 0; cp "$d/signed-0.json" "$d/signed-0.keep"
c="$(upload "$d/signed-0.json" 0 "${KEYS[1]}")"; [ "$c" = 400 ] || bad "a signature under another admin's key: $c"
c="$(upload "$d/signed-0.json" 0)"; { [ "$c" = 200 ] || [ "$c" = 201 ]; } || bad "the first admin's signature: $c $(head -c 200 "$d/up.out")"
c="$(upload "$d/signed-0.json" 0)"; { [ "$c" = 200 ] || [ "$c" = 201 ] || [ "$c" = 409 ]; } || bad "the same signature again: $c"
sleep 12   # several runner polls
con -o "$d/f.json" "$API/flows/$FLOW"
jq -e '.status != "succeeded" and .steps[1].status == "waiting"' "$d/f.json" > /dev/null || bad "after ONE admin's signature (twice): $(jq -c '{status, steps: [.steps[] | {name,status}]}' "$d/f.json")"
g() { kn "$NS_SIGN" get secret qv-signing-gateway-party-tls -o jsonpath="{.data.$1}" | base64 -d; }
g 'tls\.crt' > "$d/gwp.crt"; g 'tls\.key' > "$d/gwp.key"; chmod 600 "$d/gwp.key"
pf_start "$NS_SIGN" svc/qv-party-a-caller 7001; PFS+=("$PF_PID"); PA_PORT="$PF_PORT"
pf_start "$NS_B" svc/qv-party-b-caller 7001; PFS+=("$PF_PID"); PB_PORT="$PF_PORT"
pf_start "$NS_C" svc/qv-party-c-caller 7001; PFS+=("$PF_PID"); PC_PORT="$PF_PORT"
st() { "$d/kindctl" status -addr "127.0.0.1:$2" -cert "$d/gwp.crt" -key "$d/gwp.key" -pin "$3" -id "$KS"; }
st x "$PA_PORT" "$PA" > /dev/null 2>&1; [ $? = 3 ] || bad "party A has the keyset after one signature"

echo "-- 4. the second admin signs; the runner runs the DKG"
sign 1
c="$(upload "$d/signed-1.json" 0)"; { [ "$c" = 200 ] || [ "$c" = 201 ]; } || bad "the second admin's signature: $c $(head -c 200 "$d/up.out")"
ok=""
for _ in $(seq 1 60); do
  con -o "$d/f.json" "$API/flows/$FLOW"; s="$(jq -r .status "$d/f.json")"
  if [ "$s" = succeeded ]; then ok=1; break; fi; [ "$s" = failed ] && break; sleep 3
done
[ -n "$ok" ] || { bad "the flow is $(jq -r .status "$d/f.json"): $(jq -c '.steps[] | {name,status,error_code,error_msg}' "$d/f.json")"; kn "$NS_SIGN" logs deploy/qv-signing-core-ceremony --tail=40; exit 1; }
PUB="$(jq -r '.steps[3].result.public_key' "$d/f.json")"
[ "${#PUB}" -ge 60 ] && jq -e '.steps[3].result.addresses | length > 0' "$d/f.json" > /dev/null || bad "the flow's result: $(jq -c '.steps[3].result' "$d/f.json")"
echo "keyset $KS: public key $PUB, addresses $(jq -c '.steps[3].result.addresses' "$d/f.json")"

echo "-- 5. the parties report it; a second run does nothing"
for x in "A $PA_PORT $PA" "B $PB_PORT $PB" "C $PC_PORT $PC"; do set -- $x
  out="$(st x "$2" "$3" 2>&1)"; # the flow gives the compressed key (02/03 + x), the party the uncompressed (04 + x + y): the same x
  [ "$(jq -r .public_key <<< "$out" 2> /dev/null | cut -c3-66)" = "${PUB:2:64}" ] || bad "party $1 reports $out, want the public key $PUB"
done
GEN="$(st x "$PA_PORT" "$PA" | jq -r .generation)"
code="$(mk)"; [ "$code" = 200 ] && [ "$(jq -r .id "$d/flow.json")" = "$FLOW" ] || bad "the same Idempotency-Key made another flow: $code"
kn "$NS_SIGN" rollout restart deploy/qv-signing-core-ceremony > /dev/null; kn "$NS_SIGN" rollout status deploy/qv-signing-core-ceremony --timeout=180s > /dev/null
sleep 15
[ "$(st x "$PA_PORT" "$PA" | jq -r .generation)" = "$GEN" ] || bad "the restarted runner changed the keyset's generation"
con -o "$d/ch.json" "$API/approvals/dkg_authorization/$CHG"; [ "$(jq -r .status "$d/ch.json")" = approved ] || bad "the change shows as $(jq -r .status "$d/ch.json") (the console shows applied as approved)"

echo "-- 6. the runner's certificate is a pinned caller with an allow-list: DKG and Health on A, Health on B and C; the gateway's keeps everything"
kn "$NS_SIGN" get secret qv-signing-ceremony-tls -o jsonpath='{.data.tls\.crt}' | base64 -d > "$d/cer.crt"
kn "$NS_SIGN" get secret qv-signing-ceremony-tls -o jsonpath='{.data.tls\.key}' | base64 -d > "$d/cer.key"; chmod 600 "$d/cer.key"
rpc() { # WHO(cert prefix) PORT PIN METHOD
  "$d/kindctl" rpc -addr "127.0.0.1:$2" -cert "$d/$1.crt" -key "$d/$1.key" -pin "$3" -method "$4" 2>&1
}
cp "$d/gwp.crt" "$d/gw.crt"; cp "$d/gwp.key" "$d/gw.key"
for x in "A $PA_PORT $PA" "B $PB_PORT $PB" "C $PC_PORT $PC"; do set -- $x
  for m in Sign Node Derive Refresh Unfreeze AdminSet RecoveryKey; do
    out="$(rpc cer "$2" "$3" "$m")"
    grep -q "^PermissionDenied this caller certificate may not call $m" <<< "$out" || bad "the runner's certificate on party $1 $m: $out"
  done
  out="$(rpc cer "$2" "$3" Health)"; [ "${out%% *}" = OK ] || bad "the runner's certificate on party $1 Health: $out"
done
out="$(rpc cer "$PA_PORT" "$PA" DKG)"; grep -q 'may not call' <<< "$out" && bad "the runner's certificate was refused DKG on A by the allow-list: $out"
out="$(rpc gw "$PA_PORT" "$PA" Sign)"; grep -q 'may not call' <<< "$out" && bad "the gateway's certificate was refused Sign on A by the allow-list: $out"

echo "-- 7. no seed in the runner's log"
for i in 0 1 2; do kn "$NS_SIGN" logs deploy/qv-signing-core-ceremony 2>&1 | grep -qF "$(tr -d '\n' < "$S/admin.seed.$i")" && bad "admin seed $i is in the runner's log"; done
echo "dkg-flow: done in $((SECONDS - t0)) s"
exit $rc
