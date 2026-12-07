#!/usr/bin/env bash
# Case: a whole Gate onboarded by ONE flow (V13b gate_onboarding), the lane's mock mode. With a first Gate onboarded by gate.sh (the zone's operators, bob and carol, the Gate namespace):
#   1. the lane enables the ceremony runner and the core's DKG settings (overlays, as dkg-flow) and takes the new Gate's client as a service client (overlay values-business-zonb.yaml)
#   2. a console-admin starts the flow gate_onboarding (slug, Gate's credential key, a CSR whose key stays here, limits, sealed delivery, await_funding)
#   3. two dev admin keys sign the DKG offline and upload their signatures; the RUNNER runs it; verify_key passes (the address re-derived, the public key checked against party A's report)
#   4. shard_apply (assisted): the flow shows the config patch; confirming BEFORE the patch is applied is REFUSED (409 shard_not_applied: the confirmation registers the Gate in the core); the patch
#      is applied with the lane's tools (kindgate addshard, helm upgrades of the signing core and both cosigners, the custody config, restarts: the worker restarts in the middle of the flow);
#      then the confirmation registers the Gate and the step goes on
#   5. register (client and wallet on the new partition), the gate setting (bob and carol approve with their passkeys, the zone applies it), idp (sealed delivery, Keycloak), cert (OpenBao)
#   6. await_funding: the new address is funded from anvil (mock USDC) and the flow waits for the balance poll to see it; finish has wallet, address, client, certificate, setting version, keyset
#   7. a Gate-style call with the NEW client's certificate and token and a credential signed with the NEW Gate key, for the NEW wallet, reaches the zone and is signed (x402 USDC payment on anvil)
#   8. the release values are put back (overlays removed, ceremony off); the shard's config stays (as gate.sh's shard 1: the registry holds the wallet)
. "$(dirname "${BASH_SOURCE[0]}")/wd-lib.sh"; set +e
rc=0; bad() { echo "FAIL: $*"; rc=1; }
chart=deploy/helm/qv-business; sigchart=deploy/helm/qv-signing-core; partychart=deploy/helm/qv-party
RUN="$(date +%s)"; SLUG="onb$RUN"; KID0="onb-first-$RUN"; KID="onb-$RUN"
GNS=agentgate POD=kind-onb-smoke img=nginx:1.27-alpine
d="$WORK/gate-onboarding-smoke"; rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
G="$WORK/gate"
PFS=()
restore() { # the release values as the case found them
  rm -f "$WORK/values-signing-dkg.yaml" "$WORK/values-business-zdkg.yaml" "$WORK/values-business-zonb.yaml"
  if [ -n "${DID_UP:-}" ]; then
    hm upgrade --install qv-business $chart -n "$NS_BIZ" $(biz_values) $(trust_args "$NS_BIZ") --wait --timeout 6m > /dev/null 2>&1
    hm upgrade qv-signing-core $sigchart -n "$NS_SIGN" --reuse-values --set ceremony.enabled=false --wait --timeout 6m > /dev/null 2>&1
  fi
}
# a run that fails after the patch is applied puts the zone and the core back on the configs gate.sh made (a broken shard config must not break the cases after this one)
unpatch() {
  [ -n "${PATCHED:-}" ] && [ "$rc" != 0 ] || return 0
  echo "putting the zone and the core back on gate.sh's configs"
  jq '{cosigner:{config:.}}' "$G/cosigner.json" > "$d/cosigner-config.base.yaml"
  hm upgrade qv-signing-core $sigchart -n "$NS_SIGN" --reuse-values --set-file config.signing="$G/signing.json" --wait --timeout 6m > /dev/null 2>&1
  for r in b c; do ns="$NS_B"; [ "$r" = c ] && ns="$NS_C"
    hm upgrade --install "qv-party-$r" $partychart -n "$ns" --set role="$(echo $r | tr a-z A-Z)" $(kind_values qv-party) $(trust_args "$ns") -f "$WORK/party-$r.yaml" -f "$d/cosigner-config.base.yaml" --wait --timeout 6m > /dev/null 2>&1; done
  kn "$NS_BIZ" create secret generic qv-custody-config --from-file=config.json="$G/custody.json" --dry-run=client -o yaml | k apply -f - > /dev/null 2>&1
  kn "$NS_BIZ" rollout restart deploy/qv-business-core deploy/qv-business-worker deploy/qv-business-relay > /dev/null 2>&1
}
trap 'for p in "${PFS[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null; done; wd_down; unpatch; kn "$GNS" delete pod "$POD" --wait=false >/dev/null 2>&1; kn "$GNS" delete secret kind-onb-out kind-onb-key >/dev/null 2>&1; restore; rm -rf "$d"' EXIT
t0=$SECONDS
for i in 0 1 2; do [ -s "$S/admin.seed.$i" ] || { bad "no $S/admin.seed.$i (the lane's admin seeds)"; exit 1; }; done
KEYS=(); while read -r k; do KEYS+=("$k"); done < <(go run ./ci/kind/tools/kindctl adminkey -seed "$S/admin.seed")
( cd mpc-party && go build -o "$d/qpa" ./cmd/qv-party-admin ) || { bad "build qv-party-admin"; exit 1; }
go build -o "$d/qv-seal" ./cmd/qv-seal || { bad "build qv-seal"; exit 1; }
CGO_ENABLED=0 GOOS=linux GOARCH="$(arch)" go build -o "$d/kindgatepay" ./ci/kind/tools/kindgatepay || { bad "build kindgatepay"; exit 1; }

echo "-- the first Gate (gate.sh): the zone's operators and the Gate namespace"
go run ./ci/kind/tools/kindgate keygen -out "$d/key0" || { bad "keygen"; exit 1; }
ci/kind/gate.sh --pubkey "$d/key0/gate.pub" --kid "$KID0" --namespace "$GNS" --fund 1000000 --out "$d/out" || { bad "gate.sh failed"; exit 1; }

echo "-- the runner, the DKG settings and the new client as a service client (overlays)"
pin() { kn "$1" get secret "$2" -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -hex | awk '{print $NF}'; }
PA="$(pin "$NS_SIGN" qv-signing-mpc-party-a-tls)"; PB="$(pin "$NS_B" qv-signing-mpc-party-b-tls)"; PC="$(pin "$NS_C" qv-signing-mpc-party-c-tls)"
{ echo "ceremony:"; echo "  enabled: true"; echo "  adminThreshold: 2"; echo "  pollSeconds: 3"; echo "  adminKeys:"; for k in "${KEYS[@]}"; do echo "    - \"$k\""; done
  echo "  parties:"; echo "    - \"A=qv-party-a-caller.$NS_SIGN.svc:7001@$PA\""; echo "    - \"B=qv-party-b-caller.$NS_B.svc:7001@$PB\""; echo "    - \"C=qv-party-c-caller.$NS_C.svc:7001@$PC\""; } > "$WORK/values-signing-dkg.yaml"
{ echo "dkg:"; echo "  threshold: 2"; echo "  adminKeys:"; for k in "${KEYS[@]}"; do echo "    - \"$k\""; done; } > "$WORK/values-business-zdkg.yaml"
printf 'oidc: { serviceClients: "agentgate,agentgate-%s" }\n' "$SLUG" > "$WORK/values-business-zonb.yaml"
DID_UP=1
hm upgrade --install qv-business $chart -n "$NS_BIZ" $(biz_values) $(trust_args "$NS_BIZ") --wait --timeout 6m > /dev/null || { bad "helm upgrade qv-business"; exit 1; }
hm upgrade qv-signing-core $sigchart -n "$NS_SIGN" --reuse-values -f "$WORK/values-signing-dkg.yaml" --wait --timeout 6m > "$d/signing.log" 2>&1 || { cat "$d/signing.log"; bad "helm upgrade qv-signing-core"; exit 1; }
for x in core worker; do kn "$NS_BIZ" rollout status deploy/qv-business-$x --timeout=180s > /dev/null; done
kn "$NS_SIGN" rollout status deploy/qv-signing-core-ceremony --timeout=180s > /dev/null || { bad "the ceremony runner did not start"; exit 1; }

echo "-- console login (console-admin-1)"
CR=http://localhost:5173/callback CORG=tenant-kind-smoke ISS=https://keycloak.localhost:8443/realms/quorumvault OUT="$d/console"
ci/kind/console.sh --redirects "$CR" --org "$CORG" --out "$OUT" > "$d/console.log" 2>&1 || { cat "$d/console.log"; bad "console.sh failed"; exit 1; }
R1="$CR"; . "$(dirname "${BASH_SOURCE[0]}")/console-lib.sh"
API=https://qv-core.qv.svc:8443/console/v1
forwards() { # (re)start the port-forwards of core and Keycloak (a core restart ends the first)
  for p in "${PFS[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null; done; PFS=()
  pf_start "$NS_BIZ" svc/keycloak 8443; PFS+=("$PF_PID"); P_KC="$PF_PORT"
  pf_start "$NS_BIZ" svc/qv-business-core 8443; PFS+=("$PF_PID"); P_CORE="$PF_PORT"
}
adminlogin() { # a fresh console-admin token
  pwfile console-admin-1
  login console-admin-1 "$R1" && [ "$(exchange "$VERIFIER")" = 200 ] || return 1
  jq -r '"Authorization: Bearer " + .access_token' "$d/tok.json" > "$d/auth.h"
}
forwards; adminlogin || { bad "could not log in as console-admin-1"; exit 1; }
con() { curl -sS --cacert "$S/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -H @"$d/auth.h" "$@"; }
kw() { go run ./ci/kind/tools/kindwd -core "127.0.0.1:$P_CORE" -kc "127.0.0.1:$P_KC" -ca "$S/ca-business.crt" -secrets "$S" -rpc http://127.0.0.1:1 -btc http://127.0.0.1:1 "$@"; }
v2() { local o; o="$(kw v2 -user ops -method "$1" -path "$2" ${3:+-data "$3"} 2> "$d/v2.err")" || { cat "$d/v2.err" >&2; echo 000; return; }; printf '%s' "$o" | sed '1d' > "$d/v2.body"; printf '%s' "$o" | head -n1; }
getflow() { adminlogin; con -o "$d/f.json" "$API/flows/$FLOW"; }
stepst() { jq -r --arg n "$1" '.steps[] | select(.name==$n) | .status' "$d/f.json"; }
await_step() { # NAME STATUS [TRIES]: waits (3 s apart) until the step has the status; stops early when the flow failed
  local i; for i in $(seq 1 "${3:-60}"); do getflow; [ "$(stepst "$1")" = "$2" ] && return 0; [ "$(jq -r .status "$d/f.json")" = failed ] && return 1; sleep 3; done; return 1
}
failed_why() { kn "$NS_BIZ" logs deploy/qv-business-worker --since=30m 2>&1 | grep -E 'flow step failed|ALERT' | tail -3 | cut -c1-500; jq -c '{status, steps: [.steps[] | select(.status != "pending" and .status != "done") | {name,status,error_code,error_msg}]}' "$d/f.json"; }

echo "-- the lane applied settings outside the console (gate.sh signs them with qv-approvers): the core's record is behind the zone, and a proposal's base is the core's record, so an operator first records the setting in force through a console change"
WALLET0="$(cat "$d/out/wallet_id")"
for _ in $(seq 1 40); do
  [ "$(con -o "$d/draft.json" -w '%{http_code}' "$API/gate-settings/draft")" = 200 ] && jq -e '.consistent == true' "$d/draft.json" > /dev/null && break; sleep 3
done
jq -e '.consistent == true' "$d/draft.json" > /dev/null || { bad "the zone's checkers do not agree on the setting in force: $(head -c 300 "$d/draft.json")"; exit 1; }
jq -c --arg w "$WALLET0" '{setting: (.setting | .wallets |= map(if .wallet_id == $w then .limits |= with_entries(.value.per_payment = ((.value.per_payment | tonumber) + 1 | tostring)) else . end))}' "$d/draft.json" > "$d/recon.json"
code="$(con -o "$d/rf.json" -w '%{http_code}' -H "Idempotency-Key: onb-recon-$RUN" -H 'Content-Type: application/json' -d "$(jq -c '{kind:"gate_setting", params: .}' "$d/recon.json")" "$API/flows")"
[ "$code" = 201 ] || { bad "the reconciling gate_setting flow: $code $(head -c 400 "$d/rf.json")"; exit 1; }
RF="$(jq -r .id "$d/rf.json")"; RCHG=""
for _ in $(seq 1 40); do adminlogin; con -o "$d/rf.json" "$API/flows/$RF"; RCHG="$(jq -r '.steps[0].result.change_id // empty' "$d/rf.json")"; [ -n "$RCHG" ] && break; sleep 3; done
[ -n "$RCHG" ] || { bad "the reconciling flow made no change"; exit 1; }
kw approve-change -id "$RCHG" -user bob -passkey "$S/op-bob.passkey" || bad "bob's approval of the reconciling change"
kw approve-change -id "$RCHG" -user carol -passkey "$S/op-carol.passkey" || bad "carol's approval of the reconciling change"
ok=""; for _ in $(seq 1 60); do adminlogin; con -o "$d/rf.json" "$API/flows/$RF"; s="$(jq -r .status "$d/rf.json")"; [ "$s" = succeeded ] && { ok=1; break; }; [ "$s" = failed ] && break; sleep 3; done
[ -n "$ok" ] || { bad "the reconciling flow is $(jq -r .status "$d/rf.json")"; exit 1; }

echo "-- Gate's credential key, a CSR whose key stays here, a sealing key"
go run ./ci/kind/tools/kindgate keygen -out "$d/key" || { bad "keygen"; exit 1; }
openssl ecparam -name prime256v1 -genkey -noout -out "$d/gate-tls.key" 2>/dev/null && chmod 600 "$d/gate-tls.key"
openssl req -new -key "$d/gate-tls.key" -subj "/CN=gate" -out "$d/gate.csr" 2>/dev/null || { bad "openssl req"; exit 1; }
pub="$("$d/qv-seal" keygen -out "$d/seal.key")"
CHAIN="$(jq -r '.chain.name // empty' "$G/custody.json" 2>/dev/null)"
[ -n "$CHAIN" ] || { bad "no chain name in $G/custody.json"; exit 1; }
FUND=2000000
PARAMS="$(jq -nc --arg s "$SLUG" --arg c "$CHAIN" --arg kid "$KID" --rawfile gp "$d/key/gate.pub" --rawfile csr "$d/gate.csr" --arg seal "$pub" --argjson fund "$FUND" \
  '{slug:$s, chain:$c, gate_kid:$kid, gate_public_key:($gp|rtrimstr("\n")), name:($s), delivery:{mode:"sealed", sealed_public_key:$seal},
    limits:{USDC:{per_payment:"50000", per_hour:"500000", per_day:"1000000"}}, csr_pem:$csr, dkg:{scheme:"ecdsa-2of3"}, await_funding:{asset:"USDC", min:($fund|tostring)}}')"

echo "-- 2. start the flow (console-admin)"
code="$(con -o "$d/flow.json" -w '%{http_code}' -H "Idempotency-Key: onb-$RUN" -H 'Content-Type: application/json' -d "{\"kind\":\"gate_onboarding\",\"params\":$PARAMS}" "$API/flows")"
[ "$code" = 201 ] || { bad "POST /flows: $code $(head -c 600 "$d/flow.json")"; exit 1; }
FLOW="$(jq -r .id "$d/flow.json")"
# dev and test: only shard_apply is assisted (the IdP adapter makes the client); in production idp is too
jq -e '.steps | map(select(.assisted)) | map(.name) == ["shard_apply"]' "$d/flow.json" > /dev/null || bad "the assisted steps of the flow: $(jq -c '[.steps[] | select(.assisted) | .name]' "$d/flow.json")"
jq -e '.steps | map(select(.irreversible)) | map(.name) == ["dkg_ceremony","setting_await_apply"]' "$d/flow.json" > /dev/null || bad "the irreversible steps of the flow: $(jq -c '[.steps[] | select(.irreversible) | .name]' "$d/flow.json")"
# an operator cannot start it (console-admin only): not tried here (console-operator-1 would need a second login); the console's unit test holds it

echo "-- 3. the party admins sign the DKG; the runner runs it; verify_key"
await_step dkg_await_approval waiting 40 || { bad "the flow did not reach dkg_await_approval: $(failed_why)"; exit 1; }
CHG="$(jq -r '.steps[] | select(.name=="dkg_propose") | .result.change_id' "$d/f.json")"; KS="$(jq -r '.steps[] | select(.name=="dkg_propose") | .result.keyset_id' "$d/f.json")"
echo "DKG change $CHG, keyset $KS"
c="$(v2 GET "/v2/changes/$CHG/party-request")"; [ "$c" = 200 ] || { bad "party-request: $c $(head -c 300 "$d/v2.body")"; exit 1; }
cp "$d/v2.body" "$d/request.json"
for i in 0 1; do
  "$d/qpa" sign -key "$S/admin.seed.$i" -in "$d/request.json" -out "$d/signed-$i.json" 2> /dev/null
  jq -nc --arg p "$(jq -r '.signatures[0].public_key' "$d/signed-$i.json")" --arg s "$(jq -r '.signatures[0].signature' "$d/signed-$i.json")" '{admin_pubkey:$p, signature:$s}' > "$d/up.json"
  c="$(v2 POST "/v2/changes/$CHG/party-signatures" "$d/up.json")"; { [ "$c" = 200 ] || [ "$c" = 201 ]; } || bad "admin $i's signature: $c $(head -c 200 "$d/v2.body")"
done
await_step shard_apply waiting 80 || { bad "the flow did not reach shard_apply: $(failed_why)"; exit 1; }
jq -e '[.steps[] | select(.name=="dkg_ceremony" or .name=="verify_key") | .status] == ["done","done"]' "$d/f.json" > /dev/null || bad "the ceremony and verify_key: $(failed_why)"
jq -e '.steps[] | select(.name=="dkg_ceremony") | .result | (.health != null and .health.resolved == true and .health.public_key != null)' "$d/f.json" > /dev/null || bad "the runner's result has no party A report: $(jq -c '.steps[] | select(.name=="dkg_ceremony") | .result' "$d/f.json")"
ADDR="$(jq -r '.steps[] | select(.name=="verify_key") | .result.address' "$d/f.json")"
jq -r '.steps[] | select(.name=="shard_patch") | .result | {keyset: .keyset_id, public_key: .signer_public_key, address: .address}' "$d/f.json" > "$d/hot-new.json"
PART="$(jq -r '.steps[] | select(.name=="shard_patch") | .result.partition' "$d/f.json")"
echo "address $ADDR, partition $PART; patch: $(jq -c '.steps[] | select(.name=="shard_patch") | .result.patch.then' "$d/f.json")"
[ "$(jq -r '.address' "$d/hot-new.json" | tr A-Z a-z)" = "$ADDR" ] || bad "the shard patch has another address than verify_key"

echo "-- 4. shard_apply: the confirmation REGISTERS the Gate in the core: refused while the core does not run the new config; then the patch is applied and the step goes on"
code="$(con -o "$d/c.json" -w '%{http_code}' -X POST "$API/flows/$FLOW/steps/shard_apply/confirm")"
{ [ "$code" = 409 ] && jq -e '.error == "shard_not_applied"' "$d/c.json" > /dev/null; } || bad "a confirmation before the patch is applied: $code $(head -c 300 "$d/c.json") (want 409 shard_not_applied)"
code="$(con -o "$d/c.json" -w '%{http_code}' -X POST "$API/flows/$FLOW/steps/validate/confirm")"; [ "$code" = 409 ] && jq -e '.error == "step_not_assisted"' "$d/c.json" > /dev/null || bad "confirm of a step that is not assisted: $code $(head -c 200 "$d/c.json")"
getflow; [ "$(stepst shard_apply)" = waiting ] || bad "shard_apply is $(stepst shard_apply) after a refused confirmation"
echo "applying the patch (kindgate addshard, helm upgrades, the custody config, restarts)"
PATCHED=1
NEW="$G/shard-$RUN"; "$G/kindgate" addshard -in "$G" -out "$NEW" -hot "$d/hot-new.json" > "$d/addshard.json" || { bad "kindgate addshard"; exit 1; }
[ "$(jq -r .partition "$d/addshard.json")" = "$PART" ] || bad "the lane's tool made partition $(jq -r .partition "$d/addshard.json"), the flow said $PART"
jq '{cosigner:{config:.}}' "$NEW/cosigner.json" > "$NEW/cosigner-config.yaml"
pids=()
hm upgrade qv-signing-core $sigchart -n "$NS_SIGN" --reuse-values --set-file config.signing="$NEW/signing.json" --wait --timeout 6m > /dev/null & pids+=("$!")
for r in b c; do
  ns="$NS_B"; [ "$r" = c ] && ns="$NS_C"
  hm upgrade --install "qv-party-$r" $partychart -n "$ns" --set role="$(echo $r | tr a-z A-Z)" $(kind_values qv-party) $(trust_args "$ns") -f "$WORK/party-$r.yaml" -f "$NEW/cosigner-config.yaml" --wait --timeout 6m > /dev/null & pids+=("$!")
done
wait_all "${pids[@]}" || { bad "applying the patch (helm upgrades)"; kn "$NS_SIGN" get pods; kn "$NS_SIGN" logs deploy/qv-signing-core-gateway --tail=20 2>&1 | cut -c1-400; exit 1; }
kn "$NS_BIZ" create secret generic qv-custody-config --from-file=config.json="$NEW/custody.json" --dry-run=client -o yaml | k apply -f - > /dev/null
kn "$NS_BIZ" rollout restart deploy/qv-business-core deploy/qv-business-worker deploy/qv-business-relay > /dev/null
for x in core worker relay; do kn "$NS_BIZ" rollout status deploy/qv-business-$x --timeout=240s > /dev/null; done
forwards
adminlogin || { bad "login after the restart"; exit 1; }
code="$(con -o "$d/c.json" -w '%{http_code}' -X POST "$API/flows/$FLOW/steps/shard_apply/confirm")"; [ "$code" = 200 ] || { bad "the confirmation after the patch: $code $(head -c 300 "$d/c.json")"; exit 1; }
# the shard is in the books now: record it, so a later gate.sh keeps it in the configs it writes
mkdir -p "$G/added-shards" && cp "$d/hot-new.json" "$G/added-shards/$(jq -r .shard "$d/addshard.json").json" || bad "recording the added shard"
await_step setting_await_approval waiting 80 || { bad "the flow did not reach setting_await_approval after the patch: $(failed_why)"; exit 1; }
jq -e '[.steps[] | select(.name=="shard_apply" or .name=="register") | .status] == ["done","done"]' "$d/f.json" > /dev/null || bad "shard_apply and register: $(failed_why)"
WALLET="$(jq -r '.steps[] | select(.name=="register") | .result.wallet_id' "$d/f.json")"; CLIENT_ID="$(jq -r '.steps[] | select(.name=="register") | .result.client_id' "$d/f.json")"
echo "registered: wallet $WALLET, client $CLIENT_ID"

echo "-- 5. the gate setting: bob and carol approve with their passkeys; the zone applies it"
SCHG="$(jq -r '.steps[] | select(.name=="setting_propose") | .result.change_id' "$d/f.json")"
kw approve-change -id "$SCHG" -user bob -passkey "$S/op-bob.passkey" || bad "bob's approval"
kw approve-change -id "$SCHG" -user carol -passkey "$S/op-carol.passkey" || bad "carol's approval"
await_step await_funding waiting 120 || await_step await_funding running 1 || { bad "the flow did not reach await_funding: $(failed_why)"; exit 1; }
jq -e '[.steps[] | select(.name=="setting_await_apply" or .name=="idp_spec" or .name=="idp" or .name=="cert") | .status] == ["done","done","done","done"]' "$d/f.json" > /dev/null || bad "setting apply, idp, cert: $(failed_why)"
jq -e '.steps[] | select(.name=="idp") | .result | (.client_id == "agentgate-'"$SLUG"'" and .roles == ["gate"] and .delivery.mode == "sealed" and (.delivery.sealed | length > 0))' "$d/f.json" > /dev/null || bad "the idp step: $(jq -c '.steps[] | select(.name=="idp") | .result | del(.delivery.sealed)' "$d/f.json")"
jq -e '.steps[] | select(.name=="cert") | .result | (.client == "'"$CLIENT_ID"'" and (.serial | length > 0))' "$d/f.json" > /dev/null || bad "the cert step: $(jq -c '.steps[] | select(.name=="cert") | .result | del(.cert_pem, .ca_chain_pem)' "$d/f.json")"
jq -r '.steps[] | select(.name=="cert") | .result.cert_pem' "$d/f.json" > "$d/gate-tls.crt"
jq -r '.steps[] | select(.name=="idp") | .result.delivery.sealed' "$d/f.json" > "$d/blob"
( umask 077; "$d/qv-seal" open -key "$d/seal.key" -in "$d/blob" -out "$d/client_secret.nl" 2> "$d/open.err" && tr -d '\n' < "$d/client_secret.nl" > "$d/client_secret" ) || bad "qv-seal could not open the client secret"

echo "-- 6. await_funding: the new address is funded from anvil; the balance poll sees it; the flow finishes"
fwd P_ANVIL "$NS_BIZ" svc/anvil 8545
"$G/kindgate" usdc -rpc "http://127.0.0.1:$P_ANVIL" -chain-id "$QV_KIND_CHAIN_ID" -state "$G/usdc.json" -to "$ADDR" -fund "$FUND" -pending "$d/usdc-mints" > "$d/usdc.addr" || bad "kindgate usdc (funding the new address)"
ok=""; for _ in $(seq 1 60); do getflow; s="$(jq -r .status "$d/f.json")"; [ "$s" = succeeded ] && { ok=1; break; }; [ "$s" = failed ] && break; sleep 3; done
[ -n "$ok" ] || { bad "the flow is $(jq -r .status "$d/f.json"): $(failed_why)"; exit 1; }
jq -e --arg w "$WALLET" --arg a "$ADDR" --arg c "$CLIENT_ID" '.steps[-1].result | (.wallet_id == $w and .address == $a and .client_id == $c and (.certificate.serial | length > 0) and .gate_setting_version >= 2 and .keyset.keyset_id != null and .funding.balance != null)' "$d/f.json" > /dev/null \
  || bad "finish: $(jq -c '.steps[-1].result' "$d/f.json")"
echo "finish: $(jq -c '.steps[-1].result | del(.certificate)' "$d/f.json")"
grep -qF "$(cat "$d/client_secret")" "$d/f.json" && bad "the client secret is in the flow's record"
grep -q "PRIVATE KEY" "$d/f.json" && bad "private key material in the flow's record"
kn "$NS_BIZ" logs deploy/qv-business-worker --since=60m > "$d/worker.log" 2>&1
grep -qF "$(cat "$d/client_secret")" "$d/worker.log" && bad "the client secret is in the worker's log"
grep -q "PRIVATE KEY" "$d/worker.log" && bad "private key material in the worker's log"

echo "-- the books follow the chain: the human's funding of the new address is booked as the operator's seed (the flow does not book: B6's open question on how a funded address enters the books)"
fwd P_DB "$NS_BIZ" svc/qv-business-db-rw 5432
mkdir -p "$d/core"; for f in tls.crt tls.key ca.crt; do kn "$NS_BIZ" get secret qv-core-tls -o jsonpath="{.data.${f//./\\.}}" | base64 -d > "$d/core/$f"; done; chmod 600 "$d/core/tls.key"
"$G/kindgate" book -cfg "$NEW/custody.json" -shard "$(jq -r .shard "$d/addshard.json")" -rpc "http://127.0.0.1:$P_ANVIL" -pending "$d/usdc-mints" \
  -dsn "postgres://qv_core@127.0.0.1:$P_DB/quorumvault?sslmode=verify-ca&sslrootcert=$d/core/ca.crt&sslcert=$d/core/tls.crt&sslkey=$d/core/tls.key" || bad "booking the funding"

echo "-- 7. a Gate-style call with the new client's certificate, token and credential reaches the zone and is signed"
mkdir -p "$d/out2"; cp "$d"/out/* "$d/out2/" 2>/dev/null
cp "$d/gate-tls.crt" "$d/out2/tls.crt"; cp "$d/gate-tls.key" "$d/out2/tls.key"; printf '%s' "agentgate-$SLUG" > "$d/out2/client_id"; cp "$d/client_secret" "$d/out2/client_secret"
printf '%s' "$WALLET" > "$d/out2/wallet_id"; printf '%s' "$ADDR" > "$d/out2/wallet_address"; chmod 600 "$d/out2"/*
kn "$GNS" delete pod "$POD" --ignore-not-found --wait=true --timeout=120s > /dev/null
kn "$GNS" delete secret kind-onb-out kind-onb-key --ignore-not-found > /dev/null
kn "$GNS" create secret generic kind-onb-out --from-file="$d/out2" > /dev/null
kn "$GNS" create secret generic kind-onb-key --from-file=gate.key="$d/key/gate.key" > /dev/null
jq -n --arg ns "$GNS" --arg n "$POD" --arg img "$img" '{apiVersion:"v1",kind:"Pod",metadata:{name:$n,namespace:$ns,labels:{app:"kind-gate-smoke"}},
  spec:{restartPolicy:"Never",automountServiceAccountToken:false,containers:[{name:"gate",image:$img,imagePullPolicy:"IfNotPresent",command:["sleep","600"],
    volumeMounts:[{name:"out",mountPath:"/out",readOnly:true},{name:"key",mountPath:"/gate",readOnly:true}]}],
  volumes:[{name:"out",secret:{secretName:"kind-onb-out",defaultMode:256}},{name:"key",secret:{secretName:"kind-onb-key",defaultMode:256}}]}}' | k apply -f - > /dev/null
kn "$GNS" wait --for=condition=Ready "pod/$POD" --timeout=90s > /dev/null || bad "the Gate pod did not start"
kn "$GNS" cp "$d/kindgatepay" "$POD:/tmp/kindgatepay" > /dev/null && kn "$GNS" exec "$POD" -- chmod 755 /tmp/kindgatepay || bad "copy kindgatepay into the pod"
res="$(kn "$GNS" exec "$POD" -- /tmp/kindgatepay -out /out -key /gate/gate.key -kid "$KID" -amount 10000)"; prc=$?
echo "payment: $res"
[ $prc = 0 ] && [ "$(jq -r .recovered <<< "$res" 2>/dev/null | tr A-Z a-z)" = "$ADDR" ] || bad "the payment with the new Gate's certificate, token and credential failed or was signed by another key (want $ADDR)"
echo "gate-onboarding case: $((SECONDS - t0)) s"
exit $rc
