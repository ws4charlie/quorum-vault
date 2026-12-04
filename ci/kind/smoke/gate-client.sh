#!/usr/bin/env bash
# Case: the IdP adapter and secret delivery (V11), against the lane's real Keycloak. The dev/test flow kind gate_client (the step V13's onboarding flow reuses):
#   1. a console-operator starts gate_client for slug `kindflow` with delivery k8s_secret; the worker makes the Keycloak client agentgate-kindflow (client credentials only,
#      the one realm role gate) with ITS OWN credential (the service-account client qv-idp-admin, not the realm admin) and writes the one Secret
#      qv-gate-delivery/gate-credentials with the worker's service account (a narrow Role)
#   2. the flow record, step result and console response hold client_id, mode, delivered and its time, and NOT the secret
#   3. a client-credentials token with that secret carries roles ["gate"] only, the audience qv-core, azp agentgate-kindflow; the core (with the client in
#      oidc.serviceClients) takes it on /v2/gate/signatures (it gets as far as asking for Gate's client certificate), and refuses a token of a client it does not list
#   4. the same flow again (new Idempotency-Key) changes nothing: the same client, the same secret; a second slug into the same Secret is refused (one Secret per Gate)
#   5. sealed delivery: Gate's public key goes in, the flow holds only ciphertext, qv-seal opens it to the client's real secret, another key does not
#   6. the worker's Role: it can read and update only that one Secret (pre-created by the chart), can CREATE nothing (no token-Secret minting), and nothing else in the namespace (kubectl auth can-i)
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"; set +e
cd "$QV_KIND_ROOT"
rc=0; bad() { echo "FAIL: $*"; rc=1; }
S="$WORK/secrets"; d="$WORK/gate-client-smoke"; rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
chart=deploy/helm/qv-business   # its values: lib.sh biz_values (values-kind.yaml and the lane's overlays)
GNS=qv-gate-delivery SECRET=gate-credentials SLUG=kindflow SLUG2=kindflow2 SLUG3=kindflow3
PFS=()
REL0="$(rel_revs "$NS_BIZ/qv-business")"   # the release as the case found it: rolled back to at the end
trap 'for p in "${PFS[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null; done; rm -f "$WORK/values-business-zgate-client.yaml"; rel_rollback "$REL0"; rm -rf "$d"' EXIT
t0=$SECONDS

echo "-- the core takes the new client as a service client (chart overlay), then console login (console-operator-1)"
printf 'oidc: { serviceClients: "agentgate,agentgate-%s" }\n' "$SLUG" > "$WORK/values-business-zgate-client.yaml"
hm upgrade --install qv-business $chart -n "$NS_BIZ" $(biz_values) $(trust_args "$NS_BIZ") --wait --timeout 6m > /dev/null || { bad "helm upgrade"; exit 1; }
for x in core worker; do kn "$NS_BIZ" rollout status deploy/qv-business-$x --timeout=180s > /dev/null; done
CR=http://localhost:5173/callback CORG=tenant-kind-smoke ISS=https://keycloak.localhost:8443/realms/quorumvault OUT="$d/console"
ci/kind/console.sh --redirects "$CR" --org "$CORG" --out "$OUT" > "$d/console.log" 2>&1 || { cat "$d/console.log"; bad "console.sh failed"; exit 1; }
pf_start "$NS_BIZ" svc/keycloak 8443; PFS+=("$PF_PID"); P_KC="$PF_PORT"
pf_start "$NS_BIZ" svc/qv-business-core 8443; PFS+=("$PF_PID"); P_CORE="$PF_PORT"
R1="$CR"; . "$(dirname "${BASH_SOURCE[0]}")/console-lib.sh"
pwfile console-operator-1
login console-operator-1 "$R1" && [ "$(exchange "$VERIFIER")" = 200 ] || { bad "could not log in as console-operator-1"; exit 1; }
jq -r '"Authorization: Bearer " + .access_token' "$d/tok.json" > "$d/auth.h"
con() { curl -sS --cacert "$S/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -H @"$d/auth.h" "$@"; }
API=https://qv-core.qv.svc:8443/console/v1
kcurl() { curl -sS --cacert "$S/ca-business.crt" --connect-to "keycloak.localhost:8443:127.0.0.1:$P_KC" "$@"; }

flow() { # SLUG BODY-JSON KEY -> $d/flow-<key>.json ; waits for succeeded|failed
  local code id st
  code="$(con -o "$d/flow-$3.json" -w '%{http_code}' -H "Idempotency-Key: gate-client-$3-$(date +%s)-$$" -H 'Content-Type: application/json' -d "{\"kind\":\"gate_client\",\"params\":$2}" "$API/flows")"
  [ "$code" = 201 ] || { bad "POST /flows ($3): $code $(head -c 400 "$d/flow-$3.json")"; return 1; }
  id="$(jq -r .id "$d/flow-$3.json")"
  for _ in $(seq 1 60); do
    con -o "$d/flow-$3.json" "$API/flows/$id"; st="$(jq -r .status "$d/flow-$3.json")"
    [ "$st" = succeeded ] || [ "$st" = failed ] && break
    sleep 3
  done
  return 0
}
secret_field() { kn "$GNS" get secret "$SECRET" -o jsonpath="{.data.$1}" 2>/dev/null | base64 -d; }
token_of() { kcurl "https://keycloak.localhost:8443/realms/quorumvault/protocol/openid-connect/token" --data-urlencode grant_type=client_credentials --data-urlencode "client_id=$1" --data-urlencode "client_secret@$2" | jq -r '.access_token // empty'; }

echo "-- 1. flow gate_client, k8s_secret delivery"
flow "$SLUG" "{\"slug\":\"$SLUG\",\"delivery\":{\"mode\":\"k8s_secret\"}}" a
[ "$(jq -r .status "$d/flow-a.json")" = succeeded ] || { bad "the flow is $(jq -r .status "$d/flow-a.json"): $(jq -c '.steps[] | {name,status,error_code,error_msg}' "$d/flow-a.json")"; exit 1; }
CID="$(secret_field client_id)"; ( umask 077; secret_field client_secret > "$d/secret" )
[ "$CID" = "agentgate-$SLUG" ] && [ -s "$d/secret" ] || { bad "the Secret $GNS/$SECRET holds client_id=$CID"; exit 1; }

echo "-- 2. the record has no secret"
jq -e --arg c "agentgate-$SLUG" '.steps[0].result | .client_id == $c and .roles == ["gate"] and .delivery.mode == "k8s_secret" and .delivery.delivered == true and (.delivery.at | length > 0) and (.delivery | has("sealed") | not)' "$d/flow-a.json" > /dev/null || bad "the step result: $(jq -c '.steps[0].result' "$d/flow-a.json")"
grep -qF "$(cat "$d/secret")" "$d/flow-a.json" && bad "the console's answer holds the client secret"
for p in qv-business-worker qv-business-core; do
  kn "$NS_BIZ" logs deploy/$p --since=30m 2>/dev/null | grep -qF "$(cat "$d/secret")" && bad "the $p log holds the client secret"
done

echo "-- 3. the token: only gate, the audience, a service client; the core takes it"
tok="$(token_of "agentgate-$SLUG" "$d/secret")"
[ -n "$tok" ] || { bad "no token for agentgate-$SLUG"; exit 1; }
printf '%s' "$tok" | claims > "$d/tok-claims.json"
jq -e --arg c "agentgate-$SLUG" '.roles == ["gate"] and ((.aud | if type=="string" then [.] else . end) | index("qv-core") != null) and .azp == $c and (has("realm_access") | not) and (has("resource_access") | not)' "$d/tok-claims.json" > /dev/null || bad "token claims: $(jq -c '{aud,azp,roles,realm_access,resource_access}' "$d/tok-claims.json")"
gs() { curl -sS --cacert "$S/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -o "$d/gs.out" -w '%{http_code}' -H "Authorization: Bearer $1" -H 'Content-Type: application/json' -d '{}' https://qv-core.qv.svc:8443/v2/gate/signatures; }
st_new="$(gs "$tok")"
# a token of a client the core does not list (the adapter's own client) is not a service token: 401
( umask 077; kn "$NS_BIZ" get secret qv-idp-admin -o jsonpath='{.data.client_secret}' | base64 -d > "$d/adm-secret" )
st_other="$(gs "$(token_of qv-idp-admin "$d/adm-secret")")"
echo "signing API without a client certificate: new client's token -> $st_new, unlisted client's token -> $st_other ($(head -c 120 "$d/gs.out"))"
[ "$st_new" != 401 ] && [ "$st_other" = 401 ] || bad "the core does not tell the Gate client's token (HTTP $st_new) from an unlisted client's ($st_other)"

echo "-- 4. again: the same client and secret; another slug into the same Secret is refused"
flow "$SLUG" "{\"slug\":\"$SLUG\",\"delivery\":{\"mode\":\"k8s_secret\"}}" b
[ "$(jq -r .status "$d/flow-b.json")" = succeeded ] || bad "the second flow: $(jq -c '.steps[] | {status,error_code,error_msg}' "$d/flow-b.json")"
[ "$(secret_field client_secret)" = "$(cat "$d/secret")" ] || bad "the second run changed the client secret"
flow "$SLUG2" "{\"slug\":\"$SLUG2\",\"delivery\":{\"mode\":\"k8s_secret\"}}" c
jq -e '.status == "failed" and .steps[0].error_code == "idp_refused"' "$d/flow-c.json" > /dev/null || bad "a second Gate into the same Secret: $(jq -c '{status, steps: [.steps[] | {error_code,error_msg}]}' "$d/flow-c.json")"
[ "$(secret_field client_id)" = "agentgate-$SLUG" ] || bad "the Secret was overwritten by another client"

echo "-- 5. sealed delivery"
go build -o "$d/qv-seal" ./cmd/qv-seal || { bad "build qv-seal"; exit 1; }
pub="$("$d/qv-seal" keygen -out "$d/seal.key")"; "$d/qv-seal" keygen -out "$d/other.key" > /dev/null
flow "$SLUG3" "{\"slug\":\"$SLUG3\",\"delivery\":{\"mode\":\"sealed\",\"sealed_public_key\":\"$pub\"}}" d
[ "$(jq -r .status "$d/flow-d.json")" = succeeded ] || { bad "the sealed flow: $(jq -c '.steps[] | {status,error_code,error_msg}' "$d/flow-d.json")"; }
jq -r '.steps[0].result.delivery.sealed' "$d/flow-d.json" > "$d/blob"
if "$d/qv-seal" open -key "$d/seal.key" -in "$d/blob" -out "$d/sealed-secret" 2> "$d/open.err"; then
  grep -q "agentgate-$SLUG3" "$d/open.err" || bad "the sealed blob is for another client: $(cat "$d/open.err")"
  ( umask 077; tr -d '\n' < "$d/sealed-secret" > "$d/sealed-secret.trim" )   # qv-seal writes the secret and a newline
  tok2="$(token_of "agentgate-$SLUG3" "$d/sealed-secret.trim")"; [ -n "$tok2" ] || bad "the sealed secret does not give a token"
  grep -qF "$(cat "$d/sealed-secret.trim")" "$d/flow-d.json" && bad "the plaintext secret is in the sealed flow's record"
else bad "qv-seal could not open the blob"; fi
"$d/qv-seal" open -key "$d/other.key" -in "$d/blob" -out "$d/x" 2>/dev/null && bad "another key opened the blob"

echo "-- 6. the worker's Role"
SA="system:serviceaccount:$NS_BIZ:qv-business-worker"
can() { kn "$GNS" auth can-i "$@" --as "$SA" 2>/dev/null; }
[ "$(can get "secret/$SECRET")" = yes ] && [ "$(can update "secret/$SECRET")" = yes ] && [ "$(can create secrets)" = no ] || bad "the worker cannot do what the delivery needs, or can create Secrets"
for x in "create secrets" "create secret/$SECRET" "get secret/other" "update secret/other" "delete secret/$SECRET" "list secrets" "get configmaps" "create pods"; do
  # shellcheck disable=SC2086
  [ "$(can $x)" = no ] || bad "the worker's Role allows: $x"
done
[ "$(kn "$NS_BIZ" auth can-i get secrets --as "$SA" 2>/dev/null)" = no ] || bad "the worker can read Secrets of its own namespace"
echo "gate-client case: $((SECONDS - t0)) s"
exit $rc
