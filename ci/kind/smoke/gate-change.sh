#!/usr/bin/env bash
# Case: a Gate setting changed from the console, end to end (V9). With a Gate onboarded by gate.sh (which gives the zone its operators, among them two passkey
# operators who approve as the dev realm's users bob and carol, and the zone's change_org):
#   1. GET /console/v1/gate-settings/draft gives the setting in force as a document; a console-admin edits one limit and starts a flow of kind gate_setting
#   2. the flow proposes the change and waits for the operators; bob and carol approve it with their passkeys (software authenticators, SIMULATED) through the core's
#      approval route, as the approval page does
#   3. the gateway pulls the approved change, verifies it, applies it and hands it to the cosigners through the apply topic; each cosigner verifies it on its own;
#      the flow succeeds only when the gateway and both cosigners report the new version, and the console shows it in force and consistent
#   4. the change's detail shows the diff against the setting that was in force
. "$(dirname "${BASH_SOURCE[0]}")/wd-lib.sh"; set +e
rc=0; bad() { echo "FAIL: $*"; rc=1; }
GNS=agentgate
d="$WORK/gate-change-smoke"; rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
PFS=()
trap 'for p in "${PFS[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null; done; wd_down; rm -rf "$d"' EXIT
t0=$SECONDS
go run ./ci/kind/tools/kindgate keygen -out "$d/key" || { bad "keygen"; exit 1; }
KID="kind-change-$(date +%s)"
echo "-- onboard Gate (the zone's operators and change_org come with it)"
ci/kind/gate.sh --pubkey "$d/key/gate.pub" --kid "$KID" --namespace "$GNS" --fund 1000000 --out "$d/out" || { bad "gate.sh failed"; exit 1; }
WALLET="$(cat "$d/out/wallet_id")"

echo "-- console login (console-admin-1)"
CR=http://localhost:5173/callback CORG=tenant-kind-smoke ISS=https://keycloak.localhost:8443/realms/quorumvault OUT="$d/console"
ci/kind/console.sh --redirects "$CR" --org "$CORG" --out "$OUT" > "$d/console.log" 2>&1 || { cat "$d/console.log"; bad "console.sh failed"; exit 1; }
pf_start "$NS_BIZ" svc/keycloak 8443; PFS+=("$PF_PID"); P_KC="$PF_PORT"
pf_start "$NS_BIZ" svc/qv-business-core 8443; PFS+=("$PF_PID"); P_CORE="$PF_PORT"
R1="$CR"; . "$(dirname "${BASH_SOURCE[0]}")/console-lib.sh"
pwfile console-admin-1
login console-admin-1 "$R1" && [ "$(exchange "$VERIFIER")" = 200 ] || { bad "could not log in as console-admin-1 (form $AUTH_STATUS, login $LOGIN_STATUS)"; exit 1; }
jq -r '"Authorization: Bearer " + .access_token' "$d/tok.json" > "$d/auth.h"
con() { curl -sS --cacert "$S/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -H @"$d/auth.h" "$@"; }
API=https://qv-core.qv.svc:8443/console/v1
kw() { go run ./ci/kind/tools/kindwd -core "127.0.0.1:$P_CORE" -kc "127.0.0.1:$P_KC" -ca "$S/ca-business.crt" -secrets "$S" -rpc http://127.0.0.1:1 -btc http://127.0.0.1:1 "$@"; }

echo "-- the draft, edited"
# gate.sh has just applied a setting to the zone (version A, its $WORK/gate/applied.json) and the checkers report it on their own clock (every 15 s). consistent=true
# is not enough: right after the apply all three may still agree on the OLD version, and a draft built on it proposes version A, which the zone refuses as stale
# (H-gate-change-race). So the case waits until the console's draft is consistent AND at version A or later.
A="$(jq -r '.version // empty' "$WORK/gate/applied.json" 2>/dev/null)"
[[ "$A" =~ ^[0-9]+$ ]] || { bad "gate.sh left no applied version in $WORK/gate/applied.json (got '${A:-nothing}'): cannot tell which version to wait for"; exit 1; }
for _ in $(seq 1 40); do
  [ "$(con -o "$d/draft.json" -w '%{http_code}' "$API/gate-settings/draft")" = 200 ] && jq -e --argjson a "$A" '.consistent == true and .version >= $a' "$d/draft.json" > /dev/null && break
  sleep 3
done
jq -e --argjson a "$A" '.consistent == true and .version >= $a' "$d/draft.json" > /dev/null || bad "the zone's checkers did not all report version $A (applied by gate.sh): $(head -c 400 "$d/draft.json")"
V="$(jq -r .version "$d/draft.json")"; NEXT="$(jq -r .next_version "$d/draft.json")"
[ "$V" -ge 1 ] && [ "$NEXT" = "$((V + 1))" ] || bad "draft versions: $(jq -c '{version,next_version}' "$d/draft.json")"
OLD="$(jq -r --arg w "$WALLET" '.setting.wallets[] | select(.wallet_id==$w) | .limits | to_entries[0] | .value.per_payment' "$d/draft.json")"
NEW="$((OLD + 1))"
jq -c --arg w "$WALLET" --arg n "$NEW" '{setting: (.setting | .wallets |= map(if .wallet_id == $w then .limits |= with_entries(.value.per_payment = $n) else . end))}' "$d/draft.json" > "$d/params.json"
echo "per_payment of $WALLET: $OLD -> $NEW (version $V -> $NEXT)"
code="$(con -o "$d/flow.json" -w '%{http_code}' -H "Idempotency-Key: gate-change-$(date +%s)-$$" -H 'Content-Type: application/json' \
  -d "$(jq -c '{kind:"gate_setting", params: .}' "$d/params.json")" "$API/flows")"
[ "$code" = 201 ] || { bad "POST /flows: $code $(head -c 600 "$d/flow.json")"; exit 1; }
FLOW="$(jq -r .id "$d/flow.json")"

echo "-- the flow proposes and waits for the operators"
CHG=""
for _ in $(seq 1 40); do
  con -o "$d/f.json" "$API/flows/$FLOW"
  if jq -e '.steps[0].status=="done" and .steps[1].status=="waiting"' "$d/f.json" > /dev/null; then CHG="$(jq -r '.steps[0].result.change_id' "$d/f.json")"; break; fi
  sleep 3
done
[ -n "$CHG" ] && [ "$CHG" != null ] || { bad "the flow did not reach await_approval: $(jq -c . "$d/f.json")"; exit 1; }
echo "change $CHG (version $(jq -r '.steps[0].result.version' "$d/f.json"))"
[ "$(jq -r '.steps[0].result.version' "$d/f.json")" = "$NEXT" ] || bad "the change carries version $(jq -r '.steps[0].result.version' "$d/f.json"), want $NEXT"

echo "-- the change's detail shows what it changes, before anyone approves"
con -o "$d/a.json" "$API/approvals/gate_setting/$CHG"
# The diff is made against the core's record of the last applied change, confirmed by the gateway. On a lane where a console change was applied before and gate.sh
# then applied another outside the console (this case run again), the base is unconfirmed: the draft says base_confirmed=false and the item carries no diff, by design
# (console/approvals.go gateDiff). The first run in a lane, as in the CI order, has a confirmed base and must show the diff.
if jq -e '.base_confirmed == true' "$d/draft.json" > /dev/null; then
  jq -e --arg w "$WALLET" '.kind=="gate_setting" and .status=="pending" and .approvals_required==2 and (.diff.changed_wallets | any(.wallet_id == $w and (.limits | length) == 1))' "$d/a.json" > /dev/null \
    && echo "diff: $(jq -c .diff "$d/a.json")" || bad "the approval item: $(head -c 2000 "$d/a.json")"
else
  jq -e '.kind=="gate_setting" and .status=="pending" and .approvals_required==2 and .diff == null' "$d/a.json" > /dev/null \
    && echo "no diff: the base is unconfirmed ($(jq -r .base_note "$d/draft.json"))" || bad "the approval item (base unconfirmed, so no diff): $(head -c 2000 "$d/a.json")"
fi
echo "-- the operators approve with their passkeys"
kw approve-change -id "$CHG" -user bob -passkey "$S/op-bob.passkey" || bad "bob's approval"
con -o "$d/f.json" "$API/flows/$FLOW"; jq -e '.steps[1].status=="waiting"' "$d/f.json" > /dev/null || bad "the flow went on after one approval of two"
kw approve-change -id "$CHG" -user carol -passkey "$S/op-carol.passkey" || bad "carol's approval"

echo "-- the zone applies it: the flow succeeds when the gateway and both cosigners report the version"
ok=""
for _ in $(seq 1 60); do
  con -o "$d/f.json" "$API/flows/$FLOW"
  st="$(jq -r .status "$d/f.json")"
  if [ "$st" = succeeded ]; then ok=1; break; fi
  if [ "$st" = failed ]; then break; fi
  sleep 3
done
[ -n "$ok" ] || { bad "the flow is $(jq -r .status "$d/f.json"): $(jq -c '.steps[] | {name,status,error_code,error_msg}' "$d/f.json")"; }
for _ in $(seq 1 20); do
  con -o "$d/gs.json" "$API/gate-settings"
  jq -e --argjson v "$NEXT" '.version == $v and .consistent == true' "$d/gs.json" > /dev/null && break
  sleep 3
done
jq -e --argjson v "$NEXT" --arg w "$WALLET" --arg n "$NEW" '.version == $v and .consistent == true and (.checkers | length == 3) and all(.checkers[]; .up and .gate_setting_version == $v)' "$d/gs.json" > /dev/null \
  && echo "console: version $NEXT in force, consistent: $(jq -c '[.checkers[] | {name,gate_setting_version}]' "$d/gs.json")" || bad "the console does not show version $NEXT in force everywhere: $(head -c 600 "$d/gs.json")"
con -o "$d/w.json" "$API/gate-settings/$WALLET"
jq -e --arg n "$NEW" '[.limits[]? | .per_payment.amount] | any(. == $n)' "$d/w.json" > /dev/null && echo "the new limit is in force" || bad "the new limit $NEW is not in force: $(head -c 500 "$d/w.json")"

echo "-- after the approvals the change is approved (the zone has applied it, so it differs from nothing in force any more)"
con -o "$d/a2.json" "$API/approvals/gate_setting/$CHG"
jq -e '.status=="approved" and .approvals_required==2 and (.approvals|length)==2 and (.approvals | all(.scheme=="webauthn"))' "$d/a2.json" > /dev/null || bad "the approval item after approval: $(head -c 1200 "$d/a2.json")"
echo "gate-change case: $((SECONDS - t0)) s"
exit $rc
