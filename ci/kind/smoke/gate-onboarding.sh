#!/usr/bin/env bash
# Case: a whole Gate onboarded by ONE flow (V13b gate_onboarding), the lane's mock mode. With a first Gate onboarded by gate.sh (the zone's operators, bob and carol, the Gate namespace):
# The flow is driven by ci/kind/gate-flow-lib.sh, the library of the entry make kind-gate-flow (ci/kind/gate-flow.sh): the two cannot drift.
#   1. the lane enables the ceremony runner and the core's DKG settings (overlays, as dkg-flow) and takes the new Gate's client as a service client (overlay values-business-zonb.yaml)
#   2. a console-admin starts the flow gate_onboarding (slug, Gate's credential key, a CSR whose key stays here, limits, sealed delivery, await_funding)
#   3. two dev admin keys sign the DKG offline and upload their signatures; the RUNNER runs it; verify_key passes (the address re-derived, the public key checked against party A's report)
#   4. shard_propose: the flow proposes the shard record (a `shard_activation` change, use gate, bound to the DKG change); bob and carol (operators) and the lane's approver approve it; the signing zone
#      applies it at the gateway and both cosigners with NO restart and no config patch; shard_await_apply (irreversible) sees it in force and the CORE registers the shard (nothing else can: the worker has no path
#      into the registry)
#   5. register (client and wallet on the new partition), the gate setting (bob and carol approve with their passkeys, the zone applies it), idp (sealed delivery, Keycloak), cert (OpenBao)
#   6. await_funding: the new address is funded from anvil (mock USDC) and the flow waits for the balance poll to see it; finish has wallet, address, client, certificate, setting version, keyset
#   7. a Gate-style call with the NEW client's certificate and token and a credential signed with the NEW Gate key, for the NEW wallet, reaches the zone and is signed (x402 USDC payment on anvil)
#   7b. the OUT contract: the flow's output, written by the entry's writer (gate-flow-lib.sh gf_out), has the files of gate.sh's, each of the same format, and flow_id
#   8. the release values are put back (overlays removed, ceremony off); the shard lives in the core's registry and the zone's applied records: no config of the lane changed
. "$(dirname "${BASH_SOURCE[0]}")/wd-lib.sh"; set +e
rc=0; bad() { echo "FAIL: $*"; rc=1; }
RUN="$(date +%s)"; SLUG="onb$RUN"; KID0="onb-first-$RUN"; KID="onb-$RUN"
GNS=agentgate
d="$WORK/gate-onboarding-smoke"; rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
. "$QV_KIND_ROOT/ci/kind/gate-flow-lib.sh"   # the flow's driving, shared with the entry ci/kind/gate-flow.sh (make kind-gate-flow)
REL0="$(rel_revs "$NS_BIZ/qv-business" "$NS_SIGN/qv-signing-core" "$NS_B/qv-party-b" "$NS_C/qv-party-c")"
restore() { # the release values as the case found them (the revisions before gate.sh and the overlays)
  rm -f "$WORK/values-signing-dkg.yaml" "$WORK/values-business-zdkg.yaml" "$WORK/values-business-zonb.yaml"
  rel_rollback "$REL0"
}
trap 'gf_stop; wd_down; gf_pay_cleanup "$GNS"; restore; rm -rf "$d"' EXIT
t0=$SECONDS
for i in 0 1 2; do [ -s "$S/admin.seed.$i" ] || { bad "no $S/admin.seed.$i (the lane's admin seeds)"; exit 1; }; done
gf_tools "$d/bin" || { bad "build the tools"; exit 1; }

echo "-- the first Gate (gate.sh): the zone's operators and the Gate namespace"
go run ./ci/kind/tools/kindgate keygen -out "$d/key0" || { bad "keygen"; exit 1; }
ci/kind/gate.sh --pubkey "$d/key0/gate.pub" --kid "$KID0" --namespace "$GNS" --fund 1000000 --out "$d/out" || { bad "gate.sh failed"; exit 1; }

echo "-- the runner, the DKG settings and the new client as a service client (overlays)"
gf_ceremony_values > "$WORK/values-signing-dkg.yaml" || { bad "the ceremony overlay"; exit 1; }
gf_dkg_values > "$WORK/values-business-zdkg.yaml"
printf 'oidc: { serviceClients: "agentgate,agentgate-%s" }\n' "$SLUG" > "$WORK/values-business-zonb.yaml"
gf_apply_overlays || { bad "the overlays"; exit 1; }

echo "-- console login (console-admin-1)"
gf_login || { bad "could not log in as console-admin-1"; exit 1; }

echo "-- the lane applied settings outside the console (gate.sh signs them with qv-approvers): the core's record is behind the zone, and a proposal's base is the core's record, so an operator first records the setting in force through a console change"
gf_reconcile "$d/reconcile" || { bad "the reconciling gate_setting flow"; exit 1; }

echo "-- Gate's credential key, a CSR whose key stays here, a sealing key"
go run ./ci/kind/tools/kindgate keygen -out "$d/key" || { bad "keygen"; exit 1; }
openssl ecparam -name prime256v1 -genkey -noout -out "$d/gate-tls.key" 2>/dev/null && chmod 600 "$d/gate-tls.key"
openssl req -new -key "$d/gate-tls.key" -subj "/CN=gate" -out "$d/gate.csr" 2>/dev/null || { bad "openssl req"; exit 1; }
pub="$("$GFB/qv-seal" keygen -out "$d/seal.key")"
FUND=2000000
gf_params "$d/params.json" "$SLUG" "$KID" "$d/key/gate.pub" "$d/gate.csr" "$pub" "$FUND" || { bad "params"; exit 1; }

echo "-- 2. start the flow (console-admin)"
gf_start "$d/params.json" "onb-$RUN" || { bad "POST /flows"; exit 1; }
# dev and test: no step is assisted (the IdP adapter makes the client; in production idp is assisted); no step asks for a config patch any more (V14c)
jq -e '.steps | map(select(.assisted)) | length == 0' "$d/flow.json" > /dev/null || bad "the assisted steps of the flow: $(jq -c '[.steps[] | select(.assisted) | .name]' "$d/flow.json")"
jq -e '.steps | map(select(.irreversible)) | map(.name) == ["dkg_ceremony","shard_await_apply","setting_await_apply"]' "$d/flow.json" > /dev/null || bad "the irreversible steps of the flow: $(jq -c '[.steps[] | select(.irreversible) | .name]' "$d/flow.json")"
# an operator cannot start it (console-admin only): not tried here (console-operator-1 would need a second login); the console's unit test holds it

echo "-- 3. the party admins sign the DKG; the runner runs it; verify_key"
await_step "$FLOW" dkg_await_approval waiting 40 || { bad "the flow did not reach dkg_await_approval: $(gf_failed_why)"; exit 1; }
echo "DKG change $(stepres dkg_propose change_id), keyset $(stepres dkg_propose keyset_id)"
gf_dkg_sign "$FLOW" || bad "the admins' signatures"
await_step "$FLOW" shard_await_approval waiting 80 || { bad "the flow did not reach shard_await_approval: $(gf_failed_why)"; exit 1; }
jq -e '[.steps[] | select(.name=="dkg_ceremony" or .name=="verify_key") | .status] == ["done","done"]' "$d/f.json" > /dev/null || bad "the ceremony and verify_key: $(gf_failed_why)"
jq -e '.steps[] | select(.name=="dkg_ceremony") | .result | (.health != null and .health.resolved == true and .health.public_key != null)' "$d/f.json" > /dev/null || bad "the runner's result has no party A report: $(jq -c '.steps[] | select(.name=="dkg_ceremony") | .result' "$d/f.json")"
ADDR="$(stepres verify_key address)"; SCHG0="$(stepres shard_propose change_id)"; IDX="$(stepres shard_propose index)"
echo "address $ADDR, shard $IDX, shard record change $SCHG0"
jq -e '.steps[] | select(.name=="shard_propose") | .result | (.use == "gate" and (.dkg_change_id | length > 0))' "$d/f.json" > /dev/null || bad "the shard record: $(jq -c '.steps[] | select(.name=="shard_propose") | .result' "$d/f.json")"

echo "-- 4. the shard record: bob, carol and the lane's approver approve it; the zone applies it with no restart; the core registers the shard"
code="$(con -o "$d/c.json" -w '%{http_code}' -X POST "$API/flows/$FLOW/steps/validate/confirm")"; [ "$code" = 409 ] && jq -e '.error == "step_not_assisted"' "$d/c.json" > /dev/null || bad "confirm of a step that is not assisted: $code $(head -c 200 "$d/c.json")"
code="$(con -o "$d/c.json" -w '%{http_code}' -X POST "$API/flows/$FLOW/steps/shard_await_approval/confirm")"; [ "$code" = 409 ] || bad "confirm of the shard approval step: $code (want 409)"
gf_shard_approve "$FLOW" || bad "the approvals of the shard record"
pods0="$(for ns in "$NS_SIGN" "$NS_B" "$NS_C"; do kn "$ns" get pods -o json | jq -c --arg ns "$ns" '.items[] | {ns: $ns, name: .metadata.name, uid: .metadata.uid, restarts: ([.status.containerStatuses[]?.restartCount] | add // 0)}'; done | sort)"
await_step "$FLOW" setting_await_approval waiting 80 || { bad "the flow did not reach setting_await_approval after the patch: $(gf_failed_why)"; exit 1; }
jq -e '[.steps[] | select(.name=="shard_await_apply" or .name=="register") | .status] == ["done","done"]' "$d/f.json" > /dev/null || bad "shard_await_apply and register: $(gf_failed_why)"
WALLET="$(stepres register wallet_id)"; CLIENT_ID="$(stepres register client_id)"
echo "registered: wallet $WALLET, client $CLIENT_ID"
pods1="$(for ns in "$NS_SIGN" "$NS_B" "$NS_C"; do kn "$ns" get pods -o json | jq -c --arg ns "$ns" '.items[] | {ns: $ns, name: .metadata.name, uid: .metadata.uid, restarts: ([.status.containerStatuses[]?.restartCount] | add // 0)}'; done | sort)"
[ "$pods0" = "$pods1" ] && echo "the zone's pods are the same pods: no restart for the new shard" || bad "a pod of the zone changed while the shard was added"
gf_db shards | jq -e --argjson i "$IDX" --arg a "$ADDR" 'any(.[]; .idx == $i and (.address | ascii_downcase) == $a and .use == "gate")' > /dev/null || bad "the core's registry has no gate shard $IDX at $ADDR"

echo "-- 5. the gate setting: bob and carol approve with their passkeys; the zone applies it"
gf_setting_approve "$FLOW" || bad "the approvals of the gate setting"
await_step "$FLOW" await_funding waiting 120 || await_step "$FLOW" await_funding running 1 || { bad "the flow did not reach await_funding: $(gf_failed_why)"; exit 1; }
jq -e '[.steps[] | select(.name=="setting_await_apply" or .name=="idp_spec" or .name=="idp" or .name=="cert") | .status] == ["done","done","done","done"]' "$d/f.json" > /dev/null || bad "setting apply, idp, cert: $(gf_failed_why)"
jq -e '.steps[] | select(.name=="idp") | .result | (.client_id == "agentgate-'"$SLUG"'" and .roles == ["gate"] and .delivery.mode == "sealed" and (.delivery.sealed | length > 0))' "$d/f.json" > /dev/null || bad "the idp step: $(jq -c '.steps[] | select(.name=="idp") | .result | del(.delivery.sealed)' "$d/f.json")"
jq -e '.steps[] | select(.name=="cert") | .result | (.client == "'"$CLIENT_ID"'" and (.serial | length > 0))' "$d/f.json" > /dev/null || bad "the cert step: $(jq -c '.steps[] | select(.name=="cert") | .result | del(.cert_pem, .ca_chain_pem)' "$d/f.json")"

echo "-- 6. await_funding: the new address is funded from anvil; the balance poll sees it; the flow finishes"
gf_fund "$FLOW" "$FUND" "$d/usdc-mints" || bad "kindgate usdc (funding the new address)"
gf_drive "$FLOW" "$FUND" "$d/usdc-mints" || { bad "the flow is $(jq -r .status "$d/f.json"): $(gf_failed_why)"; exit 1; }
jq -e --arg w "$WALLET" --arg a "$ADDR" --arg c "$CLIENT_ID" '.steps[-1].result | (.wallet_id == $w and .address == $a and .client_id == $c and (.certificate.serial | length > 0) and .gate_setting_version >= 2 and .keyset.keyset_id != null and .funding.balance != null)' "$d/f.json" > /dev/null \
  || bad "finish: $(jq -c '.steps[-1].result' "$d/f.json")"
echo "finish: $(jq -c '.steps[-1].result | del(.certificate)' "$d/f.json")"
gf_collect "$FLOW" "$d/seal.key" "$d/res" || bad "the flow's certificate and client secret"
grep -qF "$(tr -d '\n' < "$d/res/client_secret")" "$d/f.json" && bad "the client secret is in the flow's record"
grep -q "PRIVATE KEY" "$d/f.json" && bad "private key material in the flow's record"
kn "$NS_BIZ" logs deploy/qv-business-worker --since=60m > "$d/worker.log" 2>&1
grep -qF "$(tr -d '\n' < "$d/res/client_secret")" "$d/worker.log" && bad "the client secret is in the worker's log"
grep -q "PRIVATE KEY" "$d/worker.log" && bad "private key material in the worker's log"

echo "-- the books follow the chain: the human's funding of the new address is booked as the operator's seed (the flow does not book: B6's open question on how a funded address enters the books)"
gf_book "$d/usdc-mints" || bad "booking the funding"

echo "-- the OUT contract: the flow's output (gf_out, as make kind-gate-flow writes it) has gate.sh's files, each of the same format, and flow_id"
gf_out "$d/out2" "$d/res" "$d/gate-tls.key" || bad "gf_out"
gf_contract "$d/out" "$d/out2" && echo "OUT contract: the same $(ls "$d/out" | wc -l | tr -d ' ') files as gate.sh's, each of the same format, plus flow_id" || bad "the OUT contract (above)"
[ "$(cat "$d/out2/flow_id")" = "$FLOW" ] && [ "$(cat "$d/out2/client_id")" = "agentgate-$SLUG" ] && [ "$(cat "$d/out2/wallet_id")" = "$WALLET" ] || bad "OUT's flow_id, client_id or wallet_id is not the flow's"

echo "-- 7. a Gate-style call with the new client's certificate, token and credential reaches the zone and is signed"
res="$(gf_pay "$d/out2" "$d/key/gate.key" "$KID" "$GNS")"; prc=$?
echo "payment: $res"
[ $prc = 0 ] && [ "$(jq -r .recovered <<< "$res" 2>/dev/null | tr A-Z a-z)" = "$ADDR" ] || bad "the payment with the new Gate's certificate, token and credential failed or was signed by another key (want $ADDR)"
echo "gate-onboarding case: $((SECONDS - t0)) s"
exit $rc
