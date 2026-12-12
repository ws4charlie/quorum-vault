#!/usr/bin/env bash
# Case: a hot shard for WITHDRAWALS added by ONE flow (V14c `hot_shard`), the lane's mock mode, no restart of anything and no config patch. With a Gate onboarded by gate.sh (the zone's operators, bob and carol):
#   1. the lane enables the ceremony runner and the core's DKG settings (overlays, as dkg-flow)
#   2. a console-admin starts the flow hot_shard (chain, use withdrawals, scheme, label, await_funding in ETH); no step of it is assisted
#   3. two dev admin keys sign the DKG offline and upload their signatures; the RUNNER runs it; verify_key re-derives the address and checks party A's report
#   4. shard_propose makes the shard record (a `shard_activation` change bound to the DKG change); bob and carol (operators) and the lane's approver approve it; the zone applies it at the gateway and both cosigners;
#      shard_await_apply (irreversible) sees it in force; the CORE registers the shard; no pod of the zone restarted
#   5. await_funding: the new address is funded from anvil and in the books (kindcfg fundshard); the flow finishes with the index, address, keyset and partitions
#   6. a customer's real withdrawal through the core is pinned to the NEW shard (the richest of the core's own), signed by the parties under the new keyset, and paid on the chain from the new address
#   7. the releases are rolled back to the revisions the case found
. "$(dirname "${BASH_SOURCE[0]}")/wd-lib.sh"; set +e
rc=0; bad() { echo "FAIL: $*"; rc=1; }
chart=deploy/helm/qv-business; sigchart=deploy/helm/qv-signing-core
RUN="$(date +%s)"; GNS=agentgate
d="$WORK/hot-shard-smoke"; rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
PFS=()
# gate.sh and the overlays change the releases: they are put back to the revisions the case found
REL0="$(rel_revs "$NS_BIZ/qv-business" "$NS_SIGN/qv-signing-core" "$NS_B/qv-party-b" "$NS_C/qv-party-c")"
CUSTODY_CHANGED=""; FAM=evm
trap 'for p in "${PFS[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null; done; wd_down; [ -z "$CUSTODY_CHANGED" ] || use_custody "$FAM" > /dev/null 2>&1; wd_down; rm -f "$WORK/values-signing-dkg.yaml" "$WORK/values-business-zdkg.yaml"; rm -rf "$d"; rel_rollback "$REL0"' EXIT
t0=$SECONDS
for i in 0 1 2; do [ -s "$S/admin.seed.$i" ] || { bad "no $S/admin.seed.$i (the lane's admin seeds)"; exit 1; }; done
KEYS=(); while read -r k; do KEYS+=("$k"); done < <(go run ./ci/kind/tools/kindctl adminkey -seed "$S/admin.seed")
( cd mpc-party && go build -o "$d/qpa" ./cmd/qv-party-admin ) || { bad "build qv-party-admin"; exit 1; }
go build -o "$d/kindzone" ./ci/kind/tools/kindzone || { bad "build kindzone"; exit 1; }

echo "-- onboard Gate (the zone's operators and the signer template come with it)"
go run ./ci/kind/tools/kindgate keygen -out "$d/key" || { bad "keygen"; exit 1; }
ci/kind/gate.sh --pubkey "$d/key/gate.pub" --kid "hot-shard-$RUN" --namespace "$GNS" --fund 1000000 --out "$d/out" || { bad "gate.sh failed"; exit 1; }
kn "$NS_BIZ" rollout restart deploy/qv-business-core deploy/qv-business-worker deploy/qv-business-relay > /dev/null
for x in core worker relay; do kn "$NS_BIZ" rollout status "deploy/qv-business-$x" --timeout=180s > /dev/null || { bad "qv-business-$x did not come back"; exit 1; }; done
kn "$NS_BIZ" get secret qv-custody-config -o jsonpath='{.data.config\.json}' | base64 -d > "$d/custody.json"
FAM="$(jq -r '.chain.family // "evm"' "$d/custody.json")"
if [ "$FAM" != evm ]; then use_custody evm || { bad "use_custody evm"; exit 1; }; CUSTODY_CHANGED=1; kn "$NS_BIZ" get secret qv-custody-config -o jsonpath='{.data.config\.json}' | base64 -d > "$d/custody.json"; fi
CHAIN="$(jq -r '.chain.name // empty' "$d/custody.json")"; [ -n "$CHAIN" ] || { bad "no chain name in the custody config"; exit 1; }

echo "-- the runner and the DKG settings (overlays)"
pin() { kn "$1" get secret "$2" -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -hex | awk '{print $NF}'; }
PA="$(pin "$NS_SIGN" qv-signing-mpc-party-a-tls)"; PB="$(pin "$NS_B" qv-signing-mpc-party-b-tls)"; PC="$(pin "$NS_C" qv-signing-mpc-party-c-tls)"
{ echo "ceremony:"; echo "  enabled: true"; echo "  adminThreshold: 2"; echo "  pollSeconds: 3"; echo "  adminKeys:"; for k in "${KEYS[@]}"; do echo "    - \"$k\""; done
  echo "  parties:"; echo "    - \"A=qv-party-a-caller.$NS_SIGN.svc:7001@$PA\""; echo "    - \"B=qv-party-b-caller.$NS_B.svc:7001@$PB\""; echo "    - \"C=qv-party-c-caller.$NS_C.svc:7001@$PC\""; } > "$WORK/values-signing-dkg.yaml"
{ echo "dkg:"; echo "  threshold: 2"; echo "  adminKeys:"; for k in "${KEYS[@]}"; do echo "    - \"$k\""; done; } > "$WORK/values-business-zdkg.yaml"
hm upgrade --install qv-business $chart -n "$NS_BIZ" $(biz_values) $(trust_args "$NS_BIZ") --wait --timeout 6m > /dev/null || { bad "helm upgrade qv-business"; exit 1; }
hm upgrade qv-signing-core $sigchart -n "$NS_SIGN" --reuse-values -f "$WORK/values-signing-dkg.yaml" --wait --timeout 6m > "$d/signing.log" 2>&1 || { cat "$d/signing.log"; bad "helm upgrade qv-signing-core"; exit 1; }
for x in core worker; do kn "$NS_BIZ" rollout status deploy/qv-business-$x --timeout=180s > /dev/null; done
kn "$NS_SIGN" rollout status deploy/qv-signing-core-ceremony --timeout=180s > /dev/null || { bad "the ceremony runner did not start"; exit 1; }
wd_up   # the forwards to the core, Keycloak, anvil and bitcoind (wd-lib.sh)

pods() { for ns in "$NS_SIGN" "$NS_B" "$NS_C"; do kn "$ns" get pods -o json | jq -c --arg ns "$ns" '.items[] | {ns: $ns, name: .metadata.name, uid: .metadata.uid, restarts: ([.status.containerStatuses[]?.restartCount] | add // 0)}'; done | sort; }
pods > "$d/pods.before"; [ -s "$d/pods.before" ] || { bad "no pods listed"; exit 1; }

echo "-- console login (console-admin-1)"
CR=http://localhost:5173/callback CORG=tenant-kind-smoke ISS=https://keycloak.localhost:8443/realms/quorumvault OUT="$d/console"
ci/kind/console.sh --redirects "$CR" --org "$CORG" --out "$OUT" > "$d/console.log" 2>&1 || { cat "$d/console.log"; bad "console.sh failed"; exit 1; }
R1="$CR"; . "$(dirname "${BASH_SOURCE[0]}")/console-lib.sh"
API=https://qv-core.qv.svc:8443/console/v1
adminlogin() { pwfile console-admin-1; login console-admin-1 "$R1" && [ "$(exchange "$VERIFIER")" = 200 ] || return 1; jq -r '"Authorization: Bearer " + .access_token' "$d/tok.json" > "$d/auth.h"; }
adminlogin || { bad "could not log in as console-admin-1 (form $AUTH_STATUS, login $LOGIN_STATUS)"; exit 1; }
con() { curl -sS --cacert "$S/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -H @"$d/auth.h" "$@"; }
kw() { go run ./ci/kind/tools/kindwd -core "127.0.0.1:$P_CORE" -kc "127.0.0.1:$P_KC" -ca "$S/ca-business.crt" -secrets "$S" -rpc http://127.0.0.1:1 -btc http://127.0.0.1:1 "$@"; }
v2() { local o; o="$(kw v2 -user ops -method "$1" -path "$2" ${3:+-data "$3"} 2> "$d/v2.err")" || { cat "$d/v2.err" >&2; echo 000; return; }; printf '%s' "$o" | sed '1d' > "$d/v2.body"; printf '%s' "$o" | head -n1; }
getflow() { adminlogin; con -o "$d/f.json" "$API/flows/$FLOW"; }
stepst() { jq -r --arg n "$1" '.steps[] | select(.name==$n) | .status' "$d/f.json"; }
await_step() { local i; for i in $(seq 1 "${3:-60}"); do getflow; [ "$(stepst "$1")" = "$2" ] && return 0; [ "$(jq -r .status "$d/f.json")" = failed ] && return 1; sleep 3; done; return 1; }
failed_why() { kn "$NS_BIZ" logs deploy/qv-business-worker --since=30m 2>&1 | grep -E 'flow step failed|ALERT' | tail -3 | cut -c1-500; jq -c '{status, steps: [.steps[] | select(.status != "pending" and .status != "done") | {name,status,error_code,error_msg}]}' "$d/f.json"; }
g() { kn "$NS_BIZ" get secret qv-core-tls -o jsonpath="{.data.$1}" | base64 -d; }
g 'tls\.crt' > "$d/c.crt"; g 'tls\.key' > "$d/c.key"; g 'ca\.crt' > "$d/ca.crt"; chmod 600 "$d/c.key"
db() { local sub="$1" pid port rc; shift; pf_start "$NS_BIZ" svc/qv-business-db-rw 5432; pid="$PF_PID"; port="$PF_PORT"
  "$d/kindzone" "$sub" "$@" -dsn "postgres://qv_core@127.0.0.1:$port/quorumvault?sslmode=verify-ca&sslrootcert=$d/ca.crt&sslcert=$d/c.crt&sslkey=$d/c.key"; rc=$?; kill "$pid" 2> /dev/null; return $rc; }
db_with() { local pid port rc; pf_start "$NS_BIZ" svc/qv-business-db-rw 5432; pid="$PF_PID"; port="$PF_PORT"
  DSN="postgres://qv_core@127.0.0.1:$port/quorumvault?sslmode=verify-ca&sslrootcert=$d/ca.crt&sslcert=$d/c.crt&sslkey=$d/c.key" "$@"; rc=$?; kill "$pid" 2> /dev/null; return $rc; }
NREG0="$(db shards | jq length)"; NSTATIC="$(jq '.chain.hot_shards | length' "$d/custody.json")"
echo "the core has $NSTATIC configured and $NREG0 registered shards"

echo "-- 2. start the flow (console-admin)"
FUNDMIN=1000000000000000000
PARAMS="$(jq -nc --arg c "$CHAIN" --arg l "hot-shard-$RUN" --arg min "$FUNDMIN" '{chain:$c, use:"withdrawals", scheme:"ecdsa-2of3", label:$l, await_funding:{asset:"ETH", min:$min}}')"
code="$(con -o "$d/flow.json" -w '%{http_code}' -H "Idempotency-Key: hot-shard-$RUN" -H 'Content-Type: application/json' -d "{\"kind\":\"hot_shard\",\"params\":$PARAMS}" "$API/flows")"
[ "$code" = 201 ] || { bad "POST /flows: $code $(head -c 600 "$d/flow.json")"; exit 1; }
FLOW="$(jq -r .id "$d/flow.json")"
jq -e '.steps | map(select(.assisted)) | length == 0' "$d/flow.json" > /dev/null || bad "a step of the flow is assisted: $(jq -c '[.steps[] | select(.assisted) | .name]' "$d/flow.json")"
jq -e '.steps | map(select(.irreversible)) | map(.name) == ["dkg_ceremony","shard_await_apply"]' "$d/flow.json" > /dev/null || bad "the irreversible steps of the flow: $(jq -c '[.steps[] | select(.irreversible) | .name]' "$d/flow.json")"
code="$(con -o "$d/c.json" -w '%{http_code}' -H "Idempotency-Key: hot-shard-2-$RUN" -H 'Content-Type: application/json' -d "{\"kind\":\"hot_shard\",\"params\":$PARAMS}" "$API/flows")"
[ "$code" = 201 ] && { OTHER="$(jq -r .id "$d/c.json")"; sleep 6; con -o "$d/c2.json" "$API/flows/$OTHER"; jq -e '.status == "failed" and (.steps[0].error_code == "shard_flow_in_progress")' "$d/c2.json" > /dev/null && echo "a second shard flow is refused while the first is unfinished" || bad "a second hot_shard flow was not refused: $(jq -c '{status, e: .steps[0].error_code}' "$d/c2.json")"; }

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
await_step shard_await_approval waiting 80 || { bad "the flow did not reach shard_await_approval: $(failed_why)"; exit 1; }
jq -e '[.steps[] | select(.name=="dkg_ceremony" or .name=="verify_key") | .status] == ["done","done"]' "$d/f.json" > /dev/null || bad "the ceremony and verify_key: $(failed_why)"
ADDR="$(jq -r '.steps[] | select(.name=="verify_key") | .result.address' "$d/f.json" | tr A-Z a-z)"
SCHG="$(jq -r '.steps[] | select(.name=="shard_propose") | .result.change_id' "$d/f.json")"; IDX="$(jq -r '.steps[] | select(.name=="shard_propose") | .result.index' "$d/f.json")"
[ "$IDX" = "$((NSTATIC + NREG0))" ] || bad "the shard index is $IDX, the core's numbering says $((NSTATIC + NREG0))"
jq -e --arg d "$CHG" '.steps[] | select(.name=="shard_propose") | .result | (.use == "withdrawals" and .dkg_change_id == $d)' "$d/f.json" > /dev/null || bad "the shard record does not name the flow's DKG change: $(jq -c '.steps[] | select(.name=="shard_propose") | .result' "$d/f.json")"
echo "address $ADDR, shard $IDX, shard record change $SCHG"

echo "-- 4. the shard record: bob, carol and the lane's approver approve; the zone applies it; the core registers the shard"
sleep 8; db status -change "$SCHG" > "$d/st0.json"; jq -e '.change.in_force | not' "$d/st0.json" > /dev/null || bad "the record is in force before anyone approved it"
kw approve-change -id "$SCHG" -user bob -passkey "$S/op-bob.passkey" || bad "bob's approval"
kw approve-change -id "$SCHG" -user carol -passkey "$S/op-carol.passkey" || bad "carol's approval"
db approve -change "$SCHG" -seed "$S/auto-approver.seed" -actor auto || bad "the approver's approval"
await_step await_funding waiting 100 || { bad "the flow did not reach await_funding: $(failed_why)"; exit 1; }
jq -e '[.steps[] | select(.name=="shard_await_apply" or .name=="registry") | .status] == ["done","done"]' "$d/f.json" > /dev/null || bad "shard_await_apply and registry: $(failed_why)"
pods > "$d/pods.after"
diff "$d/pods.before" "$d/pods.after" > "$d/pods.diff" && echo "the zone's pods are the same pods with the same restart counts" || bad "a pod of the zone changed (restart or replacement): $(cat "$d/pods.diff")"
db shards | jq -e --argjson i "$IDX" --arg a "$ADDR" 'any(.[]; .idx == $i and (.address | ascii_downcase) == $a and .use == "withdrawals")' > /dev/null || bad "the core's registry has no withdrawals shard $IDX at $ADDR"

echo "-- 5. await_funding: the new address is funded from anvil and in the books; the flow finishes"
db_with bash -c 'go run ./ci/kind/tools/kindcfg fundshard -cfg "$0" -rpc "$1" -dsn "$DSN" -shard "$2" -eth 500 -org "$3" -id "$4"' "$d/custody.json" "http://127.0.0.1:$P_ANVIL" "$IDX" "$CORG" "kind-hs-$RUN" || bad "kindcfg fundshard"
ok=""; for _ in $(seq 1 60); do getflow; s="$(jq -r .status "$d/f.json")"; [ "$s" = succeeded ] && { ok=1; break; }; [ "$s" = failed ] && break; sleep 3; done
[ -n "$ok" ] || { bad "the flow is $(jq -r .status "$d/f.json"): $(failed_why)"; exit 1; }
jq -e --arg a "$ADDR" --argjson i "$IDX" '.steps[-1].result | (.index == $i and (.address | ascii_downcase) == $a and .use == "withdrawals" and .keyset.keyset_id != null and (.partitions | length > 0) and .funding.balance != null)' "$d/f.json" > /dev/null || bad "finish: $(jq -c '.steps[-1].result' "$d/f.json")"
echo "finish: $(jq -c '.steps[-1].result' "$d/f.json")"
grep -q "PRIVATE KEY" "$d/f.json" && bad "private key material in the flow's record"

echo "-- 6. a customer's withdrawal through the core is paid from the new shard"
sleep 8   # the worker reads the registry every 5 s
fund_hot  # gas money on shard 0 (idempotent): the deposit's sweep below is paid from it
CUST="kind-hs-$RUN"
wd setup -asset ETH -customer "$CUST" -amount 2000000000000000000 -hot "$(evm_hot)" || bad "the customer's deposit"
WAMT=10000000000000000
OUTW="$(wd pay -asset ETH -customer "$CUST" -amount "$WAMT")"; echo "$OUTW"
WID="$(jq -r .id <<< "$OUTW")"
wd settle -asset ETH -id "$WID" -to "$(jq -r .to <<< "$OUTW")" -amount "$WAMT" || bad "the withdrawal did not settle"
WP="$(db wdpart -id "$WID")"
[ "$WP" = "qv-us/$CHAIN/ETH/hot/omnibus/$IDX" ] && echo "the withdrawal was pinned to the new shard: $WP" || bad "the withdrawal was pinned to $WP, not to the new shard $IDX"
BAL="$("$d/kindzone" balance -rpc "http://127.0.0.1:$P_ANVIL" -addr "$ADDR")"
[ "$(echo "$BAL < 500000000000000000000" | bc)" = 1 ] && echo "the new shard's address paid it on the chain: balance $BAL wei (from 500 ETH)" || bad "the new shard's balance did not drop: $BAL"
pods > "$d/pods.after2"; diff "$d/pods.before" "$d/pods.after2" > /dev/null || bad "a pod of the zone changed during the withdrawal"
echo "hot-shard case: $((SECONDS - t0)) s"
exit $rc
