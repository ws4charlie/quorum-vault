#!/usr/bin/env bash
# Case: a hot shard added to the signing zone by a signed record, with NO restart (V14a). With a Gate onboarded by gate.sh (which gives the zone its operators, bob and carol, and the shard-0 signer
# the records copy the parties from):
#   1. a fresh keyset: a DKG on party A (the lane's two admin seeds, as dkg.sh), new index and keyset id for this run
#   2. a console-admin proposes a `shard_activation` change (kind, payload: the keyset's public key, its address, the partition); it needs the OPERATORS and the APPROVERS of withdrawals (two
#      quorums of two separate sets of people): bob and carol, the zone's operators, approve it with their passkeys (simulated) through the core's approval route, and the lane's approver ("auto")
#      signs its hash (the dev realm has no approver user apart from the operators, so that one approval is stored as the core's role: see kindzone approve); with the operators alone the change
#      stays pending and the zone holds nothing
#   3. the gateway pulls it, asks party A for the keyset, applies it, and hands it to the cosigners on qv.zone.apply; each cosigner verifies it from the bytes; the gateway and BOTH cosigners report the
#      record's version in zone_status.shard_version and the core's rule (shard_change_in_force) says it is in force
#   4. nothing restarted: every pod of the zone (the gateway, the three parties with their cosigners) has the uid and restart count it had before the record; the gateway's and the cosigners' logs say
#      they took the record into the running configuration
#   5. one transfer signed from the NEW partition: the case puts the job in the sign queue as the core would (the core's registry of shards is V14b), the gateway decides it with the new hot address
#      and the new signer, the parties sign under the new keyset, a cosigner approves it from its reloaded config, and the signature recovers to the new address
#   6. the CORE registers the shard (V14b) once the zone reports the record in force at the gateway, its replicas and both cosigners; a customer's real withdrawal through the core is pinned to the
#      new shard (the richest of Vault's own), signed by the parties under the new keyset and paid on the chain from the new address
#   7. the record cannot be undone; the releases gate.sh touched (business, signing core, parties B and C) are rolled back to the revisions the case found, so the lane's values are as they were
. "$(dirname "${BASH_SOURCE[0]}")/wd-lib.sh"; set +e
rc=0; bad() { echo "FAIL: $*"; rc=1; }
GNS=agentgate
RUN="$(date +%s)"
d="$WORK/shard-record-smoke"; rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
PFS=()
# gate.sh below re-applies the zone's and the business release's config (idempotent in content, but not in the values Helm records): the releases are put back to the revisions the case found
REL0="$(rel_revs "$NS_BIZ/qv-business" "$NS_SIGN/qv-signing-core" "$NS_B/qv-party-b" "$NS_C/qv-party-c")"
CUSTODY_CHANGED=""; FAM=evm
trap 'for p in "${PFS[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null; done; wd_down; [ -z "$CUSTODY_CHANGED" ] || use_custody "$FAM" > /dev/null 2>&1; wd_down; rm -rf "$d"; rel_rollback "$REL0"' EXIT
t0=$SECONDS
go build -o "$d/kindzone" ./ci/kind/tools/kindzone || { bad "build kindzone"; exit 1; }
go build -o "$d/kindctl" ./ci/kind/tools/kindctl || { bad "build kindctl"; exit 1; }
go run ./ci/kind/tools/kindgate keygen -out "$d/key" || { bad "keygen"; exit 1; }
echo "-- onboard Gate (the zone's operators and the signer template come with it)"
ci/kind/gate.sh --pubkey "$d/key/gate.pub" --kid "shard-rec-$RUN" --namespace "$GNS" --fund 1000000 --out "$d/out" || { bad "gate.sh failed"; exit 1; }

# The business pods read the custody config (a Secret) at start only. After earlier cases (their rollbacks and their own writers of the Secret) the lane's record of "the pods run this config" can be
# wrong, and the core's shard numbering must be the Secret's: restart them so they run what the Secret says (no Helm value changes).
kn "$NS_BIZ" rollout restart deploy/qv-business-core deploy/qv-business-worker deploy/qv-business-relay > /dev/null
for x in core worker relay; do kn "$NS_BIZ" rollout status "deploy/qv-business-$x" --timeout=180s > /dev/null || { bad "qv-business-$x did not come back"; exit 1; }; done
# the core's custody config as it runs (the Secret the core and the worker read): its org-independent shard list says how many shards the core has, and the case needs the EVM one
kn "$NS_BIZ" get secret qv-custody-config -o jsonpath='{.data.config\.json}' | base64 -d > "$d/custody.json"
FAM="$(jq -r '.chain.family // "evm"' "$d/custody.json")"
if [ "$FAM" != evm ]; then use_custody evm || { bad "use_custody evm"; exit 1; }; CUSTODY_CHANGED=1; kn "$NS_BIZ" get secret qv-custody-config -o jsonpath='{.data.config\.json}' | base64 -d > "$d/custody.json"; fi
wd_up   # the forwards to the core, Keycloak, anvil and bitcoind (wd-lib.sh)

# the zone's pods as they are NOW: the record must not restart any of them
pods() { for ns in "$NS_SIGN" "$NS_B" "$NS_C"; do kn "$ns" get pods -o json | jq -c --arg ns "$ns" '.items[] | {ns: $ns, name: .metadata.name, uid: .metadata.uid, restarts: ([.status.containerStatuses[]?.restartCount] | add // 0)}'; done | sort; }
pods > "$d/pods.before"
[ -s "$d/pods.before" ] || { bad "no pods listed"; exit 1; }
echo "zone pods before: $(wc -l < "$d/pods.before" | tr -d ' ')"

echo "-- the core's database as qv_core (the case reads shard_next_version and the zone's status, approves as the lane's approver, and queues the job)"
g() { kn "$NS_BIZ" get secret qv-core-tls -o jsonpath="{.data.$1}" | base64 -d; }
g 'tls\.crt' > "$d/c.crt"; g 'tls\.key' > "$d/c.key"; g 'ca\.crt' > "$d/ca.crt"; chmod 600 "$d/c.key"
# each call has its own port-forward: a forward that sat idle for minutes is gone when the next call comes
db() { # kindzone SUBCOMMAND ARGS...: the subcommand with the core's DSN through a fresh forward
  local sub="$1" pid port rc; shift
  pf_start "$NS_BIZ" svc/qv-business-db-rw 5432; pid="$PF_PID"; port="$PF_PORT"
  "$d/kindzone" "$sub" "$@" -dsn "postgres://qv_core@127.0.0.1:$port/quorumvault?sslmode=verify-ca&sslrootcert=$d/ca.crt&sslcert=$d/c.crt&sslkey=$d/c.key"; rc=$?
  kill "$pid" 2> /dev/null; return $rc
}
VER="$(db next)" || { bad "shard_next_version"; exit 1; }
echo "the next shard record carries version $VER"

echo "-- 1. a fresh keyset on the parties"
KS="shardrec-$RUN"
gc() { kn "$NS_SIGN" get secret qv-signing-gateway-party-tls -o jsonpath="{.data.$1}" | base64 -d; }
gc 'tls\.crt' > "$d/gwp.crt"; gc 'tls\.key' > "$d/gwp.key"; chmod 600 "$d/gwp.key"
PA="$(kn "$NS_SIGN" get secret qv-signing-mpc-party-a-tls -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -hex | awk '{print $NF}')"
pf_start "$NS_SIGN" svc/qv-party-a-caller 7001; PFS+=("$PF_PID"); PA_PORT="$PF_PORT"
for i in 1 2 3 4 5 6; do
  "$d/kindctl" dkg -addr "127.0.0.1:$PA_PORT" -cert "$d/gwp.crt" -key "$d/gwp.key" -pin "$PA" -id "$KS" -seed "$S/admin.seed" -scheme ecdsa-2of3 > "$d/dkg.json" && break; sleep 10
done
PUB="$(jq -r .public_key "$d/dkg.json")"; ADDR="$(jq -r .address "$d/dkg.json")"
[ "${#PUB}" = 130 ] && [ "${#ADDR}" = 42 ] || { bad "the DKG result: $(cat "$d/dkg.json")"; exit 1; }
echo "keyset $KS: address $ADDR"

echo "-- the record"
SIGNING="$C/signing.json"
P0="$(jq -r '.signers | to_entries[] | select(.value.scheme == "ecdsa-2of3") | .key' "$SIGNING" | sort | head -1)"
# the new shard's index continues the core's numbering: the configuration's shards, then the registry's (a rerun of the case finds the earlier runs' shards there)
NSTATIC="$(jq '.chain.hot_shards | length' "$d/custody.json")"; NREG="$(db shards | jq length)"
IDX=$((NSTATIC + NREG)); NEWP="${P0%/*}/$IDX"; CHAIN="$(cut -d/ -f2 <<< "$P0")"
# the books must not already hold a keyset at this index (a shard an earlier case added and a later config lost): the core would refuse the record
HELD="$(db keyset -shard "${P0%%/*}/$CHAIN/omnibus/$IDX")" || { bad "reading the keyset registry"; exit 1; }
[ -z "$HELD" ] || { bad "the keyset registry already holds shard $IDX ($HELD), but the core's configuration and registry end before it: a case dropped a shard from the lane's configs"; exit 1; }
echo "the core has $NSTATIC configured and $NREG registered shards: the new one is shard $IDX"
# the record covers EVERY asset of the chain (the core refuses a partial set): one hot omnibus partition per asset of the custody config, at the new index
ENT="${P0%%/*}"
PARTS="$(jq -c --arg ent "$ENT" --arg chain "$CHAIN" --argjson idx "$IDX" '[.chain.assets | keys[] | "\($ent)/\($chain)/\(.)/hot/omnibus/\($idx)"]' "$d/custody.json")"
jq -n --argjson v "$VER" --arg chain "$CHAIN" --argjson idx "$IDX" --arg ks "$KS" --arg pub "$PUB" --arg addr "$ADDR" --argjson parts "$PARTS" \
  '{version: $v, shard: {chain: $chain, use: "withdrawals", index: $idx, keyset_id: $ks, scheme: "ecdsa-2of3", public_key: $pub, address: $addr, partitions: $parts}}' > "$d/payload.json"
echo "partitions $PARTS (template $P0)"

echo "-- console login (console-admin-1)"
CR=http://localhost:5173/callback CORG=tenant-kind-smoke ISS=https://keycloak.localhost:8443/realms/quorumvault OUT="$d/console"
ci/kind/console.sh --redirects "$CR" --org "$CORG" --out "$OUT" > "$d/console.log" 2>&1 || { cat "$d/console.log"; bad "console.sh failed"; exit 1; }
R1="$CR"; . "$(dirname "${BASH_SOURCE[0]}")/console-lib.sh"
pwfile console-admin-1
login console-admin-1 "$R1" && [ "$(exchange "$VERIFIER")" = 200 ] || { bad "could not log in as console-admin-1 (form $AUTH_STATUS, login $LOGIN_STATUS)"; exit 1; }
jq -r '"Authorization: Bearer " + .access_token' "$d/tok.json" > "$d/auth.h"
con() { curl -sS --cacert "$S/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -H @"$d/auth.h" "$@"; }
API=https://qv-core.qv.svc:8443/console/v1
kw() { go run ./ci/kind/tools/kindwd -core "127.0.0.1:$P_CORE" -kc "127.0.0.1:$P_KC" -ca "$S/ca-business.crt" -secrets "$S" -rpc http://127.0.0.1:1 -btc http://127.0.0.1:1 "$@"; }

echo "-- 2. proposed, then approved by two operators"
code="$(con -o "$d/ch.json" -w '%{http_code}' -H "Idempotency-Key: shard-rec-$RUN" -H 'Content-Type: application/json' -d "$(jq -c '{kind:"shard_activation", payload: .}' "$d/payload.json")" "$API/changes")"
[ "$code" = 201 ] || { bad "POST /changes: $code $(head -c 600 "$d/ch.json")"; exit 1; }
CHG="$(jq -r .id "$d/ch.json")"
jq -e '.approvals_required == 3 and .status == "pending"' "$d/ch.json" > /dev/null || bad "the change item (two operators and one approver make three): $(head -c 500 "$d/ch.json")"
echo "change $CHG: $(jq -r .summary.text "$d/ch.json")"
code="$(con -o "$d/bad.json" -w '%{http_code}' -H "Idempotency-Key: shard-rec-bad-$RUN" -H 'Content-Type: application/json' \
  -d "$(jq -c '{kind:"shard_activation", payload: (.shard.address = "0x0000000000000000000000000000000000000001")}' "$d/payload.json")" "$API/changes")"
[ "$code" = 400 ] || bad "a record whose address is not its key's was proposed: $code $(head -c 300 "$d/bad.json")"
kw approve-change -id "$CHG" -user bob -passkey "$S/op-bob.passkey" || bad "bob's approval"
kw approve-change -id "$CHG" -user carol -passkey "$S/op-carol.passkey" || bad "carol's approval"
con -o "$d/ch2.json" "$API/approvals/shard_activation/$CHG"
jq -e '.status == "pending"' "$d/ch2.json" > /dev/null && echo "after the two operators the change is still pending: the approvers have not signed" || bad "the change is not pending after the operators alone: $(head -c 400 "$d/ch2.json")"
sleep 12   # several applier rounds: with the operators alone the zone must hold nothing
db status -change "$CHG" > "$d/st0.json"; jq -e --argjson v "$VER" '(.zone_status | [.gateway, ."cosigner-b", ."cosigner-c"] | all(. == ($v - 1))) and (.change.handed_over | not)' "$d/st0.json" > /dev/null \
  || bad "the zone took a record signed by the operators alone: $(cat "$d/st0.json")"
db approve -change "$CHG" -seed "$S/auto-approver.seed" -actor auto || bad "the approver's approval"

echo "-- 3. applied at the gateway and both cosigners"
ok=""
for _ in $(seq 1 60); do
  db status -change "$CHG" > "$d/st.json" 2> /dev/null
  if jq -e --argjson v "$VER" '.change.in_force and .change.handed_over and (.zone_status | (.gateway >= $v and ."cosigner-b" >= $v and ."cosigner-c" >= $v))' "$d/st.json" > /dev/null; then ok=1; break; fi
  sleep 3
done
[ -n "$ok" ] && echo "applied: $(cat "$d/st.json")" || bad "the zone does not report version $VER at all three checkers: $(cat "$d/st.json")"

echo "-- 4. nothing restarted; the checkers say they took the record into the running configuration"
pods > "$d/pods.after"
diff "$d/pods.before" "$d/pods.after" > "$d/pods.diff" && echo "the zone's pods are the same pods with the same restart counts" || bad "a pod of the zone changed (restart or replacement): $(cat "$d/pods.diff")"
gwlog="$(kn "$NS_SIGN" logs deploy/qv-signing-core-gateway --all-containers --tail=-1 2>&1 | grep 'shard records taken into the running configuration')"
echo "$gwlog" | grep -q "\"version\":$VER\|version=$VER" && echo "gateway: $(echo "$gwlog" | tail -1 | cut -c1-200)" || bad "the gateway did not log taking version $VER into its running configuration: $gwlog"
for x in b c; do
  ns="$NS_B"; [ "$x" = c ] && ns="$NS_C"
  cl="$(kn "$ns" logs "statefulset/qv-party-$x" --all-containers --tail=-1 2>&1 | grep 'shard records taken into the running configuration')"
  echo "$cl" | grep -q "\"version\":$VER\|version=$VER" && echo "cosigner $x: $(echo "$cl" | tail -1 | cut -c1-200)" || bad "the cosigner $x did not log taking version $VER into its running configuration: $cl"
done

echo "-- 5. the core registers the shard"
registered=""
for _ in $(seq 1 40); do
  db shards > "$d/shards.json" 2> /dev/null
  if jq -e --argjson i "$IDX" --arg a "$ADDR" --arg c "$CHG" 'any(.[]; .idx == $i and (.address | ascii_downcase) == ($a | ascii_downcase) and .use == "withdrawals" and .change == $c)' "$d/shards.json" > /dev/null; then registered=1; break; fi
  sleep 3
done
[ -n "$registered" ] && echo "registered: $(jq -c --argjson i "$IDX" '.[] | select(.idx == $i)' "$d/shards.json")" || { bad "the core did not register shard $IDX: $(cat "$d/shards.json")"; echo "zone status: $(db status -change "$CHG")"; echo "core log:"; kn "$NS_BIZ" logs deploy/qv-business-core --tail=-1 2>&1 | grep -i 'shard\|panic\|"level":"ERROR"' | tail -20; kn "$NS_BIZ" get pods; }
sleep 8   # the worker reads the registry every 5 s

echo "-- 6. a customer's withdrawal through the core is paid from the new shard"
db_with() { # a command that takes the core's DSN in $DSN, through a fresh forward
  local pid port rc; pf_start "$NS_BIZ" svc/qv-business-db-rw 5432; pid="$PF_PID"; port="$PF_PORT"
  DSN="postgres://qv_core@127.0.0.1:$port/quorumvault?sslmode=verify-ca&sslrootcert=$d/ca.crt&sslcert=$d/c.crt&sslkey=$d/c.key" "$@"; rc=$?
  kill "$pid" 2> /dev/null; return $rc
}
fund_hot   # gas money on shard 0 (idempotent): the deposit's sweep below is paid from it
db_with bash -c 'go run ./ci/kind/tools/kindcfg fundshard -cfg "$0" -rpc "$1" -dsn "$DSN" -shard "$2" -eth 500 -org "$3" -id "$4"' "$d/custody.json" "http://127.0.0.1:$P_ANVIL" "$IDX" "$CORG" "kind-sr-$RUN" || bad "kindcfg fundshard"
CUST="kind-sr-$RUN"
wd setup -asset ETH -customer "$CUST" -amount 2000000000000000000 -hot "$(evm_hot)" || bad "the customer's deposit"
WAMT=10000000000000000
OUT="$(wd pay -asset ETH -customer "$CUST" -amount "$WAMT")"; echo "$OUT"
WID="$(jq -r .id <<< "$OUT")"
wd settle -asset ETH -id "$WID" -to "$(jq -r .to <<< "$OUT")" -amount "$WAMT" || bad "the withdrawal did not settle"
WP="$(db wdpart -id "$WID")"
[ "$WP" = "qv-us/$CHAIN/ETH/hot/omnibus/$IDX" ] && echo "the withdrawal was pinned to the new shard: $WP" || bad "the withdrawal was pinned to $WP, not to the new shard $IDX"
BAL="$("$d/kindzone" balance -rpc "http://127.0.0.1:$P_ANVIL" -addr "$ADDR")"
[ "$(echo "$BAL < 500000000000000000000" | bc)" = 1 ] && echo "the new shard's address paid it on the chain: balance $BAL wei (from 500 ETH)" || bad "the new shard's balance did not drop: $BAL"
pods > "$d/pods.after3"
diff "$d/pods.before" "$d/pods.after3" > /dev/null || bad "a pod of the zone changed during the withdrawal: $(diff "$d/pods.before" "$d/pods.after3")"

echo "-- 7. one transfer signed straight at the zone from the new partition (no core)"
JOB="shardrec-$RUN"
db job -signing "$SIGNING" -seed "$S/auto-approver.seed" -partition "$NEWP" -from "$ADDR" -to "0x000000000000000000000000000000000000dEaD" -amount "$((1000000000000000 + RUN % 1000000))" -nonce "$((1000 + RUN % 100000))" -id "$JOB" || { bad "could not queue the job"; exit 1; }
signed=""
for _ in $(seq 1 12); do
  db wait -id "$JOB" -from "$ADDR" -timeout 15s && { signed=1; break; }; [ $? = 3 ] || break
done
[ -n "$signed" ] && echo "the zone signed a transfer from the new shard $ADDR with no restart" || bad "no signature from the new shard"
pods > "$d/pods.after2"
diff "$d/pods.before" "$d/pods.after2" > /dev/null || bad "a pod of the zone changed while signing: $(diff "$d/pods.before" "$d/pods.after2")"

echo "-- 8. the version advanced"
db next > "$d/next" 2>&1; [ "$(cat "$d/next")" -gt "$VER" ] 2> /dev/null && echo "the next version is now $(cat "$d/next")" || bad "the next version did not advance: $(cat "$d/next")"
echo "shard-record case: $((SECONDS - t0)) s"
exit $rc
