#!/usr/bin/env bash
# Case: kind-gate's base-sepolia mode (ci/kind/gate.sh --chain base-sepolia, gate-sepolia.sh) against a stand-in for the real chain: an anvil in its own
# namespace (deps/sepolia-sim.yaml) with a private chain id (lib.sh QV_KIND_SEPOLIA_SIM_CHAIN_ID, not Base Sepolia's) and the EIP-3009 mock at Circle's
# USDC address (kindgate simchain). gate.sh treats it as external: it deploys, mints and funds nothing there.
#   1. gate.sh onboards Gate on base-sepolia; the wallet holds 0, and gate.sh says to fund it
#   2. "the human" funds it by a transfer from a pre-funded account; gate.sh again books that funding as the operator's seed
#   3. a pod in agentgate with only the output files pays 0.01 USDC: 200, the signature recovers wallet_address under the token's own domain (read from
#      the chain), and transferWithAuthorization mines; the refusals (no client certificate, no credential) hold
#   4. gate.sh a third time changes nothing (files, pods, setting version; nothing booked)
#   5. the zone refuses a credential-less job for Gate's shard on base-sepolia; the lane's anvil chain has nothing of Gate's (no shard 1, no x402)
#   6. Reconcile of the base-sepolia release is clean
#   7. the network: only that release's core and worker reach the chain's namespace; the lane's own core does not
# The stand-in stays up after the case (the release reads it); the next `gate` case (anvil mode) removes the release.
. "$(dirname "${BASH_SOURCE[0]}")/wd-lib.sh"; set +e
rc=0; bad() { echo "FAIL: $*"; rc=1; }
GNS=agentgate POD=kind-gate-sepolia img=nginx:1.27-alpine SIMNS=qv-sepolia-sim REL=qv-business-base-sepolia
USDC=0x036CbD53842c5426634e7929541eC2318f3dCF7e
d="$WORK/gate-sepolia-smoke"; rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
trap 'wd_down; kn "$GNS" delete pod "$POD" --wait=false >/dev/null 2>&1; kn "$GNS" delete secret kind-gate-sep-out kind-gate-sep-key >/dev/null 2>&1; rm -rf "$d"' EXIT
t0=$SECONDS

echo "-- the guards that need no cluster"
ci/kind/gate-sepolia_test.sh || bad "gate-sepolia_test.sh"
echo "-- the stand-in chain"
sed "s/@QV_KIND_SEPOLIA_SIM_CHAIN_ID@/$QV_KIND_SEPOLIA_SIM_CHAIN_ID/g" ci/kind/deps/sepolia-sim.yaml | kind_requests | k apply -f - > /dev/null
kn "$SIMNS" rollout status deploy/base-sepolia --timeout=180s > /dev/null || { bad "the stand-in did not start"; exit 1; }
fwd P_SIM "$SIMNS" svc/base-sepolia 8545
sim() { go run ./ci/kind/tools/kindgate simchain -rpc "http://127.0.0.1:$P_SIM" "$@"; }
sim || { bad "simchain"; exit 1; }
( umask 077; echo "http://base-sepolia.$SIMNS.svc:8545" > "$d/rpc_url" )
go run ./ci/kind/tools/kindgate keygen -out "$d/key" || { bad "keygen"; exit 1; }
KID="kind-sepolia-$(date +%s)"
gate() { ci/kind/gate.sh --chain base-sepolia --pubkey "$d/key/gate.pub" --kid "$KID" --namespace "$GNS" --out "$d/out" --rpc-url-file "$d/rpc_url"; }

echo "-- onboard (refusals of the interface first)"
ci/kind/gate.sh --chain base-sepolia --pubkey "$d/key/gate.pub" --kid "$KID" --out "$d/x" --fund 1 > /dev/null 2>&1 && bad "--fund was accepted with --chain base-sepolia"
gate > "$d/run1.log" 2>&1 || { cat "$d/run1.log"; bad "gate.sh failed"; exit 1; }
grep -E "holds|^fund " "$d/run1.log"
W="$(cat "$d/out/wallet_address")"
grep -q "^fund $W with ~1 USDC (Circle faucet)" "$d/run1.log" || bad "gate.sh did not print the funding line for $W"
for f in vault_url ca.crt tls.crt tls.key token_url token_ca.crt client_id client_secret audience wallet_id wallet_address chain_id rpc_url usdc_address; do
  [ -s "$d/out/$f" ] || bad "output file $f is missing or empty"
done
[ "$(cat "$d/out/chain_id")" = "$QV_KIND_SEPOLIA_SIM_CHAIN_ID" ] || bad "chain_id is $(cat "$d/out/chain_id"), want the stand-in's $QV_KIND_SEPOLIA_SIM_CHAIN_ID"
[ "$(tr A-Z a-z < "$d/out/usdc_address")" = "$(tr A-Z a-z <<< "$USDC")" ] || bad "usdc_address is $(cat "$d/out/usdc_address"), want Circle's"
[ "$(cat "$d/out/rpc_url")" = "$(cat "$d/rpc_url")" ] || bad "rpc_url is not the given URL"
[ "$(file_mode "$d/out/rpc_url")" = 600 ] || bad "rpc_url is not 0600"
kn "$NS_BIZ" get configmap -o json | grep -q "base-sepolia.$SIMNS.svc" && bad "the RPC URL is in a ConfigMap"

echo "-- the human funds the wallet; gate.sh books it"
# a top-up to 1 USDC (the stand-in outlives the case: on a second run the wallet holds what the first one left, already booked)
sim -to "$W" -amount 1000000 2> "$d/fund.log" || { cat "$d/fund.log"; bad "the human's transfer"; }
cat "$d/fund.log"; sent="$(sed -n 's/.*the human sent \([0-9]*\) USDC.*/\1/p' "$d/fund.log")"
gate > "$d/run2.log" 2>&1 || { cat "$d/run2.log"; bad "the second gate.sh failed"; }
grep "books:" "$d/run2.log"
if [ -n "$sent" ]; then
  grep -q "books: $sent USDC base units on hot:qv-us/base-sepolia/USDC/hot/omnibus/1" "$d/run2.log" || bad "the funding ($sent) was not booked on Gate's shard"
else
  grep -q "books: nothing booked" "$d/run2.log" || bad "nothing was sent, but something was booked"
fi

echo "-- pay from a pod in $GNS with only the output files"
CGO_ENABLED=0 GOOS=linux GOARCH="$(arch)" go build -o "$d/kindgatepay" ./ci/kind/tools/kindgatepay || bad "build kindgatepay"
kn "$GNS" delete pod "$POD" --ignore-not-found --wait=true --timeout=120s > /dev/null
kn "$GNS" delete secret kind-gate-sep-out kind-gate-sep-key --ignore-not-found > /dev/null
kn "$GNS" create secret generic kind-gate-sep-out --from-file="$d/out" > /dev/null
kn "$GNS" create secret generic kind-gate-sep-key --from-file=gate.key="$d/key/gate.key" > /dev/null
jq -n --arg ns "$GNS" --arg n "$POD" --arg img "$img" '{apiVersion:"v1",kind:"Pod",metadata:{name:$n,namespace:$ns,labels:{app:"kind-gate-smoke"}},
  spec:{restartPolicy:"Never",automountServiceAccountToken:false,containers:[{name:"gate",image:$img,imagePullPolicy:"IfNotPresent",command:["sleep","600"],
    volumeMounts:[{name:"out",mountPath:"/out",readOnly:true},{name:"key",mountPath:"/gate",readOnly:true}]}],
  volumes:[{name:"out",secret:{secretName:"kind-gate-sep-out",defaultMode:256}},{name:"key",secret:{secretName:"kind-gate-sep-key",defaultMode:256}}]}}' | k apply -f - > /dev/null
kn "$GNS" wait --for=condition=Ready "pod/$POD" --timeout=90s > /dev/null || bad "the Gate pod did not start"
kn "$GNS" cp "$d/kindgatepay" "$POD:/tmp/kindgatepay" > /dev/null && kn "$GNS" exec "$POD" -- chmod 755 /tmp/kindgatepay || bad "copy kindgatepay into the pod"
pay() { kn "$GNS" exec "$POD" -- /tmp/kindgatepay -out /out -key /gate/gate.key -kid "$KID" "$@"; }
res="$(pay -amount 10000)"; prc=$?
echo "payment: $res"
[ $prc = 0 ] && [ "$(jq -r .recovered <<< "$res" 2>/dev/null | tr A-Z a-z)" = "$(tr A-Z a-z <<< "$W")" ] || bad "the payment from the Gate pod failed"
r="$(pay -refuse no-cert)" && echo "no client certificate: $r" || bad "a call without Gate's client certificate was not refused: $r"
r="$(pay -refuse no-credential)" && echo "no credential: $r" || bad "a payment without a credential was not refused: $r"

echo "-- a third run changes nothing"
snap() {
  ( cd "$d/out" && shasum ./* )
  kn "$NS_BIZ" get pods -l 'app.kubernetes.io/instance in (qv-business,qv-business-base-sepolia)' -o json | jq -r '[.items[] | select(.metadata.deletionTimestamp==null) | .metadata.uid] | sort | join(",")'
  for ns in $NS_SIGN $NS_B $NS_C; do kn "$ns" get pods -o json | jq -r '[.items[] | select(.metadata.deletionTimestamp==null and (.metadata.name|test("^qv-guard")|not)) | .metadata.uid] | sort | join(",")'; done
  jq -c . "$WORK/gate/applied.json"
}
before="$(snap)"
gate > "$d/run3.log" 2>&1 || { cat "$d/run3.log"; bad "the third gate.sh failed"; }
grep -q "nothing to apply" "$d/run3.log" || bad "the third run applied a gate setting again"
grep -q "books: nothing booked" "$d/run3.log" || bad "the third run booked something: $(grep books: "$d/run3.log")"
after="$(snap)"
[ "$before" = "$after" ] || { bad "the third run changed something"; diff <(echo "$before") <(echo "$after"); }

echo "-- the zone: a credential-less job for Gate's shard is refused; evm-kind carries nothing of Gate's"
mkdir -p "$d/core"; for f in tls.crt tls.key ca.crt; do kn "$NS_BIZ" get secret qv-core-tls -o jsonpath="{.data.${f//./\\.}}" | base64 -d > "$d/core/$f"; done; chmod 600 "$d/core/tls.key"
fwd P_DB "$NS_BIZ" svc/qv-business-db-rw 5432
r="$(go run ./ci/kind/tools/kindgate direct -cfg "$WORK/gate/custody-base-sepolia.json" -rpc "http://127.0.0.1:$P_SIM" \
  -dsn "postgres://qv_core@127.0.0.1:$P_DB/quorumvault?sslmode=verify-ca&sslrootcert=$d/core/ca.crt&sslcert=$d/core/tls.crt&sslkey=$d/core/tls.key")" \
  && echo "zone: $r" || bad "the zone did not refuse a credential-less job for Gate's shard: $r"
lane="$(jq -r '.chain.name' "$C/custody-evm.json")"
n="$(jq --arg c "$lane" '[(.chains[$c].evm.hot_addresses | keys[]), (.signers | keys[])] | map(select(startswith("qv-us/" + $c + "/") and endswith("/1"))) | length' "$WORK/gate/signing.json")"
[ "$n" = 0 ] || bad "the zone has $n shard-1 entries on the lane's anvil chain $lane"
[ "$(jq --arg c "$lane" '.chains[$c].evm.x402 // {} | length' "$WORK/gate/signing.json")" = 0 ] || bad "the lane's anvil chain has x402 in the zone"
kn "$NS_BIZ" get secret qv-custody-config -o jsonpath='{.data.config\.json}' | base64 -d | jq -e '.gate == null and (.chain.hot_shards | length) == 1' > /dev/null \
  || bad "qv-business (the anvil chain) still has a gate section or a second shard"

echo "-- Reconcile of $REL"
fwd P_SCORE "$NS_BIZ" "svc/$REL-core" 8443; fwd P_KC2 "$NS_BIZ" svc/keycloak 8443
go run ./ci/kind/tools/kindwd -core "127.0.0.1:$P_SCORE" -kc "127.0.0.1:$P_KC2" -ca "$S/ca-business.crt" -secrets "$S" -rpc "http://127.0.0.1:$P_SIM" -btc http://127.0.0.1:1 reconcile \
  || bad "Reconcile of $REL is not clean after the funding and the payment"

echo "-- the network"
probe() { # ns labels host port -> OPEN or CLOSED (as smoke/netpol.sh: a throw-away pod with those labels, after kindnet programs its policy)
  local ns="$1" labels="$2" host="$3" port="$4" name="probe-$RANDOM" ph out
  k -n "$ns" run "$name" --image=$img --image-pull-policy=IfNotPresent --restart=Never --labels="$labels" --command -- sh -c "sleep 6; nc -z -w 3 $host $port && echo OPEN || echo CLOSED" > /dev/null
  for _ in $(seq 60); do ph="$(k -n "$ns" get pod "$name" -o jsonpath='{.status.phase}')"; [ "$ph" = Succeeded ] || [ "$ph" = Failed ] && break; sleep 1; done
  out="$(k -n "$ns" logs "$name" 2>/dev/null)"; k -n "$ns" delete pod "$name" --wait=false > /dev/null
  case "$out" in OPEN|CLOSED) echo "$out";; *) echo "ERROR (phase ${ph:-none}, output ${out:-none})";; esac
}
sim_ip="$(kn "$SIMNS" get svc base-sepolia -o jsonpath='{.spec.clusterIP}')"
p="$(probe "$NS_BIZ" "app.kubernetes.io/name=qv,app.kubernetes.io/instance=$REL,app.kubernetes.io/component=worker" "$sim_ip" 8545)"; [ "$p" = OPEN ] || bad "control: $REL's worker cannot reach the chain ($p)"
p="$(probe "$NS_BIZ" "app.kubernetes.io/name=qv,app.kubernetes.io/instance=$REL,app.kubernetes.io/component=relay" "$sim_ip" 8545)"; [ "$p" = CLOSED ] || bad "$REL's relay reached the chain ($p)"
p="$(probe "$NS_BIZ" "app.kubernetes.io/name=qv,app.kubernetes.io/instance=qv-business,app.kubernetes.io/component=core" "$sim_ip" 8545)"; [ "$p" = CLOSED ] || bad "the lane's own core reached base-sepolia's node ($p)"
echo "gate-sepolia case: $((SECONDS - t0)) s"
exit $rc
