#!/usr/bin/env bash
# Case: AgentGate onboarding (ci/kind/gate.sh) proves its output contract. With a Gate key made at test time:
#   1. gate.sh onboards it into namespace agentgate
#   2. a pod in agentgate with ONLY the output files (and Gate's own key) mounted gets a token by client credentials, calls /v2/gate/signatures with a signed
#      credential for a 0.01 USDC EIP-3009 payment (200), checks the signature against the token's EIP-712 domain and wallet_address, and submits
#      transferWithAuthorization to anvil: it mines and pays the payee (tools/kindgatepay)
#   3. the same request without Gate's client certificate, and a payment from Gate's shard without a credential, are refused; and the zone itself
#      refuses a job for Gate's shard placed straight into the queue without a credential (kindgate direct), so not only the core's check holds
#   4. gate.sh again changes nothing: same output files, no pod of the core, the gateway or the cosigners replaced, the same gate setting version
#   5. Vault's own flows keep working next to Gate: an ETH withdrawal (the withdraw case's helper) pays from shard 0, and Gate's shard 1 has sent nothing
#   6. Reconcile is clean: the books followed the chain through the payment, the top-up and the withdrawal
#   7. the network: from agentgate the business database is refused; from another namespace the core's port is refused
# Gate pays from its own hot shard 1 (gate.sh), so the case runs in any order with the others and again on the same cluster.
. "$(dirname "${BASH_SOURCE[0]}")/wd-lib.sh"; set +e
rc=0; bad() { echo "FAIL: $*"; rc=1; }
GNS=agentgate OTHER=qv-gate-other POD=kind-gate-smoke img=nginx:1.27-alpine
d="$WORK/gate-smoke"; rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
PFS=()
trap 'for p in "${PFS[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null; done; wd_down; kn "$GNS" delete pod "$POD" --wait=false >/dev/null 2>&1; kn "$GNS" delete secret kind-gate-out kind-gate-key >/dev/null 2>&1; k delete namespace "$OTHER" --wait=false >/dev/null 2>&1; rm -rf "$d"' EXIT
t0=$SECONDS
go run ./ci/kind/tools/kindgate keygen -out "$d/key" || { bad "keygen"; exit 1; }
KID="kind-smoke-$(date +%s)"

echo "-- onboard"
ci/kind/gate.sh --pubkey "$d/key/gate.pub" --kid "$KID" --namespace "$GNS" --fund 1000000 --out "$d/out" || { bad "gate.sh failed"; exit 1; }
for f in vault_url ca.crt tls.crt tls.key token_url token_ca.crt client_id client_secret audience wallet_id wallet_address chain_id rpc_url usdc_address; do
  [ -s "$d/out/$f" ] || bad "output file $f is missing or empty"
done
[ "$(cat "$d/out/chain_id")" = "$QV_KIND_CHAIN_ID" ] || bad "chain_id is $(cat "$d/out/chain_id"), want the lane's $QV_KIND_CHAIN_ID"
openssl x509 -in "$d/out/tls.crt" -noout -text 2>/dev/null | grep -q 'URI:spiffe://quorumvault/business/agentgate' || bad "tls.crt is not spiffe://quorumvault/business/agentgate"
grep -rqs "$(cat "$d/out/client_secret")" "$QV_KIND_ROOT" --include='*.yaml' --include='*.json' --exclude-dir=.work && bad "the client secret is in a repository file"

echo "-- pay from a pod in $GNS with only the output files"
CGO_ENABLED=0 GOOS=linux GOARCH="$(arch)" go build -o "$d/kindgatepay" ./ci/kind/tools/kindgatepay || bad "build kindgatepay"
# a pod of an earlier run may still be terminating (its exit trap does not wait): an apply would land on it, with that run's key mounted
kn "$GNS" delete pod "$POD" --ignore-not-found --wait=true --timeout=120s > /dev/null
kn "$GNS" delete secret kind-gate-out kind-gate-key --ignore-not-found > /dev/null
kn "$GNS" create secret generic kind-gate-out --from-file="$d/out" > /dev/null
kn "$GNS" create secret generic kind-gate-key --from-file=gate.key="$d/key/gate.key" > /dev/null
jq -n --arg ns "$GNS" --arg n "$POD" --arg img "$img" '{apiVersion:"v1",kind:"Pod",metadata:{name:$n,namespace:$ns,labels:{app:"kind-gate-smoke"}},
  spec:{restartPolicy:"Never",automountServiceAccountToken:false,containers:[{name:"gate",image:$img,imagePullPolicy:"IfNotPresent",command:["sleep","600"],
    volumeMounts:[{name:"out",mountPath:"/out",readOnly:true},{name:"key",mountPath:"/gate",readOnly:true}]}],
  volumes:[{name:"out",secret:{secretName:"kind-gate-out",defaultMode:256}},{name:"key",secret:{secretName:"kind-gate-key",defaultMode:256}}]}}' | k apply -f - > /dev/null
kn "$GNS" wait --for=condition=Ready "pod/$POD" --timeout=90s > /dev/null || bad "the Gate pod did not start"
kn "$GNS" cp "$d/kindgatepay" "$POD:/tmp/kindgatepay" > /dev/null && kn "$GNS" exec "$POD" -- chmod 755 /tmp/kindgatepay || bad "copy kindgatepay into the pod"
pay() { kn "$GNS" exec "$POD" -- /tmp/kindgatepay -out /out -key /gate/gate.key -kid "$KID" "$@"; }
res="$(pay -amount 10000)"; prc=$?
echo "payment: $res"
# kindgatepay fails unless the signature recovers wallet_address; the recovered address is checked here once more against the file the host read
[ $prc = 0 ] && [ "$(jq -r .recovered <<< "$res" 2>/dev/null | tr A-Z a-z)" = "$(tr A-Z a-z < "$d/out/wallet_address")" ] || bad "the payment from the Gate pod failed"

echo "-- the payment is in the console API (GET /console/v1/signatures) with Gate's key id"
CR=http://localhost:5173/callback CORG=tenant-kind-smoke ISS=https://keycloak.localhost:8443/realms/quorumvault OUT="$d/console"
if ci/kind/console.sh --redirects "$CR" --org "$CORG" --out "$OUT" > "$d/console.log" 2>&1; then
  pf_start "$NS_BIZ" svc/keycloak 8443; PFS+=("$PF_PID"); P_KC="$PF_PORT"
  pf_start "$NS_BIZ" svc/qv-business-core 8443; PFS+=("$PF_PID"); P_CORE="$PF_PORT"
  R1="$CR"; . "$(dirname "${BASH_SOURCE[0]}")/console-lib.sh"
  pwfile console-viewer-1
  if login console-viewer-1 "$R1" && [ "$(exchange "$VERIFIER")" = 200 ]; then
    jq -r '"Authorization: Bearer " + .access_token' "$d/tok.json" > "$d/auth.h"
    code="$(curl -sS --cacert "$WORK/secrets/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -H @"$d/auth.h" -o "$d/sigs.json" -w '%{http_code}' \
      "https://qv-core.qv.svc:8443/console/v1/signatures?wallet_id=$(cat "$d/out/wallet_id")&outcome=signed")"
    [ "$code" = 200 ] && jq -e --arg kid "$KID" --arg w "$(cat "$d/out/wallet_id")" '.signatures | length >= 1 and (.[0] | .kid == $kid and .wallet_id == $w and .outcome == "signed" and .amount.amount == "10000" and (.amount.asset | test("^eip155:[0-9]+/erc20:0x")) and (.signature_id | length > 0))' "$d/sigs.json" > /dev/null \
      && echo "console: $(jq -c '.signatures[0] | {signature_id,kid,shard_id,amount,outcome,chained}' "$d/sigs.json")" \
      || bad "the payment is not in /console/v1/signatures with kid $KID: $code $(head -c 600 "$d/sigs.json")"
    # the Gate wallet is in the wallet list with its balance: the worker polls the chain on a timer (45 s) into a cache, so wait for the first round after the funding
    uaddr="$(tr A-Z a-z < "$d/out/usdc_address")"; ok=""
    for _ in $(seq 1 30); do
      code="$(curl -sS --cacert "$WORK/secrets/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -H @"$d/auth.h" -o "$d/wallets.json" -w '%{http_code}' \
        "https://qv-core.qv.svc:8443/console/v1/wallets?use=gate")"
      if [ "$code" = 200 ] && jq -e --arg w "$(cat "$d/out/wallet_id")" --arg a "$uaddr" '.wallets | any(.gate_wallet_id == $w and .use == "gate" and .status == "active" and .stale == false
          and any(.balances[]; (.asset | endswith("/erc20:" + $a)) and (.amount | tonumber) > 0 and .decimals == 6 and .as_of_block > 0 and (.polled_at | length > 0)))' "$d/wallets.json" > /dev/null; then ok=1; break; fi
      sleep 5
    done
    # the health answer lists the Gate client certificate the payment was made with, with days left (the core notes it on the call, within a moment)
    ok=""
    for _ in $(seq 1 12); do
      code="$(curl -sS --cacert "$WORK/secrets/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -H @"$d/auth.h" -o "$d/health.json" -w '%{http_code}' https://qv-core.qv.svc:8443/console/v1/health)"
      if [ "$code" = 200 ] && jq -e '.gate_clients | any(.client | endswith("/agentgate")) and all(.days_left > 0 and (.cert_not_after | length > 0) and (.last_call_at | length > 0))' "$d/health.json" > /dev/null; then ok=1; break; fi
      sleep 5
    done
    [ -n "$ok" ] && echo "health: $(jq -c .gate_clients "$d/health.json")" || bad "health has no Gate client with days_left > 0: $code $(head -c 600 "$d/health.json")"
    [ -n "$ok" ] && echo "wallets: $(jq -c '.wallets[0] | {id,use,shard_id,generation,status,gate_wallet_id,balances}' "$d/wallets.json")" \
      || bad "the Gate wallet is not in /console/v1/wallets with its USDC balance after 150 s: $code $(head -c 800 "$d/wallets.json")"
    # the Gate registry: the core imported the config's wallet into the database (bound to the legacy client, which is registered), and the payment above went through that binding
    for q in gate-clients gate-wallets; do
      code="$(curl -sS --cacert "$WORK/secrets/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -H @"$d/auth.h" -o "$d/$q.json" -w '%{http_code}' "https://qv-core.qv.svc:8443/console/v1/$q")"
      [ "$code" = 200 ] || bad "GET /console/v1/$q: $code $(head -c 300 "$d/$q.json")"
    done
    jq -e --arg w "$(cat "$d/out/wallet_id")" '.gate_wallets | any(.wallet_id == $w and .status == "active" and (.gate_client | endswith("/business/agentgate")) and .created_by == "import:config")' "$d/gate-wallets.json" > /dev/null \
      && jq -e --arg w "$(cat "$d/out/wallet_id")" '.gate_clients | any((.name | endswith("/business/agentgate")) and .status == "active" and .slug == "" and (.wallet_ids | index($w)) != null and .last_call_at != null)' "$d/gate-clients.json" > /dev/null \
      && echo "registry: wallet $(cat "$d/out/wallet_id") of the legacy client, active, imported from the config" || bad "the Gate registry does not show the wallet bound to the legacy client: $(head -c 500 "$d/gate-wallets.json") $(head -c 500 "$d/gate-clients.json")"
  else bad "could not log in as console-viewer-1 (form $AUTH_STATUS, login $LOGIN_STATUS)"; fi
else cat "$d/console.log"; bad "console.sh failed"; fi

echo "-- refusals"
r="$(pay -refuse no-cert)" && echo "no client certificate: $r" || bad "a call with Gate's token but without its client certificate was not refused: $r"
r="$(pay -refuse no-credential)" && echo "no credential: $r" || bad "a payment from Gate's shard without a credential was not refused: $r"

echo "-- a second run changes nothing"
snap() {
  ( cd "$d/out" && shasum ./* )
  kn "$NS_BIZ" get pods -l app.kubernetes.io/instance=qv-business -o json | jq -r '[.items[] | select(.metadata.deletionTimestamp==null) | .metadata.uid] | sort | join(",")'
  for ns in $NS_SIGN $NS_B $NS_C; do kn "$ns" get pods -o json | jq -r '[.items[] | select(.metadata.deletionTimestamp==null and (.metadata.name|test("^qv-guard")|not)) | .metadata.uid] | sort | join(",")'; done
  jq -c . "$WORK/gate/applied.json"
}
before="$(snap)"
cp -R "$d/out" "$d/out1"
ci/kind/gate.sh --pubkey "$d/key/gate.pub" --kid "$KID" --namespace "$GNS" --fund 1000000 --out "$d/out" > "$d/rerun.log" 2>&1 || { cat "$d/rerun.log"; bad "the second gate.sh failed"; }
grep -q "nothing to apply" "$d/rerun.log" || bad "the second run applied a gate setting again"
grep -q "nothing booked\|no mint to book\|minted 10000 " "$d/rerun.log" || bad "the second run did not top up exactly the 0.01 USDC paid: $(grep -E 'usdc:|books:' "$d/rerun.log")"
after="$(snap)"
[ "$before" = "$after" ] || { bad "the second run changed something"; diff <(echo "$before") <(echo "$after"); }

echo "-- Vault's own ETH withdrawal from shard 0, next to Gate"
wd_up; fund_hot > /dev/null || bad "fund_hot"
wd setup -asset ETH -customer kind-gate-eth -amount 2000000000000000000 -hot "$(evm_hot)" || bad "ETH deposit"
OUT="$(wd pay -asset ETH -customer kind-gate-eth -amount 10000000000000000)"; echo "$OUT"
wd settle -asset ETH -id "$(jq -r .id <<< "$OUT")" -to "$(jq -r .to <<< "$OUT")" -amount 10000000000000000 || bad "an ETH withdrawal did not complete after kind-gate"
nonce1="$(curl -s -H 'Content-Type: application/json' -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getTransactionCount\",\"params\":[\"$(cat "$d/out/wallet_address")\",\"latest\"]}" "http://127.0.0.1:$P_ANVIL" | jq -r .result)"
[ "$nonce1" = 0x0 ] || bad "Gate's shard 1 sent a transaction (nonce $nonce1): a Vault flow used it"
echo "-- the zone refuses a job for Gate's shard without a credential"
mkdir -p "$d/core"; for f in tls.crt tls.key ca.crt; do kn "$NS_BIZ" get secret qv-core-tls -o jsonpath="{.data.${f//./\\.}}" | base64 -d > "$d/core/$f"; done; chmod 600 "$d/core/tls.key"
fwd P_DB2 "$NS_BIZ" svc/qv-business-db-rw 5432   # its own forward: fund_hot's died when Postgres reset its connection (kubectl drops a forward then)
r="$(go run ./ci/kind/tools/kindgate direct -cfg "$WORK/gate/custody.json" -rpc "http://127.0.0.1:$P_ANVIL" \
  -dsn "postgres://qv_core@127.0.0.1:$P_DB2/quorumvault?sslmode=verify-ca&sslrootcert=$d/core/ca.crt&sslcert=$d/core/tls.crt&sslkey=$d/core/tls.key")" \
  && echo "zone: $r" || bad "the zone did not refuse a credential-less job for Gate's shard: $r"
echo "-- Reconcile"
wd reconcile || bad "Reconcile is not clean after the payment, the top-up and the withdrawal"
wd_down

echo "-- the network"
probe() { # ns host port -> prints OPEN or CLOSED (as smoke/netpol.sh: it waits for the pod's policy to be programmed first); anything else (a pod that never ran) is an error
  local ns="$1" host="$2" port="$3" name="probe-$RANDOM" ph out
  k -n "$ns" run "$name" --image=$img --image-pull-policy=IfNotPresent --restart=Never --command -- sh -c "sleep 6; nc -z -w 3 $host $port && echo OPEN || echo CLOSED" > /dev/null
  for _ in $(seq 60); do ph="$(k -n "$ns" get pod "$name" -o jsonpath='{.status.phase}')"; [ "$ph" = Succeeded ] || [ "$ph" = Failed ] && break; sleep 1; done
  out="$(k -n "$ns" logs "$name" 2>/dev/null)"; k -n "$ns" delete pod "$name" --wait=false > /dev/null
  case "$out" in OPEN|CLOSED) echo "$out";; *) echo "ERROR (no answer from the probe pod: phase ${ph:-none}, output ${out:-none})";; esac
}
core_ip="$(kn "$NS_BIZ" get svc qv-core -o jsonpath='{.spec.clusterIP}')"; db_ip="$(kn "$NS_BIZ" get svc qv-business-db-rw -o jsonpath='{.spec.clusterIP}')"
# probe runs in $(...): its own bad() cannot reach this shell, so ERROR is checked here
p="$(probe "$GNS" "$core_ip" 8443)"; [ "$p" = OPEN ] || bad "control: $GNS cannot reach the core's port ($p): the refusals below would prove nothing"
p="$(probe "$GNS" "$db_ip" 5432)"; [ "$p" = CLOSED ] || bad "$GNS reached the business database, or the probe failed ($p)"
k create namespace "$OTHER" --dry-run=client -o yaml | k apply -f - > /dev/null
p="$(probe "$OTHER" "$core_ip" 8443)"; [ "$p" = CLOSED ] || bad "namespace $OTHER reached the core's port (only $GNS may), or the probe failed ($p)"
echo "gate case: $((SECONDS - t0)) s"
exit $rc
