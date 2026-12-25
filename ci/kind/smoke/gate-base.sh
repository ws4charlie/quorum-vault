#!/usr/bin/env bash
# Case: kind-gate's Base mainnet mode (ci/kind/gate.sh --chain base, gate-base.sh) against a stand-in: an anvil in its own namespace (deps/base-sim.yaml) with a
# private chain id (lib.sh QV_KIND_BASE_SIM_CHAIN_ID, never Base's) and the EIP-3009 mock at Circle's Base address under the real token's name "USD Coin".
# What it shares with base-sepolia mode (idempotence, the network, Reconcile, the zone's refusals) is the gate-sepolia case's; here is what is new:
#   1. gate.sh reads and checks the token before any key; onboards with keyset hot-main-1, release qv-business-base; the stand-in's key is never marked mainnet
#   2. a transfer by "the human" is booked; a payment signs and mines; 0.050001 USDC is refused
#   3. kind-gate-pause: a complete, valid request is refused by the zone (kid_unknown); so it stays after the gateway's and the cosigners' pods and guard databases
#      restart, and after another kind-gate; kind-gate-resume: the same request signs
#   4. kind-gate-backup and -check of the kept key; a wrong passphrase and a damaged file are refused; a restore of the file gives the same key files, marked paused
# Not here (they need a node restart or a second cluster; done by hand): the pause over a node restart, the restore into a new cluster.
. "$(dirname "${BASH_SOURCE[0]}")/wd-lib.sh"; set +e
rc=0; bad() { echo "FAIL: $*"; rc=1; }
GNS=agentgate POD=kind-gate-base img=nginx:1.27-alpine SIMNS=qv-base-sim REL=qv-business-base
d="$WORK/gate-base-smoke"; rm -rf "${WORK:?}/gate-base-smoke"; mkdir -p "$d"; chmod 700 "$d"
# the keep dir and the backup are outside the repository (their rule); test keys on a private chain id, deleted at the end
kd="$(mktemp -d)"; kd="$(cd -P "$kd" && pwd -P)"
export QV_KIND_BASE_SIM_KEEP=1 QV_KIND_KEEP_DIR="$kd/keep"
trap 'wd_down; kn "$GNS" delete pod "$POD" --wait=false >/dev/null 2>&1; kn "$GNS" delete secret kind-gate-base-out kind-gate-base-key >/dev/null 2>&1; rm -rf "${WORK:?}/gate-base-smoke" "${kd:?}"' EXIT
t0=$SECONDS

echo "-- the stand-in chain"
sed "s/@QV_KIND_BASE_SIM_CHAIN_ID@/$QV_KIND_BASE_SIM_CHAIN_ID/g" ci/kind/deps/base-sim.yaml | kind_requests | k apply -f - > /dev/null
kn "$SIMNS" rollout status deploy/base --timeout=180s > /dev/null || { bad "the stand-in did not start"; exit 1; }
fwd P_SIM "$SIMNS" svc/base 8545
go build -o "$d/kindgate" ./ci/kind/tools/kindgate || { bad "build kindgate"; exit 1; }
CGO_ENABLED=0 GOOS=linux GOARCH="$(arch)" go build -o "$d/kindgatepay" ./ci/kind/tools/kindgatepay || { bad "build kindgatepay"; exit 1; }
sim() { "$d/kindgate" simchain -chain base -rpc "http://127.0.0.1:$P_SIM" "$@"; }
( umask 077; echo "http://base.$SIMNS.svc:8545" > "$d/rpc_url" )
"$d/kindgate" keygen -out "$d/key" || { bad "keygen"; exit 1; }
KID="kind-base-$(date +%s)"
gate() { ci/kind/gate.sh --chain base --pubkey "$d/key/gate.pub" --kid "$KID" --namespace "$GNS" --out "$d/out" --rpc-url-file "$d/rpc_url"; }
if [ ! -e "$WORK/gate/hot-main-1.json" ] && ! kn "$SIMNS" get cm token-made > /dev/null 2>&1; then   # a fresh lane, as in CI
  gate > "$d/run0.log" 2>&1 && bad "gate.sh ran with no contract at the USDC address"
  grep -q "no contract at" "$d/run0.log" && [ ! -e "$WORK/gate/hot-main-1.json" ] || bad "no contract: not refused before a key: $(tail -2 "$d/run0.log")"
fi
sim || { bad "simchain"; exit 1; }
kn "$SIMNS" create cm token-made > /dev/null 2>&1

echo "-- onboard; the human's transfer; the books"
gate > "$d/run1.log" 2>&1 || { cat "$d/run1.log"; bad "gate.sh failed"; exit 1; }
grep -E "^token:|holds" "$d/run1.log"
W="$(cat "$d/out/wallet_address")"
[ "$(jq -r .keyset "$WORK/gate/hot-main-1.json")" = hot-main-1 ] || bad "Gate's keyset is not hot-main-1"
[ "$(cat "$d/out/chain_id")" = "$QV_KIND_BASE_SIM_CHAIN_ID" ] || bad "chain_id is $(cat "$d/out/chain_id")"
[ "$(cat "$QV_KIND_KEEP_DIR/chain")" = base-stand-in ] && [ ! -e "$WORK/gate/real-chain-base" ] || bad "the stand-in's key carries the mainnet mark"
[ "$(k get namespace "$NS_SIGN" -o json | jq -r '.metadata.annotations["quorumvault.io/gate-key-mode"]')" = base-stand-in ] || bad "the cluster is not marked base-stand-in"
sim -to "$W" -amount 1000000 2> "$d/fund.log" || { cat "$d/fund.log"; bad "the human's transfer"; }
cat "$d/fund.log"; sent="$(sed -n 's/.*the human sent \([0-9]*\) USDC.*/\1/p' "$d/fund.log")"
gate > "$d/run2.log" 2>&1 || { cat "$d/run2.log"; bad "the second gate.sh failed"; }
grep "books:" "$d/run2.log"
[ -z "$sent" ] || grep -q "books: $sent USDC base units on hot:qv-us/base/USDC/hot/omnibus/1" "$d/run2.log" || bad "the transfer ($sent) was not booked on Gate's shard"
grep -q "nothing to apply" "$d/run2.log" || bad "the second run applied a gate setting again"

echo "-- pay from a pod in $GNS with only the output files"
kn "$GNS" delete pod "$POD" --ignore-not-found --wait=true --timeout=120s > /dev/null
kn "$GNS" delete secret kind-gate-base-out kind-gate-base-key --ignore-not-found > /dev/null
kn "$GNS" create secret generic kind-gate-base-out --from-file="$d/out" > /dev/null
kn "$GNS" create secret generic kind-gate-base-key --from-file=gate.key="$d/key/gate.key" > /dev/null
jq -n --arg ns "$GNS" --arg n "$POD" --arg img "$img" '{apiVersion:"v1",kind:"Pod",metadata:{name:$n,namespace:$ns,labels:{app:"kind-gate-smoke"}},
  spec:{restartPolicy:"Never",automountServiceAccountToken:false,containers:[{name:"gate",image:$img,imagePullPolicy:"IfNotPresent",command:["sleep","1800"],
    volumeMounts:[{name:"out",mountPath:"/out",readOnly:true},{name:"key",mountPath:"/gate",readOnly:true}]}],
  volumes:[{name:"out",secret:{secretName:"kind-gate-base-out",defaultMode:256}},{name:"key",secret:{secretName:"kind-gate-base-key",defaultMode:256}}]}}' | k apply -f - > /dev/null
kn "$GNS" wait --for=condition=Ready "pod/$POD" --timeout=90s > /dev/null || bad "the Gate pod did not start"
kn "$GNS" cp "$d/kindgatepay" "$POD:/tmp/kindgatepay" > /dev/null && kn "$GNS" exec "$POD" -- chmod 755 /tmp/kindgatepay || bad "copy kindgatepay into the pod"
pay() { kn "$GNS" exec "$POD" -- /tmp/kindgatepay -out /out -key /gate/gate.key -kid "$KID" "$@"; }
pays() { # WHEN: 0.01 USDC is signed by the wallet's key and mines
  local r; r="$(pay -amount 10000)" && [ "$(jq -r .recovered <<< "$r" 2>/dev/null | tr A-Z a-z)" = "$(tr A-Z a-z <<< "$W")" ] && echo "$1: signed, tx $(jq -r .tx <<< "$r")" || bad "$1: the payment failed: $r"; }
refuses() { local r; r="$(pay -amount 10000 -refuse paused 2>&1)" && echo "$1: refused: $r" || bad "$1: a valid request was not refused as paused: $r"; }
pays "before the pause"
r="$(pay -amount 50001 2>&1)" && bad "0.050001 USDC was signed"
grep -q '"code":"fast_lane_cap"' <<< "$r" && echo "0.050001 USDC refused: $(grep -o '"message":"[^"]*"' <<< "$r")" || bad "0.050001 USDC: refused for another reason: $r"

echo "-- pause"
make -s kind-gate-pause > "$d/pause.log" 2>&1 || { cat "$d/pause.log"; bad "kind-gate-pause failed"; }
grep PAUSED "$d/pause.log"
refuses "paused"
gate > "$d/run3.log" 2>&1 || { cat "$d/run3.log"; bad "kind-gate on a paused lane failed"; }
grep -q "^PAUSED: the Gate wallet signs nothing" "$d/run3.log" && grep -q "nothing to apply" "$d/run3.log" || bad "kind-gate on a paused lane did not keep the pause: $(tail -3 "$d/run3.log")"
refuses "after another kind-gate"
# the gateway, the pods of parties B and C (each cosigner runs in its party's pod), and the three guard databases that hold the setting
kn "$NS_SIGN" rollout restart deploy/qv-signing-core-gateway > /dev/null || bad "restart the gateway"
kn "$NS_B" rollout restart statefulset/qv-party-b > /dev/null || bad "restart party B and its cosigner"
kn "$NS_C" rollout restart statefulset/qv-party-c > /dev/null || bad "restart party C and its cosigner"
# 60 s to stop, all three at once: a cosigner that reconnects first holds a clean stop for the cluster's smartShutdownTimeout, 180 s
pids=()
for ns in $NS_SIGN $NS_B $NS_C; do kn "$ns" delete pod -l cnpg.io/cluster=qv-guard --grace-period=60 --wait=true --timeout=120s > /dev/null & pids+=("$!"); done
for p in "${pids[@]}"; do wait "$p" || bad "restart the guard databases"; done
for ns in $NS_SIGN $NS_B $NS_C; do
  for _ in $(seq 60); do [ -n "$(kn "$ns" get pod -l cnpg.io/cluster=qv-guard -o name)" ] && break; sleep 2; done
  kn "$ns" wait --for=condition=Ready pod -l cnpg.io/cluster=qv-guard --timeout=180s > /dev/null || bad "the guard database in $ns is not back"
done
kn "$NS_SIGN" rollout status deploy/qv-signing-core-gateway --timeout=180s > /dev/null || bad "the gateway is not back"
kn "$NS_B" rollout status statefulset/qv-party-b --timeout=240s > /dev/null || bad "party B is not back"
kn "$NS_C" rollout status statefulset/qv-party-c --timeout=240s > /dev/null || bad "party C is not back"
refuses "after the gateway, the cosigners and their guard databases restarted"
make -s kind-gate-resume > "$d/resume.log" 2>&1 || { cat "$d/resume.log"; bad "kind-gate-resume failed"; }
grep RESUMED "$d/resume.log"
pays "after the resume"
r="$(make -s kind-gate-resume 2> /dev/null)"; grep -q "not paused: nothing to resume" <<< "$r" || bad "a second resume did something: $r"

echo "-- backup"
( umask 077; openssl rand -hex 16 > "$kd/pass"; openssl rand -hex 16 > "$kd/other" )
export PASSPHRASE_FILE="$kd/pass"
make -s kind-gate-backup OUT="$kd/wallet.backup" || bad "kind-gate-backup failed"
[ "$(file_mode "$kd/wallet.backup")" = 600 ] || bad "the backup is not 0600"
make -s kind-gate-backup-check IN="$kd/wallet.backup" > "$d/check.log" 2>&1 || bad "kind-gate-backup-check failed"
cat "$d/check.log"
grep -qi "OK: the backup is the key of wallet $W" "$d/check.log" && [ "$(grep -c '^party [abc]: OK: backup of keyset hot-main-1' "$d/check.log")" = 3 ] || bad "the check did not prove the wallet and its three shares"
# not in a pipe with grep: pipefail (lib.sh) would take the refusal wanted here for a failure of the check
r="$(PASSPHRASE_FILE="$kd/other" make -s kind-gate-backup-check IN="$kd/wallet.backup" 2>&1)" && bad "a wrong passphrase was accepted"
grep -q "a wrong passphrase" <<< "$r" || bad "a wrong passphrase: refused for another reason: $r"
jq -c '.ct |= .[0:40] + (if .[40:41] == "A" then "B" else "A" end) + .[41:]' "$kd/wallet.backup" > "$kd/damaged"
r="$(make -s kind-gate-backup-check IN="$kd/damaged" 2>&1)" && bad "a damaged file was accepted"
grep -q "the file is damaged" <<< "$r" || bad "a damaged file: refused for another reason: $r"
QV_KIND_KEEP_DIR="$kd/keep2" make -s kind-gate-restore IN="$kd/wallet.backup" > "$d/restore.log" 2>&1 || { cat "$d/restore.log"; bad "kind-gate-restore failed"; }
for f in hot-main-1.json hot-main-1-a.backup hot-main-1-b.backup hot-main-1-c.backup recovery.private recovery.public wallet_id chain; do cmp -s "$kd/keep/$f" "$kd/keep2/$f" || bad "the restored $f differs"; done
[ -e "$kd/keep2/paused" ] || bad "a restored keep dir is not marked paused"
echo "gate-base case: $((SECONDS - t0)) s"
exit $rc
