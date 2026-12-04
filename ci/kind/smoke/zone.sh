#!/usr/bin/env bash
# Case: the signing zone's status in the console (GET /console/v1/health: signing_zone, guards_setting_version).
#   1. the gateway and both cosigners report: the zone is up, the three Gate setting versions are equal (consistent)
#   2. party B is scaled to 0 (its cosigner stops reporting): cosigner-b shows down within 90 s, the gateway and cosigner-c stay up
#   3. party B is scaled back: cosigner-b is up again and the versions are consistent again
# The cosigners publish their status on their own Kafka topics every 15 s; the worker stores it; "up" means a heartbeat younger than 60 s. The case runs after gate.
. "$(dirname "${BASH_SOURCE[0]}")/wd-lib.sh"; set +e
rc=0; bad() { echo "FAIL: $*"; rc=1; }
d="$WORK/zone-smoke"; rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
PFS=(); STS=""; REPLICAS=""
restore() { [ -z "$STS" ] || kn "$NS_B" scale "$STS" --replicas="${REPLICAS:-1}" > /dev/null 2>&1; }
trap 'restore; for p in "${PFS[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null; done; wd_down; rm -rf "$d"' EXIT
CR=http://localhost:5173/callback CORG=tenant-kind-smoke ISS=https://keycloak.localhost:8443/realms/quorumvault OUT="$d/console"
ci/kind/console.sh --redirects "$CR" --org "$CORG" --out "$OUT" > "$d/console.log" 2>&1 || { cat "$d/console.log"; bad "console.sh failed"; exit 1; }
pf_start "$NS_BIZ" svc/keycloak 8443; PFS+=("$PF_PID"); P_KC="$PF_PORT"
pf_start "$NS_BIZ" svc/qv-business-core 8443; PFS+=("$PF_PID"); P_CORE="$PF_PORT"
R1="$CR"; . "$(dirname "${BASH_SOURCE[0]}")/console-lib.sh"
pwfile console-viewer-1
login console-viewer-1 "$R1" && [ "$(exchange "$VERIFIER")" = 200 ] || { bad "could not log in as console-viewer-1 (form $AUTH_STATUS, login $LOGIN_STATUS)"; exit 1; }
jq -r '"Authorization: Bearer " + .access_token' "$d/tok.json" > "$d/auth.h"
health() { curl -sS --cacert "$WORK/secrets/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -H @"$d/auth.h" -o "$d/health.json" -w '%{http_code}' https://qv-core.qv.svc:8443/console/v1/health; }
# wait SECONDS JQ-CONDITION: until health satisfies the condition
wait_for() { local n="$1" c="$2" i; for ((i = 0; i < n; i += 5)); do [ "$(health)" = 200 ] && jq -e "$c" "$d/health.json" > /dev/null && return 0; sleep 5; done; return 1; }

echo "-- the zone reports: up, three checkers, one setting version"
UP='.signing_zone.up and .signing_zone.gateway.up and ([.signing_zone.cosigners[] | .up] | all) and (.signing_zone.cosigners | length == 2) and .guards_setting_version.consistent'
wait_for 150 "$UP" && echo "zone: $(jq -c '{up: .signing_zone.up, cosigners: [.signing_zone.cosigners[] | {name, up, v: .gate_setting_version}], versions: .guards_setting_version}' "$d/health.json")" \
  || bad "the zone is not up with consistent versions after 150 s: $(jq -c '{signing_zone, guards_setting_version}' "$d/health.json")"
curl -sS --cacert "$WORK/secrets/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -H @"$d/auth.h" -o "$d/gs.json" -w '%{http_code}\n' https://qv-core.qv.svc:8443/console/v1/gate-settings | grep -q '^200$' \
  && jq -e '.version >= 0 and .consistent and (.checkers | length == 3) and (.keys | type == "array")' "$d/gs.json" > /dev/null || bad "/gate-settings is not the setting in force with consistent checkers: $(head -c 400 "$d/gs.json")"

echo "-- the relay (allowed the whole qv. prefix) cannot write a cosigner's status topic (a DENY on qv.zone.status. wins) or the apply topic qv.zone.apply (its own DENY); it still writes an outbox topic"
RS="$(kn "$NS_BIZ" get deploy qv-business-relay -o json | jq -r '.spec.template.spec.volumes[] | select(.name=="tls") | (.secret.secretName // ([.projected.sources[] | select(.secret) | .secret.name][0]))')"
if [ -n "$RS" ] && [ "$RS" != null ]; then
  for f in tls.crt tls.key; do kn "$NS_BIZ" get secret "$RS" -o json | jq -r --arg f "$f" '.data[$f]' | base64 -d | kn "$NS_BIZ" exec -i redpanda-0 -- sh -c "cat > /tmp/relay-$f"; done
  prod() { echo "zone-smoke" | kn "$NS_BIZ" exec -i redpanda-0 -- rpk -X brokers=redpanda:9092 -X tls.enabled=true -X tls.ca=/admin/ca.crt -X tls.cert=/tmp/relay-tls.crt -X tls.key=/tmp/relay-tls.key topic produce "$1" 2>&1; }
  for t in qv.zone.status.cosigner-b qv.zone.status.cosigner-c qv.zone.apply; do
    out="$(prod "$t")"; echo "relay -> $t: $(printf %s "$out" | tr '\n' ' ' | cut -c1-160)"
    printf %s "$out" | grep -qi "AUTHORIZATION" || bad "the relay was not refused on $t: $out"
  done
  out="$(prod qv.withdrawals)"; echo "relay -> qv.withdrawals: $(printf %s "$out" | tr '\n' ' ' | cut -c1-160)"
  printf %s "$out" | grep -qi "Produced to partition" || bad "the relay could not write an outbox topic next to the deny: $out"
  kn "$NS_BIZ" exec redpanda-0 -- rm -f /tmp/relay-tls.crt /tmp/relay-tls.key
else bad "could not find the relay's TLS secret"; fi

echo "-- party B stops: cosigner-b shows down within 90 s"
STS="$(kn "$NS_B" get statefulset -o name | head -1)"; REPLICAS="$(kn "$NS_B" get "$STS" -o jsonpath='{.spec.replicas}')"
[ -n "$STS" ] || { bad "no statefulset in $NS_B"; exit 1; }
kn "$NS_B" scale "$STS" --replicas=0 > /dev/null || bad "could not scale $STS"
t=$SECONDS
wait_for 90 '(.signing_zone.cosigners[] | select(.name == "cosigner-b") | .up | not)' \
  && echo "cosigner-b is down after $((SECONDS - t)) s" || bad "cosigner-b still shows up 90 s after its party stopped"
jq -e '.signing_zone.gateway.up and (.signing_zone.cosigners[] | select(.name == "cosigner-c") | .up)' "$d/health.json" > /dev/null || bad "the gateway or cosigner-c does not show up while only cosigner-b is down: $(jq -c .signing_zone "$d/health.json")"

echo "-- party B is back"
restore
kn "$NS_B" rollout status "$STS" --timeout=300s > /dev/null || bad "$STS did not come back"
wait_for 180 "$UP" && echo "zone: up again after $((SECONDS - t)) s in total" || bad "the zone is not up with consistent versions 180 s after party B came back: $(jq -c '{signing_zone, guards_setting_version}' "$d/health.json")"
exit $rc
