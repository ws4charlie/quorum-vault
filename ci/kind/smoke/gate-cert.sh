#!/usr/bin/env bash
# Case: a Gate's client certificate from its own CSR (V12), against the lane's OpenBao and core. With a Gate onboarded by gate.sh (its wallet belongs to the legacy client):
#   1. Gate makes a key and a CSR locally (openssl); the Vault never sees the key
#   2. refusals first: a CSR with a DNS SAN, another URI SAN, an RSA key or a private key in it is a 400 when the flow is created; an unregistered slug fails the flow at validate
#   3. the worker's OpenBao token: it can sign with the role gate-client for agentgate-<slug> and for nothing else (admin, core, other roles, policies are refused by OpenBao itself)
#   4. the flow gate_cert for the registered client agentgate-kindcert: the certificate has ONLY the SAN spiffe://quorumvault/business/agentgate-kindcert, client authentication,
#      Gate's key, about 30 days, and verifies against the business authority; the console's health shows the client with its days left BEFORE its first call; the audit trail has
#      console.cert.issued; the same flow again (same Idempotency-Key) issues nothing new
#   5. the signing API with the NEW certificate and a token of the client (gate_client flow): the TLS layer takes it (the name came from the registry, no config edit) and the request
#      reaches the registry's binding check (403 wallet_not_gate_governed: the wallet is the legacy client's), which is where V10's checks keep their hold
#   6. a certificate for a slug nobody registered (signed straight from OpenBao) is refused at the TLS layer; the legacy business/agentgate certificate still pays (gate case)
#   7. names the role's glob lets through (agentgate-a/b, agentgate-x.evil.com): OpenBao signs them for the worker's token, and the CORE refuses their certificates at the TLS layer
#   Also: only a console-admin starts gate_cert (an operator gets 403); the worker's OpenBao token is periodic and renews itself; a second gate_cert for the Gate right after the first is refused
. "$(dirname "${BASH_SOURCE[0]}")/wd-lib.sh"; set +e
rc=0; bad() { echo "FAIL: $*"; rc=1; }
chart=deploy/helm/qv-business   # its values: lib.sh biz_values (values-kind.yaml and the lane's overlays)
RUN="$(date +%s)"   # a slug per run: the Gate client in Keycloak is made for one delivery target (a second run on one cluster makes its own)
GNS=agentgate POD=kind-gate-cert-smoke img=nginx:1.27-alpine SLUG="kc$RUN" GHOST=kindghost
d="$WORK/gate-cert-smoke"; rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
PFS=()
REL0="$(rel_revs "$NS_BIZ/qv-business")"   # the release as the case found it: rolled back to at the end
trap 'for p in "${PFS[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null; done; wd_down; kn "$GNS" delete pod "$POD" --wait=false >/dev/null 2>&1; kn "$GNS" delete secret kind-cert-out kind-cert-key >/dev/null 2>&1; rm -f "$WORK/values-business-zgate-cert.yaml"; rel_rollback "$REL0"; rm -rf "$d"' EXIT
t0=$SECONDS
go run ./ci/kind/tools/kindgate keygen -out "$d/key" || { bad "keygen"; exit 1; }
KID="kind-cert-$RUN"
echo "-- onboard Gate (the wallet, Gate's key and the legacy client)"
ci/kind/gate.sh --pubkey "$d/key/gate.pub" --kid "$KID" --namespace "$GNS" --fund 1000000 --out "$d/out" || { bad "gate.sh failed"; exit 1; }
G="$WORK/gate"

echo "-- the core takes the new client as a service client (chart overlay); register the Gate client (dev tool, as the registry's operator)"
printf 'oidc: { serviceClients: "agentgate,agentgate-%s" }\n' "$SLUG" > "$WORK/values-business-zgate-cert.yaml"
hm upgrade --install qv-business $chart -n "$NS_BIZ" $(biz_values) $(trust_args "$NS_BIZ") --wait --timeout 6m > /dev/null || { bad "helm upgrade"; exit 1; }
for x in core worker; do kn "$NS_BIZ" rollout status deploy/qv-business-$x --timeout=180s > /dev/null; done
pf_start "$NS_BIZ" svc/qv-business-db-rw 5432; PFS+=("$PF_PID"); P_DB="$PF_PORT"
for f in tls.crt tls.key ca.crt; do kn "$NS_BIZ" get secret qv-core-tls -o jsonpath="{.data.${f//./\\.}}" | base64 -d > "$d/core-$f"; done; chmod 600 "$d/core-tls.key"
DSN="postgres://qv_core@localhost:$P_DB/quorumvault?sslmode=verify-full&sslrootcert=$d/core-ca.crt&sslcert=$d/core-tls.crt&sslkey=$d/core-tls.key"
QV_ENV=dev go run ./cmd/qv-gate -config "$G/custody.json" -dsn "$DSN" -org tenant-kind-smoke register-client -slug "$SLUG" || { bad "register-client"; exit 1; }

echo "-- console login (console-operator-1: refused for gate_cert; console-admin-1: starts it)"
CR=http://localhost:5173/callback CORG=tenant-kind-smoke ISS=https://keycloak.localhost:8443/realms/quorumvault OUT="$d/console"
ci/kind/console.sh --redirects "$CR" --org "$CORG" --out "$OUT" > "$d/console.log" 2>&1 || { cat "$d/console.log"; bad "console.sh failed"; exit 1; }
pf_start "$NS_BIZ" svc/keycloak 8443; PFS+=("$PF_PID"); P_KC="$PF_PORT"
pf_start "$NS_BIZ" svc/qv-business-core 8443; PFS+=("$PF_PID"); P_CORE="$PF_PORT"
R1="$CR"; . "$(dirname "${BASH_SOURCE[0]}")/console-lib.sh"
pwfile console-operator-1
login console-operator-1 "$R1" && [ "$(exchange "$VERIFIER")" = 200 ] || { bad "could not log in as console-operator-1"; exit 1; }
jq -r '"Authorization: Bearer " + .access_token' "$d/tok.json" > "$d/auth.h"; cp "$d/auth.h" "$d/auth-op.h"
con() { curl -sS --cacert "$S/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -H @"$d/auth.h" "$@"; }
API=https://qv-core.qv.svc:8443/console/v1
flow() { # BODY KEY -> $d/flow-<key>.json, http code in $FCODE; waits for succeeded|failed when created
  local id st
  FCODE="$(con -o "$d/flow-$2.json" -w '%{http_code}' -H "Idempotency-Key: gate-cert-$RUN-$2" -H 'Content-Type: application/json' -d "$1" "$API/flows")"
  { [ "$FCODE" = 201 ] || [ "$FCODE" = 200 ]; } || return 0
  id="$(jq -r .id "$d/flow-$2.json")"
  for _ in $(seq 1 40); do
    con -o "$d/flow-$2.json" "$API/flows/$id"; st="$(jq -r .status "$d/flow-$2.json")"
    [ "$st" = succeeded ] || [ "$st" = failed ] && break
    sleep 3
  done
}
body() { jq -nc --arg s "$1" --rawfile c "$2" '{kind:"gate_cert", params:{slug:$s, csr_pem:$c}}'; }

echo "-- 1. Gate's key and CSR, made here (the Vault never sees the key)"
openssl ecparam -name prime256v1 -genkey -noout -out "$d/gate-tls.key" 2>/dev/null && chmod 600 "$d/gate-tls.key"
openssl req -new -key "$d/gate-tls.key" -subj "/CN=gate" -out "$d/ok.csr" 2>/dev/null || { bad "openssl req"; exit 1; }
# an operator may not start gate_cert (a console-admin only); then the admin logs in for the rest (gate_client is the operator's)
flow "$(body "$SLUG" "$d/ok.csr")" op
[ "$FCODE" = 403 ] || bad "a console-operator started gate_cert: $FCODE $(head -c 200 "$d/flow-op.json")"
cp "$d/auth.h" "$d/auth-operator.h"
pwfile console-admin-1
login console-admin-1 "$R1" && [ "$(exchange "$VERIFIER")" = 200 ] || { bad "could not log in as console-admin-1"; exit 1; }
jq -r '"Authorization: Bearer " + .access_token' "$d/tok.json" > "$d/auth.h"

echo "-- 2. refusals"
openssl req -new -key "$d/gate-tls.key" -subj "/CN=gate" -addext "subjectAltName=DNS:qv-core" -out "$d/dns.csr" 2>/dev/null
openssl req -new -key "$d/gate-tls.key" -subj "/CN=gate" -addext "subjectAltName=URI:spiffe://quorumvault/business/admin" -out "$d/uri.csr" 2>/dev/null
openssl genrsa -out "$d/rsa.key" 2048 2>/dev/null; openssl req -new -key "$d/rsa.key" -subj "/CN=gate" -out "$d/rsa.csr" 2>/dev/null
cat "$d/ok.csr" "$d/gate-tls.key" > "$d/withkey.csr"
for c in dns uri rsa withkey; do
  flow "$(body "$SLUG" "$d/$c.csr")" "bad-$c"
  [ "$FCODE" = 400 ] || bad "a CSR with $c was not refused when the flow was created: $FCODE $(head -c 300 "$d/flow-bad-$c.json")"
done
flow "$(body "$GHOST" "$d/ok.csr")" ghost
jq -e '.status == "failed" and .steps[0].error_code == "client_not_registered"' "$d/flow-ghost.json" > /dev/null || bad "an unregistered slug: $(jq -c '{status, steps: [.steps[] | {name,status,error_code}]}' "$d/flow-ghost.json")"

echo "-- 3. the worker's OpenBao token signs for agentgate-* and nothing else"
pf_start "$NS_PKI" svc/openbao 8200; PFS+=("$PF_PID"); P_BAO="$PF_PORT"
( umask 077; kn "$NS_BIZ" get secret qv-gate-cert-signer -o jsonpath='{.data.token}' | base64 -d > "$d/bao.token"; printf 'X-Vault-Token: %s\n' "$(cat "$d/bao.token")" > "$d/bao.h" )
bao() { curl -sS -o "$d/bao.out" -w '%{http_code}' --cacert "$S/bao-tls.crt" --connect-to "openbao:8200:127.0.0.1:$P_BAO" -H @"$d/bao.h" -H 'Content-Type: application/json' "$@"; }
sign() { jq -nc --rawfile c "$d/ok.csr" --arg cn "$1" --arg u "$2" '{csr:$c, common_name:$cn, uri_sans:$u, ttl:"1h", format:"pem"}' | bao -d @- "https://openbao:8200/v1/pki-business/sign/$3"; }
[ "$(sign agentgate-probe spiffe://quorumvault/business/agentgate-probe gate-client)" = 200 ] || bad "the worker's token cannot sign agentgate-probe with the role gate-client: $(head -c 300 "$d/bao.out")"
for u in admin core guardian agentgate worker; do
  c="$(sign "$u" "spiffe://quorumvault/business/$u" gate-client)"
  if { [ "$c" != 400 ] && [ "$c" != 403 ]; } || grep -q '"certificate"' "$d/bao.out"; then bad "the role gate-client signed the non-Gate name $u (HTTP $c)"; fi
done
c="$(sign admin spiffe://quorumvault/business/admin admin-business)"; [ "$c" = 403 ] || bad "the worker's token signed with the role admin-business (HTTP $c)"
c="$(sign core spiffe://quorumvault/business/core business-cluster)"; [ "$c" = 403 ] || bad "the worker's token signed with the role business-cluster (HTTP $c)"
c="$(bao "https://openbao:8200/v1/sys/policies/acl")"; [ "$c" = 403 ] || bad "the worker's token lists policies (HTTP $c)"
c="$(bao "https://openbao:8200/v1/pki-business/config/ca")"; [ "$c" = 403 ] || [ "$c" = 404 ] || bad "the worker's token reads the CA config (HTTP $c)"

echo "-- 4. the flow gate_cert"
flow "$(body "$SLUG" "$d/ok.csr")" a
FLOW_A="$(jq -r .id "$d/flow-a.json")"
jq -e '.status == "succeeded" and ([.steps[] | .name] == ["validate","issue","record"])' "$d/flow-a.json" > /dev/null || { bad "the flow: $(jq -c '{status, steps: [.steps[] | {name,status,error_code,error_msg}]}' "$d/flow-a.json")"; exit 1; }
jq -r '.steps[1].result.cert_pem' "$d/flow-a.json" > "$d/gate-tls.crt"
jq -e --arg c "spiffe://quorumvault/business/agentgate-$SLUG" '.steps[1].result | .client == $c and (.serial | length > 0) and (.not_after | length > 0)' "$d/flow-a.json" > /dev/null || bad "the result: $(jq -c '.steps[1].result | del(.cert_pem, .ca_chain_pem)' "$d/flow-a.json")"
grep -q "PRIVATE KEY" "$d/flow-a.json" && bad "private key material in the flow answer"
txt="$(openssl x509 -in "$d/gate-tls.crt" -noout -text 2>/dev/null)"
san="$(sed -n '/Subject Alternative Name/{n;p;}' <<< "$txt" | tr -d ' ')"
[ "$san" = "URI:spiffe://quorumvault/business/agentgate-$SLUG" ] || bad "the certificate's SAN is '$san', want only the identity"
grep -q "TLS Web Client Authentication" <<< "$txt" && ! grep -q "TLS Web Server Authentication" <<< "$txt" || bad "the certificate's usage is not client authentication only"
grep -q "CA:TRUE" <<< "$txt" && bad "the certificate is a CA"
[ "$(openssl x509 -in "$d/gate-tls.crt" -noout -pubkey | openssl md5)" = "$(openssl pkey -in "$d/gate-tls.key" -pubout | openssl md5)" ] || bad "the certificate is for another key than Gate's"
openssl verify -CAfile "$S/ca-business.crt" "$d/gate-tls.crt" > /dev/null 2>&1 || bad "the certificate does not verify against the business authority"
days="$(( ($(date -d "$(openssl x509 -in "$d/gate-tls.crt" -noout -enddate | cut -d= -f2)" +%s 2>/dev/null || date -j -f '%b %e %T %Y %Z' "$(openssl x509 -in "$d/gate-tls.crt" -noout -enddate | cut -d= -f2)" +%s) - $(date +%s)) / 86400 ))"
[ "$days" -ge 29 ] && [ "$days" -le 30 ] || bad "the certificate lives $days days, want about 30"
echo "certificate: $(openssl x509 -in "$d/gate-tls.crt" -noout -subject -dates | tr '\n' ' ') (SAN $san)"
# the console's health shows the client with its days left before it has called
ok=""
for _ in $(seq 1 12); do
  c="$(con -o "$d/health.json" -w '%{http_code}' "$API/health")"
  if [ "$c" = 200 ] && jq -e --arg n "spiffe://quorumvault/business/agentgate-$SLUG" '.gate_clients | any(.client == $n and .days_left >= 29)' "$d/health.json" > /dev/null; then ok=1; break; fi; sleep 3
done
[ -n "$ok" ] || bad "health does not show agentgate-$SLUG with its days left before its first call: $(jq -c .gate_clients "$d/health.json")"
# the audit event, and the same flow again issues nothing new
kn "$NS_BIZ" logs deploy/qv-business-worker --since=10m > "$d/worker.log" 2>&1
flow "$(body "$SLUG" "$d/ok.csr")" a
[ "$FCODE" = 200 ] && [ "$(jq -r .id "$d/flow-a.json")" = "$FLOW_A" ] || bad "the same Idempotency-Key did not return the same flow ($FCODE)"
grep -q "PRIVATE KEY" "$d/worker.log" && bad "private key material in the worker's log"
# a second gate_cert for the same Gate right after: refused (rate limit, default 10 minutes)
openssl req -new -key "$d/gate-tls.key" -subj "/CN=gate" -out "$d/second.csr" 2>/dev/null
flow "$(body "$SLUG" "$d/second.csr")" second
jq -e '.status == "failed" and .steps[0].error_code == "cert_rate_limited"' "$d/flow-second.json" > /dev/null || bad "a second gate_cert right after the first: $(jq -c '{status, steps: [.steps[] | {name,status,error_code}]}' "$d/flow-second.json")"
# the worker's OpenBao token is periodic and renewable, and the policy lets it renew itself
c="$(bao -X POST -d '{}' "https://openbao:8200/v1/auth/token/renew-self")"
{ [ "$c" = 200 ] && jq -e '.auth.renewable == true and .auth.lease_duration >= 2592000' "$d/bao.out" > /dev/null; } || bad "the worker's OpenBao token is not a periodic renewable token that can renew itself (HTTP $c): $(head -c 200 "$d/bao.out")"

echo "-- 5. the signing API with the new certificate and a token of the client"
go build -o "$d/qv-seal" ./cmd/qv-seal || { bad "build qv-seal"; exit 1; }
pub="$("$d/qv-seal" keygen -out "$d/seal.key")"
flow "$(jq -nc --arg s "$SLUG" --arg k "$pub" '{kind:"gate_client", params:{slug:$s, delivery:{mode:"sealed", sealed_public_key:$k}}}')" client
jq -e '.status == "succeeded"' "$d/flow-client.json" > /dev/null || { bad "the gate_client flow: $(jq -c '.steps[] | {status,error_code,error_msg}' "$d/flow-client.json")"; exit 1; }
jq -r '.steps[0].result.delivery.sealed' "$d/flow-client.json" > "$d/blob"
( umask 077; "$d/qv-seal" open -key "$d/seal.key" -in "$d/blob" -out "$d/client_secret.nl" 2> "$d/open.err" && tr -d '\n' < "$d/client_secret.nl" > "$d/client_secret" ) || { bad "qv-seal open"; exit 1; }
mkdir -p "$d/out2"; cp "$d"/out/* "$d/out2/" 2>/dev/null
cp "$d/gate-tls.crt" "$d/out2/tls.crt"; cp "$d/gate-tls.key" "$d/out2/tls.key"; printf '%s' "agentgate-$SLUG" > "$d/out2/client_id"; cp "$d/client_secret" "$d/out2/client_secret"; chmod 600 "$d/out2"/*
CGO_ENABLED=0 GOOS=linux GOARCH="$(arch)" go build -o "$d/kindgatepay" ./ci/kind/tools/kindgatepay || bad "build kindgatepay"
start_pod() { # OUTDIR: a Gate pod with ONLY that output directory and Gate's key (a Secret volume is not refreshed at once: a new pod per set of files)
  kn "$GNS" delete pod "$POD" --ignore-not-found --wait=true --timeout=120s > /dev/null
  kn "$GNS" delete secret kind-cert-out kind-cert-key --ignore-not-found > /dev/null
  kn "$GNS" create secret generic kind-cert-out --from-file="$1" > /dev/null
  kn "$GNS" create secret generic kind-cert-key --from-file=gate.key="$d/key/gate.key" > /dev/null
  jq -n --arg ns "$GNS" --arg n "$POD" --arg img "$img" '{apiVersion:"v1",kind:"Pod",metadata:{name:$n,namespace:$ns,labels:{app:"kind-gate-smoke"}},
    spec:{restartPolicy:"Never",automountServiceAccountToken:false,containers:[{name:"gate",image:$img,imagePullPolicy:"IfNotPresent",command:["sleep","600"],
      volumeMounts:[{name:"out",mountPath:"/out",readOnly:true},{name:"key",mountPath:"/gate",readOnly:true}]}],
    volumes:[{name:"out",secret:{secretName:"kind-cert-out",defaultMode:256}},{name:"key",secret:{secretName:"kind-cert-key",defaultMode:256}}]}}' | k apply -f - > /dev/null
  kn "$GNS" wait --for=condition=Ready "pod/$POD" --timeout=90s > /dev/null || bad "the Gate pod did not start"
  kn "$GNS" cp "$d/kindgatepay" "$POD:/tmp/kindgatepay" > /dev/null && kn "$GNS" exec "$POD" -- chmod 755 /tmp/kindgatepay || bad "copy kindgatepay into the pod"
}
start_pod "$d/out2"
pay() { kn "$GNS" exec "$POD" -- /tmp/kindgatepay -out /out -key /gate/gate.key -kid "$KID" "$@"; }
r="$(pay -refuse binding)" && echo "new certificate, token of the client, the legacy client's wallet: $r" || bad "the call with the new certificate did not reach the registry's binding check: $r"

echo "-- 6. a certificate for an unregistered slug is refused at the TLS layer"
openssl req -new -key "$d/gate-tls.key" -subj "/CN=gate" -out "$d/ghost.csr" 2>/dev/null
jq -nc --rawfile c "$d/ghost.csr" --arg cn "agentgate-$GHOST" --arg u "spiffe://quorumvault/business/agentgate-$GHOST" '{csr:$c, common_name:$cn, uri_sans:$u, ttl:"1h", format:"pem"}' | bao -d @- "https://openbao:8200/v1/pki-business/sign/gate-client" > /dev/null
jq -r .data.certificate "$d/bao.out" > "$d/ghost.crt"
[ -s "$d/ghost.crt" ] && [ "$(head -c 10 "$d/ghost.crt")" = "-----BEGIN" ] || bad "could not sign the unregistered slug's certificate"
mkdir -p "$d/out3"; cp "$d/out2"/* "$d/out3/"; cp "$d/ghost.crt" "$d/out3/tls.crt"; chmod 600 "$d/out3"/*
start_pod "$d/out3"
r="$(pay -refuse tls-refused)" && echo "unregistered slug: $r" || bad "a certificate for an unregistered slug was not refused at the TLS layer: $r"
echo "-- 7. names the role's glob lets through: the core refuses their certificates"
# the role's allowed_uri_sans is a glob: OpenBao's * matches / and . too, so it signs these for the worker's token; what keeps them out is the core (IsGateCertName and the registry)
odd=0
for name in "agentgate-a/b" "agentgate-x.evil.com"; do
  case "$name" in *"/"*) n="agentgate-a-b"; uri="spiffe://quorumvault/business/$name" ;; *) n="$name"; uri="spiffe://quorumvault/business/$name" ;; esac
  c="$(jq -nc --rawfile c "$d/ghost.csr" --arg cn "$n" --arg u "$uri" '{csr:$c, common_name:$cn, uri_sans:$u, ttl:"1h", format:"pem"}' | bao -d @- "https://openbao:8200/v1/pki-business/sign/gate-client")"
  if [ "$c" = 200 ] && [ "$(jq -r .data.certificate "$d/bao.out" | head -c 10)" = "-----BEGIN" ]; then
    echo "OpenBao signed $name for the worker's token (the glob); the core must refuse it"
    jq -r .data.certificate "$d/bao.out" > "$d/odd$odd.crt"; mkdir -p "$d/out-odd$odd"; cp "$d/out2"/* "$d/out-odd$odd/"; cp "$d/odd$odd.crt" "$d/out-odd$odd/tls.crt"; chmod 600 "$d/out-odd$odd"/*
    start_pod "$d/out-odd$odd"
    r="$(pay -refuse tls-refused)" && echo "$name: refused by the core ($r)" || bad "the core did not refuse the certificate for $name: $r"
  else echo "OpenBao refused $name itself (HTTP $c)"; fi
  odd=$((odd + 1))
done
echo "gate-cert case: $((SECONDS - t0)) s"
exit $rc
