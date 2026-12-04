#!/usr/bin/env bash
# Phase 2 of `make kind-up`: generated secrets, OpenBao (the certificate authority), certificates (qv-certs per namespace), the dependencies, the four charts. Idempotent.
#   ci/kind/install.sh [secrets|pki|certs|deps|charts|policy|all]
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
trace_failures
cd "$QV_KIND_ROOT"
PHASE="${1:-all}"
S="$WORK/secrets"; mkdir -p "$S"; chmod 700 "$S"
rnd() { openssl rand -hex "${1:-16}"; }
# kept across runs of one cluster: a value is made once and then read back
val() { local f="$S/$1"; [ -s "$f" ] || { umask 077; rnd "${2:-16}" > "$f"; }; cat "$f"; }

phase_secrets() {
  log "secrets: passwords, keys (all in $WORK, gitignored)"
  # passwords and keys of the dependencies
  kn "$NS_BIZ" create secret generic keycloak-env --dry-run=client -o yaml \
    --from-literal=KC_BOOTSTRAP_ADMIN_PASSWORD="$(val kc-admin)" --from-literal=QV_TEST_PASSWORD_ALICE="$(val kc-alice)" --from-literal=QV_TEST_PASSWORD_BOB="$(val kc-bob)" \
    --from-literal=QV_TEST_PASSWORD_CAROL="$(val kc-carol)" --from-literal=QV_TEST_PASSWORD_OPS="$(val kc-ops)" --from-literal=QV_KEYCLOAK_GUARDIAN_SECRET="$(val kc-guardian)" \
    --from-literal=QV_KEYCLOAK_IDP_ADMIN_SECRET="$(val kc-idp-admin)" | k apply -f - >/dev/null
  # the worker's IdP adapter: the credential of its own Keycloak client (qv-idp-admin, realm-management roles manage-clients, manage-users, view-realm only), mounted as files
  kn "$NS_BIZ" create secret generic qv-idp-admin --dry-run=client -o yaml --from-literal=client_id=qv-idp-admin --from-literal=client_secret="$(val kc-idp-admin)" | k apply -f - >/dev/null
  # Gate's namespace for k8s_secret delivery: the chart makes the worker's Role there (values-kind.yaml idp.delivery.k8sSecret); the namespace has to exist before the chart is installed
  k create namespace qv-gate-delivery --dry-run=client -o yaml | k apply -f - >/dev/null
  kn "$NS_BIZ" create secret generic seaweedfs-env --dry-run=client -o yaml \
    --from-literal=ROOT_AK="$(val s3-root-ak 10)" --from-literal=ROOT_SK="$(val s3-root-sk 20)" --from-literal=ARC_AK="$(val s3-arc-ak 10)" --from-literal=ARC_SK="$(val s3-arc-sk 20)" | k apply -f - >/dev/null
  kn "$NS_BIZ" create secret generic qv-archive-credentials --dry-run=client -o yaml \
    --from-literal=access-key="$(val s3-arc-ak 10)" --from-literal=secret-key="$(val s3-arc-sk 20)" | k apply -f - >/dev/null
  kn "$NS_BIZ" create secret generic chain-credentials --dry-run=client -o yaml \
    --from-literal=BTC_RPC_USER="qv$(val btc-user 4)" --from-literal=BTC_RPC_PASSWORD="$(val btc-pass 20)" | k apply -f - >/dev/null
  # HSM PIN and security-officer PIN of the gateway's SoftHSM token (signing-core values-kind names the Secret)
  kn "$NS_SIGN" create secret generic qv-gateway-hsm-pin --dry-run=client -o yaml \
    --from-literal=pin="$(val hsm-pin 8 | tr a-f 0-5 | cut -c1-12)" --from-literal=so-pin="$(val hsm-so-pin 8)" | k apply -f - >/dev/null
}

# DNS names the clients dial, per catalog name, per namespace (qv-certs extraDNSNames)
dns_values() {
  local ns="$1" f="$WORK/certs-$1.yaml"
  case "$ns" in
    "$NS_BIZ") cat > "$f" <<Y
extraDNSNames:
  postgres: [qv-business-db-rw, qv-business-db-rw.$NS_BIZ, qv-business-db-rw.$NS_BIZ.svc, qv-business-db-rw.$NS_BIZ.svc.cluster.local]
  temporal-db: [qv-temporal-db-rw, qv-temporal-db-rw.$NS_BIZ.svc]
  kafka: [redpanda.$NS_BIZ, redpanda.$NS_BIZ.svc, redpanda.$NS_BIZ.svc.cluster.local]
  temporal: [temporal-gate, temporal-gate.$NS_BIZ.svc]
  keycloak: [keycloak.localhost, keycloak.$NS_BIZ.svc]
  seaweedfs: [seaweedfs.$NS_BIZ.svc]
  core: [qv-core.$NS_BIZ.svc]
Y
    ;;
    "$NS_SIGN") cat > "$f" <<Y
extraDNSNames:
  signing-db: [qv-guard-rw, qv-guard-rw.$NS_SIGN.svc]
  mpc-party-a: [qv-party-a, qv-party-a.$NS_SIGN.svc]
Y
    ;;
    "$NS_B") cat > "$f" <<Y
extraDNSNames:
  signing-db: [qv-guard-rw, qv-guard-rw.$NS_B.svc]
  mpc-party-b: [qv-party-b, qv-party-b.$NS_B.svc]
Y
    ;;
    "$NS_C") cat > "$f" <<Y
extraDNSNames:
  signing-db: [qv-guard-rw, qv-guard-rw.$NS_C.svc]
  mpc-party-c: [qv-party-c, qv-party-c.$NS_C.svc]
Y
    ;;
  esac
}

# OpenBao, the lane's certificate authority (deps/openbao.yaml): the same flow as production and as compose (scripts/lib-openbao.sh): a root made outside it
# (the lane's work dir: dev only), a child CA per zone made by OpenBao, one role per cluster, and the Kubernetes auth method for cert-manager, one OpenBao role per
# cluster. The anchor of each zone (its own child CA, never the root) is $S/ca-<zone>.crt; the lane's trust bundles and clients use those files.
bao_in_cluster() { # bao_in_cluster <function...>: a port-forward to OpenBao for the duration of the call
  local port pid rc=0
  port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
  k -n "$NS_PKI" port-forward svc/openbao "$port:8200" >/dev/null 2>&1 & pid=$!
  for _ in $(seq 40); do (echo > "/dev/tcp/127.0.0.1/$port") 2>/dev/null && break; sleep 0.5; done
  ( export QV_BAO_NO_COMPOSE=1 QV_BAO_ADDR="https://127.0.0.1:$port" QV_BAO_CACERT="$S/bao-tls.crt" QV_BAO_STATE="$WORK/openbao" QV_PKI_DIR="$WORK/pki-issued" \
    QV_BAO_EXTRA_DNS="$(extra_dns)"
    . "$QV_KIND_ROOT/scripts/lib-openbao.sh"
    bao_ready # unseals if needed and loads the token; the call below uses it
    "$@" ) || rc=$?
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true
  return "$rc"
}
# every DNS name qv-certs adds on top of the catalog's, for the roles of the dev OpenBao (dns_values)
extra_dns() { local ns; for ns in $ALL_NS; do dns_values "$ns"; sed -n 's/^  [a-z0-9-]*: \[\(.*\)\]$/\1/p' "$WORK/certs-$ns.yaml" | tr -d ' ' | tr ',' '\n'; done | sort -u | tr '\n' ' '; }

# the Kubernetes auth side (scripts/lib-openbao.sh): one auth mount per cluster, one auth role per PKI role of it, bound to the service account of that namespace's qv-certs release
kind_k8s_auth() {
  local pair
  for pair in "business:$NS_BIZ" "signing-core:$NS_SIGN" "party-b:$NS_B" "party-c:$NS_C"; do
    k8s_auth_mount "${pair%%:*}" https://kubernetes.default.svc
    k8s_auth_cluster "${pair%%:*}" "${pair##*:}" with_policies
  done
}
# operator identities (admin, agentgate) are not made in clusters (catalog `operator`): an operator asks the issuer, and so does the lane
kind_operator_secrets() {
  local e name zone cluster ns secret d
  while IFS= read -r e; do
    name="$(jq -r .name <<<"$e")"; zone="$(jq -r .zone <<<"$e")"; secret="$(jq -r .secretName <<<"$e")"
    for cluster in $(jq -r '.clusters[]' <<<"$e"); do
      case "$cluster" in business) ns="$NS_BIZ" ;; signing-core) ns="$NS_SIGN" ;; party-b) ns="$NS_B" ;; party-c) ns="$NS_C" ;; *) continue ;; esac
      d="$(mktemp -d)"
      issue_entry "$zone" "$name" "$d"
      kn "$ns" create secret generic "$secret" --type=kubernetes.io/tls --from-file=tls.crt="$d/tls.crt" --from-file=tls.key="$d/tls.key" --from-file=ca.crt="$d/ca.crt" --dry-run=client -o yaml | k apply -f - >/dev/null
      rm -rf "$d"
    done
  done < <(jq -c '.entries[] | select(.operator)' "$QV_KIND_ROOT/deploy/helm/qv-certs/catalog.json")
}

# The worker's credential for the gate_cert flow (V12): a PERIODIC, renewable token (the worker renews it itself) whose policy is `update` on pki-business/sign/gate-client and renew-self only (deploy/openbao/prod/policies/gate-cert-signer.hcl),
# mounted as the file `token`; and OpenBao's own CA for the worker to check it by. Run inside bao_in_cluster (lib-openbao.sh's bao). A new token each run; the old one expires.
kind_gate_cert_token() {
  local tok
  bao PUT "sys/policies/acl/qv-gate-cert-signer" "$(jq -n --arg p "$(cat "$QV_KIND_ROOT/deploy/openbao/prod/policies/gate-cert-signer.hcl")" '{policy:$p}')" >/dev/null
  tok="$(bao POST auth/token/create '{"policies":["qv-gate-cert-signer"],"no_default_policy":true,"no_parent":true,"period":"720h","renewable":true,"display_name":"qv-gate-cert-signer"}' | jq -r .auth.client_token)"
  [ -n "$tok" ] && [ "$tok" != null ] || { echo "install.sh: OpenBao gave no token for the gate_cert flow" >&2; return 1; }
  kn "$NS_BIZ" create secret generic qv-gate-cert-signer --from-literal=token="$tok" --dry-run=client -o yaml | k apply -f - >/dev/null
  kn "$NS_BIZ" create secret generic qv-openbao-ca --from-file=ca.crt="$S/bao-tls.crt" --dry-run=client -o yaml | k apply -f - >/dev/null
}

# The trust a SERVER of the lane reads (CloudNativePG, Redpanda, Temporal and its gate, Keycloak, SeaweedFS): the zone's whole bundle (every anchor of the zone, so a
# CA roll has an overlap), NOT the `ca.crt` cert-manager writes into a certificate Secret, which is the single newest anchor. Kept in step with the anchors by this
# phase: after `scripts/pki.sh rotate-child`-style rotation run `ci/kind/install.sh pki`, which rewrites these Secrets (and the chart's trust bundles with phase certs).
lane_trust_secrets() {
  local ns
  kn "$NS_BIZ" create secret generic lane-trust-business --from-file=ca.crt="$S/ca-business.crt" --dry-run=client -o yaml | k apply -f - >/dev/null
  for ns in $NS_SIGN $NS_B $NS_C; do kn "$ns" create secret generic lane-trust-signing --from-file=ca.crt="$S/ca-signing.crt" --dry-run=client -o yaml | k apply -f - >/dev/null; done
}

phase_pki() {
  log "pki: OpenBao in the cluster (root made here, a child CA per zone, Kubernetes auth)"
  k create namespace "$NS_PKI" --dry-run=client -o yaml | k apply -f - >/dev/null
  # OpenBao's own https certificate: a self-signed one for its Service names (dev only; the chart's caBundle is this file)
  if [ ! -s "$S/bao-tls.crt" ]; then
    ( umask 077
      openssl ecparam -name prime256v1 -genkey -noout -out "$S/bao-tls.key"
      openssl req -x509 -sha256 -new -key "$S/bao-tls.key" -subj "/CN=openbao" -days 3650 -out "$S/bao-tls.crt" \
        -addext "subjectAltName=DNS:openbao,DNS:openbao.$NS_PKI,DNS:openbao.$NS_PKI.svc,DNS:openbao.$NS_PKI.svc.cluster.local,DNS:localhost,IP:127.0.0.1" ) 2>/dev/null
  fi
  kn "$NS_PKI" create secret generic openbao-tls --from-file=tls.crt="$S/bao-tls.crt" --from-file=tls.key="$S/bao-tls.key" --dry-run=client -o yaml | k apply -f - >/dev/null
  kind_requests < "$KDIR/deps/openbao.yaml" | k apply -f - >/dev/null
  kn "$NS_PKI" rollout status statefulset/openbao --timeout=300s >/dev/null
  bao_in_cluster pki_setup
  bao_in_cluster kind_k8s_auth
  # the sidecar unseals with this after a restart of the pod (dev only)
  kn "$NS_PKI" create secret generic openbao-unseal --from-literal=key="$(jq -r .unseal_key "$WORK/openbao/init.json")" --dry-run=client -o yaml | k apply -f - >/dev/null
  # the anchors: each zone's own child CA, what every trust bundle and client of the lane uses
  cp "$WORK/openbao/anchor-business.pem" "$S/ca-business.crt"; cp "$WORK/openbao/anchor-signing.pem" "$S/ca-signing.crt"
  lane_trust_secrets
  bao_in_cluster kind_operator_secrets
  bao_in_cluster kind_gate_cert_token
}

phase_certs() {
  log "certificates: qv-certs in each namespace, issuing from OpenBao (the production issuer mode)"
  local pair ns cluster cab vals
  cab="$(base64 < "$S/bao-tls.crt" | tr -d '\n')"
  for pair in "$NS_BIZ:business" "$NS_SIGN:signing-core" "$NS_B:party-b" "$NS_C:party-c"; do
    ns="${pair%%:*}"; cluster="${pair##*:}"
    dns_values "$ns"
    vals="$WORK/certs-vault-$ns.yaml"
    if [ "$cluster" = business ]; then
      cat > "$vals" <<Y
issuers:
  vault:
    business: { server: "https://openbao.$NS_PKI.svc:8200", path: pki-business/sign/business-cluster, caBundle: "$cab", auth: { role: business-cluster, mountPath: /v1/auth/k8s-business } }
Y
    else
      cat > "$vals" <<Y
issuers:
  vault:
    signing: { server: "https://openbao.$NS_PKI.svc:8200", path: pki-signing/sign/$cluster, caBundle: "$cab", auth: { role: $cluster, mountPath: /v1/auth/k8s-$cluster } }
    link: { server: "https://openbao.$NS_PKI.svc:8200", path: pki-business/sign/link-$cluster, caBundle: "$cab", auth: { role: link-$cluster, mountPath: /v1/auth/k8s-$cluster } }
Y
    fi
    hm upgrade --install qv-certs deploy/helm/qv-certs -n "$ns" -f deploy/helm/qv-certs/values-kind.yaml -f "$WORK/certs-$ns.yaml" -f "$vals" \
      --set cluster="$cluster" --set trust.allowEmpty=false \
      --set-file trust.business="$S/ca-business.crt" --set-file trust.signing="$S/ca-signing.crt" >/dev/null
  done
  for ns in $ALL_NS; do kn "$ns" wait certificate --all --for=condition=Ready --timeout=180s >/dev/null; done
}

# One CloudNativePG cluster: the same pg_hba/pg_ident files as compose (deploy/postgres/*), TLS 1.3 and client certificates only. Arguments: namespace name database owner
# server-certificate-Secret replication-certificate-Secret (the catalog identity postgres-replication, CN streaming_replica, made like the operator ones) ident-file [extra bootstrap SQL]
pg_cluster() {
  local ns="$1" name="$2" db="$3" owner="$4" srv="$5" issuer="$6" ident="$7" sql="${8:-}"
  local trust=lane-trust-business; case "$srv" in qv-signing-*) trust=lane-trust-signing ;; esac # the zone bundle, not the single anchor in the Secret cert-manager wrote
  local idents; idents="$(grep -vE '^\s*(#|$)' "$ident" | sed 's/^/        - /')"
  cat <<Y
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata: { name: $name, namespace: $ns }
spec:
  instances: 1
  imageName: ghcr.io/cloudnative-pg/postgresql:16.10
  imagePullPolicy: IfNotPresent
  storage: { size: 1Gi }
  resources: { requests: { cpu: 100m, memory: 192Mi }, limits: { memory: 512Mi } }
  bootstrap:
    initdb:
      database: $db
      owner: $owner
$( [ -n "$sql" ] && printf '      postInitSQL:\n        - %s\n' "$sql" )
  certificates:
    serverTLSSecret: $srv
    serverCASecret: $trust
    clientCASecret: $trust
    replicationTLSSecret: $issuer
  postgresql:
    parameters:
      ssl_min_protocol_version: TLSv1.3
    pg_hba:
      - hostnossl all all all reject
      - hostssl all all all cert map=qv
    pg_ident:
$idents
Y
}

phase_deps() {
  log "dependencies: Postgres (CloudNativePG), Redpanda, Temporal + gate, Keycloak, SeaweedFS, anvil, bitcoind"
  # databases
  { pg_cluster "$NS_BIZ" qv-business-db quorumvault qv qv-postgres-tls qv-postgres-replication-tls deploy/postgres/business.pg_ident.conf "ALTER ROLE qv CREATEROLE CREATEDB"
    echo ---
    pg_cluster "$NS_BIZ" qv-temporal-db temporal temporal qv-temporal-db-tls qv-postgres-replication-tls deploy/postgres/temporal.pg_ident.conf "ALTER ROLE temporal CREATEDB"
  } | kind_requests | k apply -f - >/dev/null
  for ns in $NS_SIGN $NS_B $NS_C; do
    pg_cluster "$ns" qv-guard qv_signing qv qv-signing-signing-db-tls qv-signing-postgres-replication-tls deploy/postgres/signing.pg_ident.conf "ALTER ROLE qv CREATEROLE CREATEDB" | kind_requests | k apply -f - >/dev/null
  done
  # the rules the dependency pods need in default-deny namespaces (ci/kind/deps/netpol.sh)
  bash "$KDIR/deps/netpol.sh" "$(docker inspect "$QV_KIND_NAME-control-plane" --format '{{(index .NetworkSettings.Networks "kind").IPAddress}}')" 6443 \
    "$(k -n default get service kubernetes -o jsonpath='{.spec.clusterIP}')" | k apply -f - >/dev/null
  # configuration that is the repository's own files, unchanged
  kn "$NS_BIZ" create configmap redpanda-cfg --from-file=start.sh=deploy/redpanda/start.sh --from-file=acl.sh=deploy/redpanda/acl.sh --dry-run=client -o yaml | k apply -f - >/dev/null
  kn "$NS_BIZ" create configmap temporal-gate-cfg --from-file=start.sh=deploy/temporal-gate/start.sh --dry-run=client -o yaml | k apply -f - >/dev/null
  kn "$NS_BIZ" create configmap temporal-gate-nginx --from-file=nginx.conf=deploy/temporal-gate/nginx.conf --dry-run=client -o yaml | k apply -f - >/dev/null
  kn "$NS_BIZ" create configmap temporal-dynamicconfig --from-literal=dynamicconfig.yaml='{}' --dry-run=client -o yaml | k apply -f - >/dev/null
  kn "$NS_BIZ" create configmap keycloak-realm --from-file=quorumvault-realm.json=deploy/keycloak/quorumvault-realm.json --dry-run=client -o yaml | k apply -f - >/dev/null
  # the gate dials the frontend by the name `temporal`; its upstream and certificate names are the repository's
  # every raw manifest goes through kind_requests (lib.sh: QV_KIND_PROFILE=small lowers the CPU requests; default copies it unchanged)
  for f in redpanda temporal keycloak seaweedfs; do kind_requests < "$KDIR/deps/$f.yaml" | k apply -f - >/dev/null; done
  sed "s/@QV_KIND_CHAIN_ID@/$QV_KIND_CHAIN_ID/g" "$KDIR/deps/chains.yaml" | kind_requests | k apply -f - >/dev/null # anvil's chain id, from lib.sh
  log "waiting for the dependencies"
  for ns in $NS_BIZ; do
    kn "$ns" wait cluster.postgresql.cnpg.io --all --for=condition=Ready --timeout=300s >/dev/null
  done
  for ns in $NS_SIGN $NS_B $NS_C; do kn "$ns" wait cluster.postgresql.cnpg.io --all --for=condition=Ready --timeout=300s >/dev/null; done
  kn "$NS_BIZ" wait job/temporal-schema --for=condition=complete --timeout=300s >/dev/null
  kn "$NS_BIZ" rollout status statefulset/redpanda deployment/temporal deployment/temporal-gate deployment/keycloak statefulset/seaweedfs deployment/anvil deployment/bitcoind --timeout=300s >/dev/null 2>&1 || \
    { for w in statefulset/redpanda deployment/temporal deployment/temporal-gate deployment/keycloak statefulset/seaweedfs deployment/anvil deployment/bitcoind; do kn "$NS_BIZ" rollout status "$w" --timeout=300s; done; }
}

case "$PHASE" in
  secrets) phase_secrets ;;
  pki)     phase_secrets; phase_pki ;;
  certs)   phase_secrets; phase_pki; phase_certs ;;
  deps)    phase_secrets; phase_pki; phase_certs; phase_deps ;;
  charts)  "$KDIR/charts.sh" ;;
  policy)  "$KDIR/policy.sh" ;;
  all)     phase_secrets; phase_pki; phase_certs; phase_deps; "$KDIR/charts.sh"; "$KDIR/policy.sh" ;;
  *) echo "usage: install.sh [secrets|pki|certs|deps|charts|policy|all]" >&2; exit 2 ;;
esac
