#!/usr/bin/env bash
# Shared by scripts/pki.sh (development, CI) and ci/kind (the kind lane): the OpenBao PKI flow, the same steps production runs minus the HSM.
#   root CA   made here with openssl, key in $QV_BAO_STATE/root.key (gitignored, DEV ONLY); never inside OpenBao
#   child CAs OpenBao makes each child key and CSR (<mount>/intermediate/generate/internal), the root signs the CSR, <mount>/intermediate/set-signed
#             installs it. The child keys never leave OpenBao.
#   anchor    each zone trusts its OWN child CA only, never the root. OpenSSL (Postgres, libpq, nginx) will not accept a child CA as a trust anchor
#             unless it is self-signed, and Postgres sets no partial-chain flag, so each zone's ca.crt is the child CA re-issued by its own key
#             (same key, same subject, issuer = subject): OpenBao signs it (<mount>/issuer/<id>/sign-intermediate over a CSR for the same key).
#             It is made in the same step as the child CA and again whenever the child is rotated, so the two cannot drift.
#   roles     one per cluster and zone, from deploy/openbao/pki-plan.json (made from internal/pki/catalog.go)
# Variables: QV_BAO_CACERT (a PEM that signs OpenBao's own TLS certificate, for an https address), QV_BAO_ADDR (default http://127.0.0.1:${QV_BAO_PORT:-18200}), QV_BAO_STATE (default data/openbao), QV_PKI_DIR (default data/pki),
#   QV_BAO_DEV=1 (default here: loopback names are allowed in the roles), QV_BAO_EXTRA_DNS (more DNS names the dev roles allow, space separated),
#   QV_PKI_LEAF_TTL (default 72h; pinned identities live 8760h).
# Source it; it needs bash, curl, jq and openssl.
set -euo pipefail
QV_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QV_BAO_ADDR="${QV_BAO_ADDR:-http://127.0.0.1:${QV_BAO_PORT:-18200}}"
QV_BAO_STATE="${QV_BAO_STATE:-$QV_ROOT/data/openbao}"
QV_PKI_DIR="${QV_PKI_DIR:-$QV_ROOT/data/pki}"
QV_BAO_PLAN="${QV_BAO_PLAN:-$QV_ROOT/deploy/openbao/pki-plan.json}"
QV_BAO_DEV="${QV_BAO_DEV:-1}"
QV_BAO_CA_DAYS="${QV_BAO_CA_DAYS:-1825}"
BAO_TOKEN="${BAO_TOKEN:-}"

_curl() { curl ${QV_BAO_CACERT:+--cacert "$QV_BAO_CACERT"} "$@"; }
pki_die() { echo "pki: $*" >&2; exit 1; }
for _t in curl jq openssl; do command -v "$_t" >/dev/null || pki_die "$_t is not installed"; done

# bao METHOD PATH [JSON]: one API call; the body comes back on stdout, a failure prints the server's message and returns non-zero.
bao() {
  local m="$1" p="$2" d="${3:-}" out code
  local args=(-sS -o - -w '\n%{http_code}' -X "$m" -H "X-Vault-Token: $BAO_TOKEN")
  [ -z "$d" ] || args+=(-H 'Content-Type: application/json' --data-binary "$d")
  out="$(_curl "${args[@]}" "$QV_BAO_ADDR/v1/$p")" || pki_die "OpenBao at $QV_BAO_ADDR does not answer"
  code="${out##*$'\n'}"; out="${out%$'\n'*}"
  case "$code" in 2*) printf '%s' "$out" ;; *) echo "pki: $m $p -> $code: $out" >&2; return 1 ;; esac
}

# bao_ready: start (compose, unless QV_BAO_NO_COMPOSE=1), initialise once, unseal, set BAO_TOKEN. DEV ONLY: the unseal key and the root token are
# kept in $QV_BAO_STATE/init.json so a restart unseals by itself.
bao_ready() {
  # the dev flow keeps OpenBao's root token on disk and unseals by itself: it works only against an OpenBao on THIS machine (compose, or the kind lane's
  # port-forward), never one reached over a network. Production has its own steps (scripts/openbao-prod.sh).
  case "$QV_BAO_ADDR" in
    http://127.0.0.1:*|https://127.0.0.1:*|http://localhost:*|https://localhost:*|http://\[::1\]:*|https://\[::1\]:*) ;;
    *) pki_die "refusing $QV_BAO_ADDR: scripts/pki.sh is the development flow (root token and unseal key on disk) and talks to OpenBao on this machine only; production uses scripts/openbao-prod.sh" ;;
  esac
  if [ "${QV_BAO_NO_COMPOSE:-}" != 1 ]; then (cd "$QV_ROOT" && docker compose up -d --wait openbao >/dev/null) || pki_die "could not start OpenBao (docker compose up openbao)"; fi
  mkdir -p "$QV_BAO_STATE"; chmod 700 "$QV_BAO_STATE"
  local h init sealed i
  for i in $(seq 60); do
    h="$(_curl -sS "$QV_BAO_ADDR/v1/sys/health?standbyok=true&sealedcode=200&uninitcode=200" 2>/dev/null || true)"
    [ -n "$h" ] && jq -e 'has("initialized")' >/dev/null 2>&1 <<<"$h" && break
    sleep 1
  done
  jq -e 'has("initialized")' >/dev/null 2>&1 <<<"$h" || pki_die "OpenBao at $QV_BAO_ADDR is not answering"
  if [ "$(jq -r .initialized <<<"$h")" != true ]; then
    [ ! -e "$QV_BAO_STATE/init.json" ] || pki_die "$QV_BAO_STATE/init.json exists but this OpenBao is empty (its volume was removed): delete $QV_BAO_STATE (the CAs go with it) and run again"
    init="$(_curl -sS -X PUT "$QV_BAO_ADDR/v1/sys/init" -d '{"secret_shares":1,"secret_threshold":1}')" || pki_die "initialising OpenBao failed"
    ( umask 077; jq '{unseal_key: .keys[0], root_token: .root_token}' <<<"$init" > "$QV_BAO_STATE/init.json.tmp" && mv "$QV_BAO_STATE/init.json.tmp" "$QV_BAO_STATE/init.json" )
    h="$(_curl -sS "$QV_BAO_ADDR/v1/sys/health?standbyok=true&sealedcode=200&uninitcode=200")"
  fi
  [ -s "$QV_BAO_STATE/init.json" ] || pki_die "this OpenBao is initialised but $QV_BAO_STATE/init.json is missing: its unseal key is gone. Remove the volume (docker compose down -v openbao) and $QV_BAO_STATE, then run again"
  if [ "$(jq -r .sealed <<<"$h")" = true ]; then
    _curl -sS -X PUT "$QV_BAO_ADDR/v1/sys/unseal" -d "$(jq '{key: .unseal_key}' "$QV_BAO_STATE/init.json")" >/dev/null || pki_die "unseal failed"
  fi
  BAO_TOKEN="$(jq -r .root_token "$QV_BAO_STATE/init.json")"
  bao GET sys/mounts >/dev/null || pki_die "the root token in $QV_BAO_STATE/init.json does not open this OpenBao"
}

# ---- the root (dev only: production makes it in an offline ceremony) ----
root_ca() {
  mkdir -p "$QV_BAO_STATE"
  [ -s "$QV_BAO_STATE/root.key" ] && [ -s "$QV_BAO_STATE/root.crt" ] && return 0
  ( umask 077
    openssl ecparam -name prime256v1 -genkey -noout -out "$QV_BAO_STATE/root.key"
    openssl req -x509 -sha256 -new -key "$QV_BAO_STATE/root.key" -subj "/CN=QuorumVault root CA (development)" -days 3650 -out "$QV_BAO_STATE/root.crt" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" ) 2>/dev/null
}
# root_sign CSR_PEM -> certificate PEM on stdout. pathlen 1: the child must be able to sign ONE certificate that is a CA, its own anchor; the anchor
# itself is pathlen 0, and no role can issue a CA certificate.
root_sign() {
  local d; d="$(mktemp -d)"; trap 'rm -rf "$d"' RETURN
  printf '%s\n' "$1" > "$d/c.csr"
  printf 'basicConstraints=critical,CA:TRUE,pathlen:1\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$d/ext"
  openssl x509 -req -sha256 -in "$d/c.csr" -CA "$QV_BAO_STATE/root.crt" -CAkey "$QV_BAO_STATE/root.key" -CAcreateserial -CAserial "$d/serial" \
    -days "$QV_BAO_CA_DAYS" -extfile "$d/ext" -out "$d/c.crt" 2>/dev/null
  cat "$d/c.crt"
}
pubkey_hash() { openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER 2>/dev/null | openssl dgst -sha256 -r | cut -d' ' -f1; }
first_cert() { awk '/-----BEGIN CERTIFICATE-----/{p=1} p{print} /-----END CERTIFICATE-----/{exit}'; }

# ---- the child CA and its anchor, one mount per zone ----
M="" # the mount of the zone being worked on
mount_name() { jq -r --arg z "$1" '.roles[] | select(.zone==$z) | .mount' "$QV_BAO_PLAN" | head -1; }

# issuer_cert ID: the PEM certificate of an issuer of the zone's mount (global M must be set)
issuer_cert() { bao GET "$M/issuer/$1/json" | jq -r .data.certificate | first_cert; }
fp() { openssl x509 -noout -fingerprint -sha256 | sed 's/^.*=//'; }
# child_issuer_id ZONE: the issuer whose certificate the ROOT signed (not self-issued): the child CA as the ceremony made it
child_issuer_id() {
  local id c
  M="$(mount_name "$1")"
  for id in $(bao LIST "$M/issuers" 2>/dev/null | jq -r '(.data.keys // [])[]'); do
    c="$(issuer_cert "$id")"
    [ "$(openssl x509 -noout -subject <<<"$c" | sed 's/^subject= *//')" != "$(openssl x509 -noout -issuer <<<"$c" | sed 's/^issuer= *//')" ] && { echo "$id"; return; }
  done
  return 1
}

# new_child ZONE: a new child key inside OpenBao, signed by the root, installed; then its anchor. Used for the first CA and for a rotation.
new_child() {
  local zone="$1" cn csr crt id
  M="$(mount_name "$zone")"; cn="QuorumVault $zone CA"
  root_ca
  csr="$(bao POST "$M/intermediate/generate/internal" "$(jq -n --arg cn "$cn" '{common_name:$cn,key_type:"ec",key_bits:256}')" | jq -r .data.csr)"
  crt="$(root_sign "$csr")"
  id="$(bao POST "$M/intermediate/set-signed" "$(jq -n --arg c "$crt" '{certificate:$c}')" | jq -r '(.data.imported_issuers // .data.existing_issuers // [])[0]')"
  [ -n "$id" ] && [ "$id" != null ] || pki_die "OpenBao did not report the new issuer of $zone"
  make_anchor "$zone" "$id" new
}

# make_anchor ZONE CHILD_ISSUER_ID [new]: the child CA certificate issued again by its own key, issuer = subject (the child signs a CSR for its own key, which is
# why the root gives it path length 1). The zone's trust file is the anchor; with "new" the previous anchor stays in the file beside it until retire_anchors (a CA
# roll: both are trusted while the old leaves expire). The anchor is also imported into the mount as the DEFAULT issuer (same key, so the leaves are the same):
# OpenBao then hands out the anchor as the issuing CA, and cert-manager's ca.crt in every Secret is the anchor, never the root-signed child certificate.
make_anchor() {
  local zone="$1" child="$2" mode="${3:-}" cn csr crt anchor keep="" aid
  M="$(mount_name "$zone")"; cn="QuorumVault $zone CA"
  anchor="$QV_BAO_STATE/anchor-$zone.pem"
  csr="$(bao POST "$M/intermediate/cross-sign" "$(jq -n --arg cn "$cn" --arg k "$(bao GET "$M/issuer/$child" | jq -r .data.key_id)" '{common_name:$cn,key_ref:$k}')" | jq -r .data.csr)"
  crt="$(bao POST "$M/issuer/$child/sign-intermediate" "$(jq -n --arg c "$csr" --arg cn "$cn" --arg ttl "$((QV_BAO_CA_DAYS * 24))h" '{csr:$c,common_name:$cn,ttl:$ttl,max_path_length:0,use_csr_values:true,format:"pem"}')" | jq -r .data.certificate | first_cert)"
  [ "$(openssl x509 -noout -subject <<<"$crt" | sed 's/^subject= *//')" = "$(openssl x509 -noout -issuer <<<"$crt" | sed 's/^issuer= *//')" ] || pki_die "the anchor of $zone is not self-issued"
  [ "$(pubkey_hash <<<"$crt")" = "$(issuer_cert "$child" | pubkey_hash)" ] || pki_die "the anchor of $zone has another key than the child CA"
  aid="$(bao POST "$M/issuers/import/cert" "$(jq -n --arg c "$crt" '{pem_bundle:$c}')" | jq -r '(.data.imported_issuers // .data.existing_issuers // [])[0]')"
  [ -n "$aid" ] && [ "$aid" != null ] || pki_die "OpenBao did not take the anchor of $zone"
  bao POST "$M/config/issuers" "$(jq -n --arg i "$aid" '{default:$i}')" >/dev/null
  # the root-signed child certificate leaves OpenBao (a copy stays beside the anchor, public): while it was an issuer next to the anchor (same key) OpenBao
  # returned both as the CA chain of every leaf, and cert-manager refuses a chain with the same CA twice. The key stays, under the anchor.
  issuer_cert "$child" > "$QV_BAO_STATE/child-$zone.pem"
  bao DELETE "$M/issuer/$child" >/dev/null
  [ "$mode" = new ] && [ -s "$anchor" ] && keep="$(cat "$anchor")"
  ( umask 022; printf '%s\n%s\n' "$crt" "$keep" | sed '/^$/d' > "$anchor.tmp" && mv "$anchor.tmp" "$anchor" )
}
retire_anchors() { # keep only the newest anchor of the zone
  local anchor="$QV_BAO_STATE/anchor-$1.pem"
  first_cert < "$anchor" > "$anchor.tmp" && mv "$anchor.tmp" "$anchor"
}

# anchor_current ZONE: true when the anchor file's newest certificate IS the mount's default issuer (so issued leaves name it, and Secrets get it as ca.crt)
anchor_current() {
  local zone="$1" a="$QV_BAO_STATE/anchor-$1.pem" id
  [ -s "$a" ] || return 1
  M="$(mount_name "$zone")"; id="$(bao GET "$M/config/issuers" | jq -r '.data.default // ""')"
  [ -n "$id" ] && [ "$(first_cert < "$a" | fp)" = "$(issuer_cert "$id" | fp)" ]
}

setup_zone() {
  local zone="$1"
  M="$(mount_name "$zone")"
  bao GET sys/mounts | jq -e --arg m "$M/" 'has($m) or (.data|has($m))' >/dev/null 2>&1 || \
    bao POST "sys/mounts/$M" '{"type":"pki","config":{"max_lease_ttl":"87600h"}}' >/dev/null
  if [ -z "$(bao GET "$M/config/issuers" 2>/dev/null | jq -r '.data.default // ""')" ]; then
    new_child "$zone"
  elif ! anchor_current "$zone"; then
    # the anchor is missing or is not the default issuer (an OpenBao from before anchors): rebuild it from the root-signed child, which must still be there
    local cid; cid="$(child_issuer_id "$zone")" || pki_die "zone $zone has no anchor and no root-signed child CA to make one from: run scripts/pki.sh rotate-child $zone"
    make_anchor "$zone" "$cid"
  fi
}

# roles: from the plan. The dev loopback names are added only when QV_BAO_DEV=1.
apply_roles() {
  local extra; extra="$(printf '%s\n' ${QV_BAO_EXTRA_DNS:-} | jq -R . | jq -sc 'map(select(length>0))')"
  jq -c '.roles[]' "$QV_BAO_PLAN" | while IFS= read -r r; do
    local body name mount
    name="$(jq -r .name <<<"$r")"; mount="$(jq -r .mount <<<"$r")"
    body="$(jq -c --argjson dev "$([ "$QV_BAO_DEV" = 1 ] && echo true || echo false)" --argjson extra "$extra" '{
        allow_any_name:false, enforce_hostnames:false, allow_ip_sans:true, allow_bare_domains:true, allow_subdomains:false, allow_glob_domains:false,
        allow_localhost:false, allow_wildcard_certificates:false, require_cn:true, use_csr_common_name:false, use_csr_sans:false,
        allowed_domains: (.allowedDomains + (if $dev then .devDomains + $extra else [] end)),
        allowed_uri_sans: .allowedUriSans, key_type:"ec", key_bits:256, key_usage:["DigitalSignature"],
        server_flag:.serverFlag, client_flag:.clientFlag, ttl:.ttl, max_ttl:.maxTtl, not_before_duration:"5m", generate_lease:false }' <<<"$r")"
    bao POST "$mount/roles/$name" "$body" >/dev/null
  done
}

# k8s_auth_mount KUBE_HOST: enable the Kubernetes auth method (cert-manager logs in with it) once
k8s_auth_mount() {
  bao GET sys/auth | jq -e '.data | has("kubernetes/")' >/dev/null 2>&1 || bao POST sys/auth/kubernetes '{"type":"kubernetes"}' >/dev/null
  # OpenBao inside the cluster (kind) needs nothing more; from outside, QV_K8S_CA_FILE (the API server's CA) and QV_K8S_REVIEWER_JWT_FILE (a service account allowed TokenReview)
  bao POST auth/kubernetes/config "$(jq -n --arg h "${1:-https://kubernetes.default.svc}" --arg ca "$(cat "${QV_K8S_CA_FILE:-/dev/null}")" --arg jwt "$(cat "${QV_K8S_REVIEWER_JWT_FILE:-/dev/null}")" \
    '{kubernetes_host:$h} + (if $ca != "" then {kubernetes_ca_cert:$ca} else {} end) + (if $jwt != "" then {token_reviewer_jwt:$jwt} else {} end)')" >/dev/null
}
# k8s_auth_cluster CLUSTER NAMESPACE: a policy (sign only) and one auth role for each PKI role of the cluster, bound to the service account of the qv-certs release in
# that namespace (qv-certs-business, qv-certs-signing, qv-certs-link) and to the audience cert-manager asks Kubernetes for (vault://<namespace>/<issuer>)
k8s_auth_cluster() {
  local cluster="$1" ns="$2" r name mount sa issuer
  while IFS= read -r r; do
    name="$(jq -r .name <<<"$r")"; mount="$(jq -r .mount <<<"$r")"
    case "$name" in business-cluster) sa=qv-certs-business; issuer=qv-business ;; link-*) sa=qv-certs-link; issuer=qv-business-link ;; *) sa=qv-certs-signing; issuer=qv-signing ;; esac
    bao PUT "sys/policies/acl/qv-$name" "$(jq -n --arg p "path \"$mount/sign/$name\" { capabilities = [\"update\"] }" '{policy:$p}')" >/dev/null
    bao POST "auth/kubernetes/role/$name" "$(jq -n --arg sa "$sa" --arg ns "$ns" --arg pol "qv-$name" --arg aud "vault://$ns/$issuer" \
      '{bound_service_account_names:[$sa],bound_service_account_namespaces:[$ns],token_policies:[$pol],token_ttl:"10m",audience:$aud}')" >/dev/null
  done < <(jq -c --arg c "$cluster" '.roles[] | select(.cluster==$c)' "$QV_BAO_PLAN")
}

pki_setup() {
  bao_ready
  local z
  for z in business signing; do setup_zone "$z"; done
  apply_roles
}

# ---- certificates ----
write_atomic() { # write_atomic FILE MODE <content on stdin>: temporary name in the same directory, then rename
  local f="$1" mode="$2" t; t="$(mktemp "$(dirname "$f")/.tmp-$(basename "$f")-XXXXXX")"
  cat > "$t"; chmod "$mode" "$t"; mv -f "$t" "$f"
}

# issue_entry ZONE SERVICE OUTDIR: write OUTDIR/{ca.crt,tls.key,tls.crt}. A pinned identity (peers pin its public key) keeps its key: the key stays on
# disk, a CSR for it is signed (<mount>/sign/<role>); OpenBao's issue endpoint always makes a new key, so it is used for the others only.
issue_entry() {
  local zone="$1" svc="$2" out="$3" e role mount ttl cn uri pinned dns ips body resp crt key csr d
  e="$(jq -c --arg z "$zone" --arg s "$svc" '.entries[] | select(.zone==$z and .service==$s)' "$QV_BAO_PLAN")"
  [ -n "$e" ] || pki_die "$zone/$svc is not in the catalog"
  role="$(jq -r .role <<<"$e")"; mount="$(jq -r .mount <<<"$e")"; cn="$(jq -r .cn <<<"$e")"; uri="$(jq -r .uri <<<"$e")"; pinned="$(jq -r .pinned <<<"$e")"
  ttl="$(jq -r .ttl <<<"$e")"; [ "$pinned" = true ] || ttl="${QV_PKI_LEAF_TTL:-$ttl}"
  # a name the roles do not carry in production (localhost) is asked for only in dev
  dns="$(jq -r --argjson dev "$([ "$QV_BAO_DEV" = 1 ] && echo true || echo false)" '[.dnsNames[] | select($dev or (. != "localhost"))] | join(",")' <<<"$e")"
  ips="$(jq -r --argjson dev "$([ "$QV_BAO_DEV" = 1 ] && echo true || echo false)" '[.ipAddresses[] | select($dev or (. != "127.0.0.1" and . != "::1"))] | join(",")' <<<"$e")"
  [ -s "$QV_BAO_STATE/anchor-$zone.pem" ] || pki_die "no trust anchor for $zone: run scripts/pki.sh setup"
  mkdir -p "$out"; d="$(mktemp -d)"
  body="$(jq -n --arg cn "$cn" --arg alt "$dns" --arg ips "$ips" --arg uri "$uri" --arg ttl "$ttl" '{common_name:$cn,alt_names:$alt,ip_sans:$ips,uri_sans:$uri,ttl:$ttl}')"
  if [ "$pinned" = true ]; then
    key="$out/tls.key"
    if [ ! -s "$key" ] || ! openssl pkey -in "$key" -noout >/dev/null 2>&1; then
      ( umask 022; openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | write_atomic "$key" 0644 )
    fi
    csr="$(openssl req -new -sha256 -key "$key" -subj "/CN=$cn")"
    resp="$(bao POST "$mount/sign/$role" "$(jq --arg c "$csr" '. + {csr:$c}' <<<"$body")")" || { rm -rf "$d"; return 1; }
    crt="$(jq -r .data.certificate <<<"$resp")"
    [ "$(pubkey_hash <<<"$crt")" = "$(openssl pkey -in "$key" -pubout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)" ] || pki_die "$zone/$svc: the signed certificate does not carry the kept key"
    cp "$QV_BAO_STATE/anchor-$zone.pem" "$d/ca"; write_atomic "$out/ca.crt" 0644 < "$d/ca"
    printf '%s\n' "$crt" | write_atomic "$out/tls.crt" 0644
  else
    resp="$(bao POST "$mount/issue/$role" "$body")" || { rm -rf "$d"; return 1; }
    cp "$QV_BAO_STATE/anchor-$zone.pem" "$d/ca"; write_atomic "$out/ca.crt" 0644 < "$d/ca"
    jq -r .data.private_key <<<"$resp" | write_atomic "$out/tls.key" 0644 # the key first, then the certificate
    jq -r .data.certificate <<<"$resp" | write_atomic "$out/tls.crt" 0644
  fi
  rm -rf "$d"
}

issue_all() { # issue_all [zone/service ...]
  local want=("$@") e z s
  jq -r '.entries[] | "\(.zone)/\(.service)"' "$QV_BAO_PLAN" | while IFS=/ read -r z s; do
    if [ "${#want[@]}" -gt 0 ]; then
      local hit=0 w; for w in "${want[@]}"; do [ "$w" = "$z/$s" ] && hit=1; done; [ "$hit" = 1 ] || continue
    fi
    issue_entry "$z" "$s" "$QV_PKI_DIR/$z/$s"
  done
}
