#!/usr/bin/env bash
# The production side of the PKI, step by step. Run by an operator with a token from the ceremony, against OpenBao over https (QV_BAO_ADDR=https://...).
# The same OpenBao calls as the development flow (scripts/lib-openbao.sh), without its shortcuts: no root CA here (it is offline, in an HSM), no unseal key or
# root token on disk, no loopback names in the roles. Read docs/runbooks/certificates.md, "Production", first.
#   scripts/openbao-prod.sh csr ZONE                 mount pki-<zone> and make the child CA's key INSIDE OpenBao; print its CSR (carry it to the offline root)
#   scripts/openbao-prod.sh install ZONE CERT.pem    install the certificate the root signed (a CA, pathlen 1), make the zone's anchor, write it to ./anchor-<zone>.pem
#   scripts/openbao-prod.sh roles                    one role per cluster and zone, from deploy/openbao/pki-plan.json (made from internal/pki/catalog.go)
#   scripts/openbao-prod.sh k8s-auth KUBE_HOST CLUSTER NAMESPACE   the Kubernetes auth role(s) of one cluster (run once per cluster; QV_K8S_CA_FILE and QV_K8S_REVIEWER_JWT_FILE for a cluster OpenBao is not in)
#   scripts/openbao-prod.sh audit FILE               turn on the file audit device (every issue is recorded); do this BEFORE the roles
# Needs BAO_TOKEN (a least-privilege token of the operator; never the initial root token: revoke that after setup).
set -euo pipefail
QV_BAO_DEV=0
. "$(dirname "${BASH_SOURCE[0]}")/lib-openbao.sh"
QV_BAO_DEV=0
case "$QV_BAO_ADDR" in https://*) ;; *) pki_die "QV_BAO_ADDR must be an https:// address: the production OpenBao API is TLS only" ;; esac
[ -n "$BAO_TOKEN" ] || pki_die "BAO_TOKEN is not set"
# the anchors are written here (the dev default under data/ does not apply): QV_PROD_OUT, else the current directory
QV_BAO_STATE="${QV_PROD_OUT:-$PWD}"
cmd="${1:-}"; [ $# -gt 0 ] && shift
case "$cmd" in
  csr)
    zone="$1"; m="$(mount_name "$zone")"
    bao GET sys/mounts | jq -e --arg m "$m/" '.data | has($m)' >/dev/null || bao POST "sys/mounts/$m" '{"type":"pki","config":{"max_lease_ttl":"87600h"}}' >/dev/null
    bao POST "$m/intermediate/generate/internal" "$(jq -n --arg cn "QuorumVault $zone CA" '{common_name:$cn,key_type:"ec",key_bits:256}')" | jq -r .data.csr ;;
  install)
    zone="$1"; crt="$(cat "$2")"; m="$(mount_name "$zone")"
    id="$(bao POST "$m/intermediate/set-signed" "$(jq -n --arg c "$crt" '{certificate:$c}')" | jq -r '(.data.imported_issuers // .data.existing_issuers // [])[0]')"
    make_anchor "$zone" "$id" new; echo "wrote $QV_BAO_STATE/anchor-$zone.pem: the trust file of zone $zone (its own child CA, never the root); publish it as the zone's trust bundle" ;;
  roles) apply_roles ;;
  k8s-auth) k8s_auth_mount "$1"; k8s_auth_cluster "$2" "$3" ;;
  audit) bao PUT sys/audit/file "$(jq -n --arg f "$1" '{type:"file",options:{file_path:$f}}')" >/dev/null ;;
  *) echo "usage: scripts/openbao-prod.sh csr|install|roles|k8s-auth|audit (see the header)" >&2; exit 2 ;;
esac
