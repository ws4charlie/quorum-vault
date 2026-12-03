#!/usr/bin/env bash
# The production side of the PKI, step by step, ONE OpenBao PER ZONE: every command names the zone and THAT zone's OpenBao address, and touches only that zone's
# mount, roles and auth. Run by an operator over https with a token of the right policy (deploy/openbao/prod/policies); never the initial root token, which is
# revoked after setup. The same OpenBao calls as the development flow (scripts/lib-openbao.sh) without its shortcuts: no root CA here (it is offline, in an HSM),
# no unseal key or root token on disk, no loopback names, and it refuses an instance that has no audit device. Read docs/runbooks/certificates.md, "Production".
#   scripts/openbao-prod.sh ZONE ADDR csr                     mount pki-<zone> and make the child CA's key INSIDE OpenBao; print its CSR (carry it to the offline root)
#   scripts/openbao-prod.sh ZONE ADDR install CERT.pem        install the certificate the root signed (a CA, pathlen 1), make the zone's anchor, write it to $QV_PROD_OUT/anchor-<zone>.pem
#   scripts/openbao-prod.sh ZONE ADDR retire                  after a CA roll: delete the old issuers and keep only the newest anchor in $QV_PROD_OUT/anchor-<zone>.pem
#   scripts/openbao-prod.sh ZONE ADDR roles                   this zone's roles (from deploy/openbao/pki-plan.json, made from internal/pki/catalog.go) and auto-tidy
#   scripts/openbao-prod.sh ZONE ADDR policies DIR            write the cert-manager policy files qv-<role>.hcl of this zone into DIR (offline: the ceremony loads them)
#   scripts/openbao-prod.sh ZONE ADDR auth-mount CLUSTER KUBE_HOST   the Kubernetes auth mount auth/k8s-<cluster> (needs sudo: the ceremony token; QV_K8S_CA_FILE, QV_K8S_REVIEWER_JWT_FILE)
#   scripts/openbao-prod.sh ZONE ADDR k8s-auth CLUSTER NAMESPACE     the auth roles of one cluster (this zone's PKI roles of it), no default policy, short tokens
# Needs BAO_TOKEN and, for install and retire, QV_PROD_OUT (an explicit directory for the anchor: there is no default). ZONE is business or signing.
set -euo pipefail
QV_BAO_DEV=0
. "$(dirname "${BASH_SOURCE[0]}")/lib-openbao.sh"
QV_BAO_DEV=0
zone="${1:-}"; QV_BAO_ADDR="${2:-}"; cmd="${3:-}"; [ $# -ge 3 ] && shift 3 || { echo "usage: scripts/openbao-prod.sh ZONE ADDR csr|install|retire|roles|policies|auth-mount|k8s-auth (see the header)" >&2; exit 2; }
zone_check "$zone"
[[ "$QV_BAO_ADDR" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?/?$ ]] || pki_die "ADDR must be an https://host[:port] address: the production OpenBao API is TLS only"
QV_ZONE_ONLY="$zone"
[ "$cmd" = policies ] || { [ -n "$BAO_TOKEN" ] || pki_die "BAO_TOKEN is not set"; }
if [ "$cmd" != policies ]; then
  # audit first: nothing is mounted or issued on an instance that does not record it
  [ "$(bao GET sys/audit | jq '.data | length')" -gt 0 ] || pki_die "$QV_BAO_ADDR has no audit device: enable it first (the audit stanza of server.hcl)"
fi
need_out() { [ -n "${QV_PROD_OUT:-}" ] || pki_die "QV_PROD_OUT is not set: say where the anchor file goes"; mkdir -p "$QV_PROD_OUT"; QV_BAO_STATE="$QV_PROD_OUT"; }
case "$cmd" in
  csr)
    m="$(mount_name "$zone")"
    bao GET sys/mounts | jq -e --arg m "$m/" '.data | has($m)' >/dev/null || bao POST "sys/mounts/$m" '{"type":"pki","config":{"max_lease_ttl":"87600h"}}' >/dev/null
    bao POST "$m/intermediate/generate/internal" "$(jq -n --arg cn "QuorumVault $zone CA" '{common_name:$cn,key_type:"ec",key_bits:256}')" | jq -r .data.csr ;;
  install)
    need_out; M="$(mount_name "$zone")"; crt="$(cat "$1")"
    id="$(bao POST "$M/intermediate/set-signed" "$(jq -n --arg c "$crt" '{certificate:$c}')" | jq -r '(.data.imported_issuers // .data.existing_issuers // [])[0]')"
    make_anchor "$zone" "$id" new; echo "wrote $QV_BAO_STATE/anchor-$zone.pem: the trust file of zone $zone (its own child CA, never the root); publish it as the zone's trust bundle" ;;
  retire) need_out; retire_anchors "$zone"; echo "kept only the newest anchor of $zone in $QV_BAO_STATE/anchor-$zone.pem" ;;
  roles) apply_roles; tidy_config "$zone" ;;
  policies) mkdir -p "$1"; for r in $(jq -r --arg z "$zone" '.roles[] | select(.zone==$z and .cluster != null) | .name' "$QV_BAO_PLAN"); do cluster_policy "$r" > "$1/qv-$r.hcl"; done; echo "wrote $1/qv-*.hcl for zone $zone" ;;
  auth-mount) k8s_auth_mount "$1" "$2" ;;
  k8s-auth) k8s_auth_cluster "$1" "$2" ;;
  *) echo "unknown command $cmd" >&2; exit 2 ;;
esac
