#!/usr/bin/env bash
# Development and CI certificates from OpenBao PKI, the same path production uses (docs/runbooks/certificates.md). Files land in
# data/pki/<zone>/<service>/{tls.crt,tls.key,ca.crt} (QV_PKI_DIR moves them); ca.crt is that zone's own child CA, never the root.
#   scripts/pki.sh                     start OpenBao (docker compose), set up the CAs and roles once, issue every certificate (QV_PKI_LEAF_TTL, default 72h)
#   scripts/pki.sh setup               only the OpenBao part: initialise, unseal, root, child CAs, anchors, roles (a second run keeps the same CAs)
#   scripts/pki.sh issue [zone/service ...]   issue again (rotation: services reload the files, no restart); no argument = all
#   scripts/pki.sh issue-to DIR zone/service  issue one identity into DIR instead (tests)
#   scripts/pki.sh renew [every]       keep issuing until stopped (default every 24h)
#   scripts/pki.sh rotate-child ZONE   a new child CA key for the zone, its new anchor beside the old one (a CA roll); then `issue`, then retire-anchors
#   scripts/pki.sh retire-anchors ZONE the zone's trust file keeps only the newest anchor
# DEV ONLY: the root CA key and OpenBao's unseal key and root token are in data/openbao (gitignored, QV_BAO_STATE). Delete data/openbao and run
# `docker compose down -v openbao` to start over. Production never does this: an offline root and auto-unseal (docs/runbooks/certificates.md).
# It also makes the test CA of the simulated TEE attester (data/pki/tee, QV_PKI_TEE=0 skips it): not a service PKI.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib-openbao.sh"
cmd="${1:-all}"; [ $# -gt 0 ] && shift
tee_ca() {
  [ "${QV_PKI_TEE:-1}" != 0 ] || return 0
  local bin="${QV_ATTEST_CA_BIN:-$QV_ROOT/bin/qv-attest-ca}" run=()
  # QV_PKI_GO_RUNNER: a wrapper that has Go (ci/run-in-image.sh in CI jobs whose host has none)
  [ -z "${QV_PKI_GO_RUNNER:-}" ] || run=("$QV_ROOT/$QV_PKI_GO_RUNNER")
  if [ ! -x "$bin" ] || [ -n "$(find "$QV_ROOT/mpc-party/internal/attest" -newer "$bin" -name '*.go' 2>/dev/null | head -1)" ]; then
    # built only with -tags teesim, so no production binary contains it; production verifies against the vendor's root
    # go -C: the runner wrapper starts in the repository root whatever the caller's directory is
    ${run[@]+"${run[@]}"} go -C "$QV_ROOT/mpc-party" build -tags teesim -o "$bin" ./internal/attest/cmd/qv-attest-ca
  fi
  "$bin" -dir "$QV_PKI_DIR/tee"
}
case "$cmd" in
  all)    pki_setup; issue_all; tee_ca; echo "pki: certificates in $QV_PKI_DIR (valid ${QV_PKI_LEAF_TTL:-72h}; OpenBao $QV_BAO_ADDR)" ;;
  setup)  pki_setup ;;
  issue)  bao_ready; issue_all "$@" ;;
  issue-to) bao_ready; d="$1"; shift; issue_entry "${1%%/*}" "${1#*/}" "$d" ;;
  renew)  every="${1:-24h}"; n="${every%[hms]}"; case "${every: -1}" in h) secs=$((n * 3600)) ;; m) secs=$((n * 60)) ;; *) secs=$n ;; esac
          pki_setup; while :; do issue_all; echo "pki: issued $(date -u +%FT%TZ)"; sleep "$secs"; done ;;
  rotate-child) bao_ready; new_child "$1"; apply_roles; echo "pki: new $1 child CA; run 'scripts/pki.sh issue' now, then 'retire-anchors $1' when no old certificate is in use" ;;
  retire-anchors) retire_anchors "$1" ;;
  *) echo "usage: scripts/pki.sh [all|setup|issue|issue-to|renew|rotate-child|retire-anchors]" >&2; exit 2 ;;
esac
