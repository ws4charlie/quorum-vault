#!/usr/bin/env bash
# One command: a kind cluster for this checkout with the dependencies and the four real charts installed and ready.   make kind-up
#   ci/kind/up.sh            everything
#   ci/kind/up.sh cluster    only the cluster, cert-manager and the database operator (phase 1)
# Phases are idempotent: run it again after a failure.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
trace_failures
cd "$QV_KIND_ROOT"
PHASE="${1:-all}"

need() { command -v "$1" >/dev/null || { echo "FATAL: $1 is not installed (README: prerequisites)" >&2; exit 1; }; }
for t in docker kind kubectl helm openssl jq; do need "$t"; done
docker info >/dev/null 2>&1 || { echo "FATAL: docker is not running" >&2; exit 1; }

phase_images() {
  log "images: dependencies by digest, services from this checkout"
  pull_pinned
  # always built: the docker layer cache makes an unchanged image a no-op, and a stale image against a newer chart fails in confusing ways (a flag the chart passes and the old binary lacks).
  # QV_KIND_SKIP_BUILD=1 keeps what is there. The image names are forced to the ones the values-kind files and load_images use, whatever the caller exported.
  if [ "${QV_KIND_SKIP_BUILD:-}" != 1 ]; then log "building the service images"; QV_IMAGE_PREFIX=qv-image/ QV_IMAGE_TAG=local deploy/images/build.sh $LOCAL_IMAGES >&2; fi
}

# Keycloak's name is keycloak.localhost (deps/keycloak.yaml KC_HOSTNAME, the issuer): browsers and curl on the Mac resolve *.localhost to loopback, where
# kind-console-forward listens. A pod must reach the Keycloak Service under the same name (the core fetches the issuer's discovery document and JWKS), so the
# cluster's CoreDNS answers keycloak.localhost with the Service's address. Go's resolver (CGO off), glibc and musl send *.localhost to DNS like any name;
# a resolver that answered it with loopback itself would make the core fail to reach the issuer (no token verifies), not reach something else.
keycloak_dns() {
  local rule="rewrite name exact keycloak.localhost keycloak.$NS_BIZ.svc.cluster.local" cf
  cf="$(kn kube-system get configmap coredns -o jsonpath='{.data.Corefile}')"
  local re="${rule//./\\.}" kube='^[[:space:]]+kubernetes cluster\.local([[:space:]]|$)'
  if grep -qE "^[[:space:]]+$re[[:space:]]*\$" <<<"$cf"; then return 0; fi
  grep -qE "$kube" <<<"$cf" || { echo "FATAL: CoreDNS Corefile has no 'kubernetes cluster.local' line to put the keycloak.localhost rewrite before" >&2; exit 1; }
  log "CoreDNS: keycloak.localhost -> keycloak.$NS_BIZ.svc"
  # the rule goes right before the kubernetes line, with its indentation; only data.Corefile changes (labels, annotations, other keys stay)
  cf="$(KUBE="$kube" awk -v r="$rule" '$0 ~ ENVIRON["KUBE"] && !done { match($0, /^[[:space:]]+/); print substr($0, 1, RLENGTH) r; done=1 } { print }' <<<"$cf")"
  kn kube-system patch configmap coredns --type merge -p "$(jq -n --arg c "$cf" '{data:{Corefile:$c}}')" >/dev/null
  kn kube-system rollout restart deployment/coredns >/dev/null
  kn kube-system rollout status deployment/coredns --timeout=120s >/dev/null
}

# QV_KIND_PROFILE=small: kube-system's own workloads request less CPU (lib.sh KIND_SMALL_SYSTEM; requests only, the limits stay). The control plane's
# static pods got theirs when the cluster was made (kind_config); a cluster made with the default profile keeps kubeadm's requests: make kind-down first.
system_requests() {
  [ "$QV_KIND_PROFILE" = small ] || return 0
  local w obj c cpu want have
  # a cluster made under the default profile keeps kubeadm's control-plane requests (650m): say so, do not fail
  want="$(tr ' ' '\n' <<<"$KIND_SMALL_CONTROL_PLANE" | sed -n 's/^kube-apiserver://p')"
  have="$(kn kube-system get pod -l component=kube-apiserver -o jsonpath='{.items[0].spec.containers[0].resources.requests.cpu}' 2>/dev/null || true)"
  if [ "$have" != "$want" ]; then
    echo "WARNING: QV_KIND_PROFILE=small, but cluster $QV_KIND_NAME was created under the default profile: its control plane still requests kubeadm's CPU (kube-apiserver ${have:-?}, not $want; about 650m in all). make kind-down, then make kind-up with QV_KIND_PROFILE=small, for the full saving" >&2
  fi
  for w in $KIND_SMALL_SYSTEM; do
    obj="${w%%:*}"; c="${w#*:}"; cpu="${c#*=}"; c="${c%%=*}"
    [ "$(kn kube-system get "$obj" -o jsonpath="{.spec.template.spec.containers[?(@.name==\"$c\")].resources.requests.cpu}")" = "$cpu" ] && continue
    log "small profile: $obj $c requests cpu $cpu"
    kn kube-system set resources "$obj" -c "$c" --requests="cpu=$cpu" >/dev/null
    kn kube-system rollout status "$obj" --timeout=120s >/dev/null
  done
}

phase_cluster() {
  if kind get clusters 2>/dev/null | grep -qx "$QV_KIND_NAME"; then log "cluster $QV_KIND_NAME exists"; else
    log "kind cluster $QV_KIND_NAME"
    if [ "$QV_KIND_PROFILE" = small ]; then kind_kubeadm_patches "$WORK/kubeadm-patches"; fi
    kind_config "$WORK/kubeadm-patches" > "$WORK/kind.yaml"
    KUBECONFIG="$KUBECONFIG" kind create cluster --name "$QV_KIND_NAME" --config "$WORK/kind.yaml" --wait 180s >&2
  fi
  KUBECONFIG="$KUBECONFIG" kind export kubeconfig --name "$QV_KIND_NAME" >/dev/null
  log "loading images into the node"
  local imgs=() t
  while read -r t; do [ -n "$t" ] && imgs+=("$t"); done <<<"$(pinned_tag)"
  for t in $LOCAL_IMAGES; do imgs+=("qv-image/$t:local"); done
  load_images "${imgs[@]}"
  for n in $ALL_NS; do k create namespace "$n" --dry-run=client -o yaml | k apply -f - >/dev/null; done
  keycloak_dns
  system_requests
  hm repo add jetstack https://charts.jetstack.io --force-update >/dev/null
  hm repo add cnpg https://cloudnative-pg.github.io/charts --force-update >/dev/null
  log "cert-manager $CERT_MANAGER_CHART"
  hm upgrade --install cert-manager jetstack/cert-manager --version "$CERT_MANAGER_CHART" -n cert-manager --create-namespace \
    --set crds.enabled=true --set global.leaderElection.namespace=cert-manager --wait --timeout 4m >/dev/null
  log "CloudNativePG operator $CNPG_CHART"
  hm upgrade --install cnpg cnpg/cloudnative-pg --version "$CNPG_CHART" -n cnpg-system --create-namespace --wait --timeout 4m >/dev/null
}

case "$PHASE" in
  images)  phase_images ;;
  cluster) phase_images; phase_cluster ;;
  all)     phase_images; phase_cluster; "$KDIR/install.sh" ;;
  *) echo "usage: up.sh [all|images|cluster]" >&2; exit 2 ;;
esac
log "done"
