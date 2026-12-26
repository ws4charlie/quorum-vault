#!/usr/bin/env bash
# Shared by the scripts of the kind lane. Source it; it sets the names that make the cluster this checkout's own.
set -euo pipefail
QV_KIND_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
KDIR="$QV_KIND_ROOT/ci/kind"
# shellcheck source=versions.env
. "$KDIR/versions.env"
# One cluster per checkout (PR #104 names the compose projects the same way), so two checkouts and the compose e2e never collide.
QV_KIND_NAME="${QV_KIND_NAME:-qv-kind-$(printf %s "$QV_KIND_ROOT" | shasum | cut -c1-6)}"
CTX="kind-$QV_KIND_NAME"
WORK="$KDIR/.work/$QV_KIND_NAME"            # generated, gitignored: CAs, passwords, values files, test keys. Nothing in it is ever committed.
NS_BIZ=qv; NS_SIGN=qv-signing; NS_B=qv-party-b; NS_C=qv-party-c
NS_PKI=qv-openbao                               # OpenBao, the certificate authority of the lane (install.sh phase_pki); not part of ALL_NS
NS_PTEST=qv-ptest                           # the namespace the policy chart labels (policy.sh); not part of ALL_NS
ALL_NS="$NS_BIZ $NS_SIGN $NS_B $NS_C"
# The lane's EVM chain id (anvil, kindcfg, kindwd, kindgate, the load target), decided only here and not from the environment: 31337, anvil's own, a chain
# id no public network uses, so nothing the zone signs on the lane's anvil (a transaction, an EIP-3009 authorization) is valid on any public chain
# (kindcfg TestKindChainIDNotPublic).
export QV_KIND_CHAIN_ID=31337
# Base Sepolia's chain id: the real chain Gate's shard 1 pays on in kind-gate's base-sepolia mode (gate-sepolia.sh), fixed (not the lane's choice).
export QV_KIND_SEPOLIA_CHAIN_ID=84532
# The chain id of the in-cluster stand-in for Base Sepolia (deps/sepolia-sim.yaml, the gate-sepolia case): anvil's own, like the lane's, so no signature
# made in CI for the stand-in's token (Circle's address and domain) is valid on the real chain.
export QV_KIND_SEPOLIA_SIM_CHAIN_ID=31337
# The same two for Base mainnet (kind-gate CHAIN=base, README "Gate on Base mainnet (pilot)"): the real chain's id, fixed, and its stand-in's, anvil's own. No other
# file of the lane carries the real one (kindcfg TestKindBaseChainIDs).
export QV_KIND_BASE_CHAIN_ID=8453
export QV_KIND_BASE_SIM_CHAIN_ID=31337
export KUBECONFIG="${QV_KIND_KUBECONFIG:-$WORK/kubeconfig}"
# QV_KIND_PROFILE (README "Small machines"): how much CPU the lane's pods REQUEST. Decided and checked only here.
#   default (or unset): every request as the manifests and values-kind files write it
#   small: CPU requests of 10-50m (charts: values-kind-small.yaml; raw manifests: kind_requests; kube-system: kind_config and kind_system_requests),
#          for a 2-vCPU machine. CPU and memory limits and memory requests stay as they are.
QV_KIND_PROFILE="${QV_KIND_PROFILE:-default}"
case "$QV_KIND_PROFILE" in
  default|small) ;;
  *) echo "QV_KIND_PROFILE=$QV_KIND_PROFILE: unknown profile (default or small)" >&2; exit 2 ;;
esac
export QV_KIND_PROFILE
mkdir -p "$WORK"
k()  { kubectl --context "$CTX" "$@"; }
kn() { local ns="$1"; shift; kubectl --context "$CTX" -n "$ns" "$@"; }
hm() { helm --kube-context "$CTX" "$@"; }
log() { printf '\033[1m== %s\033[0m  (%ss)\n' "$*" "$SECONDS" >&2; }
arch() { case "$(uname -m)" in arm64|aarch64) echo arm64;; *) echo amd64;; esac; }
# The tag of an image, from `repo:tag|digest` lines
pinned_tag() { printf '%s\n' "$PINNED_IMAGES" | awk -F'|' 'NF==2{print $1}'; }
pinned_digest() { printf '%s\n' "$PINNED_IMAGES" | awk -F'|' -v t="$1" '$1==t{print $2}'; }
# docker pull with a bounded retry: 4 tries, 10s/20s/40s apart (a registry rate limit or a network blip failed the nightly of 2026-11-26). The last
# failure stops the lane with docker's own message.
pull_retry() {
  local ref="$1" try out log; log="$(mktemp "$WORK/pull.XXXXXX")"
  for try in 1 2 3 4; do
    if docker pull -q --platform "linux/$(arch)" "$ref" > "$log" 2>&1; then rm -f "$log"; return 0; fi   # not in $(...): trace_failures
    out="$(cat "$log")"
    [ "$try" = 4 ] && break
    echo "pull $ref failed (try $try of 4), again in $((10 * 2 ** (try - 1)))s: $out" >&2
    sleep $((10 * 2 ** (try - 1)))
  done
  rm -f "$log"; echo "pull $ref failed 4 times: $out" >&2
  return 1
}
# Pull by digest, retag, load into the node. Docker's containerd image store cannot `kind load docker-image` a multi-arch image, so ONE archive is made for this
# platform and loaded once (a single save is also much faster than one per image).
pull_pinned() {
  # Always pull BY DIGEST (instant when the content is there) and retag that exact image: a tag that already exists locally may be another image (a moved tag, a local build).
  local tag dig repo
  while IFS='|' read -r tag dig; do
    [ -n "$tag" ] || continue
    repo="${tag%:*}"
    pull_retry "$repo@$dig"
    docker tag "$repo@$dig" "$tag"
  done <<<"$(printf '%s\n' "$PINNED_IMAGES")"
}
load_images() {
  local tar="$WORK/images.tar"
  docker save --platform "linux/$(arch)" "$@" -o "$tar" 2>/dev/null || docker save "$@" -o "$tar"
  kind load image-archive "$tar" --name "$QV_KIND_NAME" >/dev/null
  rm -f "$tar"
}

# A port-forward on a FREE local port, ready before it returns (two checkouts, or two runs, never share one; one can never talk to the other's store).
#   pf_start NAMESPACE TARGET REMOTE_PORT   sets PF_PORT and PF_PID; stop with pf_stop
pf_start() {
  local ns="$1" target="$2" remote="$3" log; log="$(mktemp "$WORK/pf.XXXXXX")"; PF_LOG="$log"   # the forward's own output stays until pf_stop: a forward that drops by itself must say why
  kubectl --context "$CTX" -n "$ns" port-forward "$target" ":$remote" >"$log" 2>&1 &
  PF_PID=$!; disown "$PF_PID" 2> /dev/null || true   # no "Terminated" job message when it is stopped
  local i
  for i in $(seq 100); do
    PF_PORT="$(sed -n 's/^Forwarding from 127.0.0.1:\([0-9]*\) ->.*/\1/p' "$log" | head -1)"
    [ -n "$PF_PORT" ] && return 0
    kill -0 "$PF_PID" 2>/dev/null || { cat "$log" >&2; rm -f "$log"; PF_LOG=""; return 1; }
    sleep 0.2
  done
  cat "$log" >&2; rm -f "$log"; PF_LOG=""; kill "$PF_PID" 2>/dev/null; return 1
}
# The trust bundles qv-certs made in a namespace (immutable ConfigMaps, `qv-trust-<zone>-<hash>`), as helm flags: the charts take them as the CA file of their certificate volumes.
trust_args() {
  local ns="$1" z n
  for z in business signing; do
    n="$(kn "$ns" get configmap -l "quorumvault.io/trust-bundle=$z" -o jsonpath='{.items[0].metadata.name}' 2> /dev/null || true)"   # no bundle in this namespace (qv-certs not installed there): empty, the chart keeps the CA of its Secret
    if [ -n "$n" ]; then printf -- '--set tls.trust.%s=%s ' "$z" "$n"; fi
  done
  return 0
}
# The lane's values files of a chart, as helm flags: its values-kind.yaml, then, with QV_KIND_PROFILE=small, its values-kind-small.yaml (CPU requests
# only; helm merges it into values-kind.yaml, so the limits stay). Every helm install of the lane names its values-kind file through this
# (ci/helm kind_profile_test.go checks the scripts).   kind_values qv-party
kind_values() {
  printf -- '-f %s ' "deploy/helm/$1/values-kind.yaml"
  if [ "$QV_KIND_PROFILE" = small ]; then printf -- '-f %s ' "deploy/helm/$1/values-kind-small.yaml"; fi
  return 0
}
# The lane's raw manifests (deps/*.yaml, the CloudNativePG clusters of install.sh) pass through this on their way to kubectl apply: default copies
# them unchanged; small sets the CPU request of every `requests: { cpu: ... }` to KIND_SMALL_CPU and changes nothing else (limits, memory).
KIND_SMALL_CPU=20m
kind_requests() {
  if [ "$QV_KIND_PROFILE" = small ]; then sed -E "s/(requests: \{ cpu: )[0-9]+m?([,} ])/\1$KIND_SMALL_CPU\2/"; else cat; fi
}
# kind's cluster config (up.sh): kind.yaml with the pinned node image. With small, kubeadm also applies the patches kind_kubeadm_patches writes into
# DIR (mounted into the node): lower CPU requests of the control plane's static pods (650m by kubeadm's defaults). Takes effect when the cluster is made.
#   kind_config DIR
kind_config() {
  sed "s#^    image: .*#    image: $KIND_NODE_IMAGE#" "$KDIR/kind.yaml"
  [ "$QV_KIND_PROFILE" = small ] || return 0
  cat <<Y
    extraMounts:
      - { hostPath: $1, containerPath: /kind/qv-kubeadm-patches, readOnly: true }
    kubeadmConfigPatches:
      - |
        kind: InitConfiguration
        patches:
          directory: /kind/qv-kubeadm-patches
Y
}
# The kubeadm patches of the small profile (strategic merge on the static pods): CPU requests only, the limits are kubeadm's (none).
#   kind_kubeadm_patches DIR
KIND_SMALL_CONTROL_PLANE="kube-apiserver:50m kube-controller-manager:20m kube-scheduler:10m etcd:30m"   # component:cpu (up.sh checks the apiserver's)
kind_kubeadm_patches() {
  local d="$1" p
  mkdir -p "$d"
  for p in $KIND_SMALL_CONTROL_PLANE; do
    printf 'spec:\n  containers:\n    - name: %s\n      resources: { requests: { cpu: %s } }\n' "${p%%:*}" "${p##*:}" > "$d/${p%%:*}+strategic.yaml"
  done
}
# kube-system's own workloads with the small profile (up.sh, kubectl set resources --requests: limits stay), as kind/name:container=cpu
KIND_SMALL_SYSTEM="deployment/coredns:coredns=10m daemonset/kindnet:kindnet-cni=10m"
# Putting Helm releases back: a smoke case that changes a release records its revision first and rolls back to it when it ends (the runner fails a case that leaves other values, smoke/values-lib.sh).
#   REL0="$(rel_revs "$NS_BIZ/qv-business" "$NS_SIGN/qv-signing-core")"     before the case changes anything
#   rel_rollback "$REL0"                                                     in the case's EXIT trap, after its overlay files are removed
# The rollback is `helm rollback <release> <revision>`: the release gets the recorded revision's values and manifest back exactly (a new revision with the old content), which a re-install
# with "the values the case thinks it started from" does not guarantee (--reuse-values and --set leave explicit values that were defaults before).
rel_revs() { # NAMESPACE/RELEASE ... -> one "NAMESPACE/RELEASE REVISION" line each
  local r
  for r in "$@"; do printf '%s %s\n' "$r" "$(helm --kube-context "$CTX" history "${r##*/}" -n "${r%%/*}" --max 1 -o json 2>/dev/null | jq -r '.[0].revision // empty')"; done
}
rel_rollback() { # the lines rel_revs printed
  local r rev cur rc=0
  while read -r r rev; do
    [ -n "$r" ] && [ -n "$rev" ] || continue
    cur="$(rel_revs "$r" | awk '{print $2}')"
    [ "$cur" = "$rev" ] || helm --kube-context "$CTX" rollback "${r##*/}" "$rev" -n "${r%%/*}" --wait --timeout 6m > /dev/null 2>&1 || { echo "rel_rollback: could not put $r back to revision $rev" >&2; rc=1; }
  done <<< "$1"
  return $rc
}
# The values files of qv-business in the lane, as helm flags: values-kind.yaml, then the overlays other lane steps registered in the work dir
# ($WORK/values-business-*.yaml; gate.sh writes values-business-gate.yaml for AgentGate). Every later upgrade of the chart (smoke/upgrade.sh, gate.sh)
# uses it, so it installs what the cluster runs and not values-kind.yaml alone.
biz_values() {
  kind_values qv-business
  local f; for f in "$WORK"/values-business-*.yaml; do if [ -e "$f" ]; then printf -- '-f %s ' "$f"; fi; done
  return 0
}
# The values files of qv-signing-core in the lane, as helm flags: values-kind.yaml, then the overlays other lane steps registered ($WORK/values-signing-*.yaml;
# smoke/dkg-flow.sh writes values-signing-dkg.yaml for the ceremony runner). signing.sh core installs with it, so a re-run keeps what a case enabled.
sign_values() {
  kind_values qv-signing-core
  local f; for f in "$WORK"/values-signing-*.yaml; do if [ -e "$f" ]; then printf -- '-f %s ' "$f"; fi; done
  return 0
}
# The keep dir of Gate's keyset hot-1 (keep mode, QV_KIND_KEEP_GATE=1; README "Keep mode"): outside .work, so kind-down leaves it. The one place that decides it:
# QV_KIND_KEEP_DIR wins, else ~/.qv-kind-keep/<cluster name>. It must be absolute, and its real path (symbolic links resolved, letter case ignored on macOS)
# must be neither inside nor an ancestor of this checkout or the main checkout of its repository (it holds testnet key material, which never goes near git).
# real_path P: P with every symbolic link resolved (the deepest existing ancestor through cd -P, the rest appended as written)
real_path() {
  local p="$1" rest=""
  while [ ! -d "$p" ]; do rest="/${p##*/}$rest"; p="${p%/*}"; [ -n "$p" ] || p=/; done
  p="$(cd -P "$p" && pwd -P)"; p="${p%/}"
  printf '%s%s' "$p" "$rest"
}
keep_dir() {
  local d="${QV_KIND_KEEP_DIR:-$HOME/.qv-kind-keep/$QV_KIND_NAME}" real real_cmp r rr main
  case "$d" in /*) ;; *) echo "keep dir $d: must be an absolute path" >&2; return 1;; esac
  case "/$d/" in */../*|*/./*) echo "keep dir $d: no . or .. parts" >&2; return 1;; esac
  d="${d%/}"; [ -n "$d" ] || d=/
  real="$(real_path "$d")"
  # the repository: this checkout and the main checkout of its repository (git worktree list: the first entry), both through their real paths
  main="$(git -C "$QV_KIND_ROOT" worktree list --porcelain 2>/dev/null | sed -n '1s/^worktree //p')"
  for r in "$QV_KIND_ROOT" "$main"; do
    [ -n "$r" ] || continue
    rr="$(real_path "$r")"
    # macOS file systems ignore letter case: compare lower case there
    if [ "$(uname -s)" = Darwin ]; then rr="$(tr A-Z a-z <<< "$rr")"; real_cmp="$(tr A-Z a-z <<< "$real")"; else real_cmp="$real"; fi
    case "$real_cmp/" in "$rr"/*) echo "keep dir $d is inside the repository ($r): refused" >&2; return 1;; esac
    case "$rr/" in "${real_cmp%/}"/*) echo "keep dir $d contains the repository ($r): refused" >&2; return 1;; esac
  done
  printf %s "$d"
}
KEEP_MARK=.qv-kind-keep   # the file that marks a keep dir as the lane's own: forget.sh removes only a dir that has it
# A file's permission bits (e.g. 600) and its modification time (epoch seconds), on Linux (GNU stat) and macOS (BSD stat). GNU first: GNU `stat -f`
# is valid (filesystem status) and prints something else, while BSD `stat -c` fails, so the fallback is reached only on BSD. The one place in ci/kind
# that calls stat (gate-sepolia_test.sh fails on any other).
file_mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
file_mtime() { stat -c %Y "$1" 2>/dev/null || stat -f %m "$1"; }
# Waits for each background job by pid: a bare `wait` returns 0 whatever the jobs returned, so a failed `helm upgrade ... &` would pass. Fails if any job failed (after all have ended).
#   job_a & pa=$!; job_b & pb=$!; wait_all "$pa" "$pb"
wait_all() { local p rc=0; for p in "$@"; do wait "$p" || rc=1; done; return $rc; }
# Stops the port-forward. One that is already gone (it dropped by itself) is not an error of the stop, but it is reported with its own output: the connection broke while the caller was using it.
pf_stop() {
  if [ -n "${PF_PID:-}" ]; then
    if kill -0 "$PF_PID" 2>/dev/null; then kill "$PF_PID" 2>/dev/null || true
    else echo "pf_stop: the port-forward (pid $PF_PID) had already exited; its output:" >&2; sed 's/^/  | /' "${PF_LOG:-/dev/null}" >&2 2>/dev/null || true; fi
  fi
  [ -z "${PF_LOG:-}" ] || rm -f "$PF_LOG"
  PF_PID=""; PF_LOG=""; return 0
}

# A failing command in a setup script must say which one and where (set -e alone exits silently: a CI run once stopped right after "guard databases" with no error text). Call it right after sourcing this file.
# FAILED must mean a failure. bash 3.2 (macOS) runs the trap inside $(...) even where the caller handles the status (`if v="$(f)"`, `v="$(f)" || ...`,
# `[ "$(f)" = x ] || ...`); bash 5 does not, so CI does not show it. So a command in $(...) never says "no" by its status: it prints nothing and returns 0, or ends
# in `|| true` inside the $(...), or runs outside it with its output in a file. A status that is a real failure stays (gate-base_test.sh trace).
trace_failures() { set -E; trap 'echo "FAILED (exit $?): ${BASH_SOURCE[0]##*/}:$LINENO: $BASH_COMMAND" >&2' ERR; }
