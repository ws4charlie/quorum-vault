#!/usr/bin/env bash
# Runs a command in the CI image, in the checkout, as the caller's user, on the host network (so 127.0.0.1 is the runner: Postgres, bitcoind,
# Temporal, Redpanda and anvil are where they are today), with the Docker socket (the tests run `docker compose restart bitcoind`).
# The checkout is mounted at its own path, so compose names its project the same as the host does. The Go module and build caches live in
# $QV_GO_CACHE (default ~/.cache/qv-go) on the host, which the jobs cache between runs.
#   ci/run-in-image.sh make test-e2e-btc-recovery
#
# cb-mpc comes from the image (/opt/qv-ci/mpc-party/.deps). The cgo directives of mpc-party/internal/cbmpc read ${SRCDIR}/../../.deps, so the
# container needs it at mpc-party/.deps of the checkout. It is mounted there read-only, straight from the image (an image mount), on top of
# whatever the host has there: a host build (macOS objects), a symlink, or nothing. The host's mpc-party/.deps is never written: the mount
# exists only in the container. When the host has nothing there, Docker leaves an empty directory as the mount point; it is removed again.
# A Docker engine without image mounts (API < 1.49) falls back to a symlink, which needs a checkout without a host build in mpc-party/.deps.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
IMAGE="$(ci/image-tag.sh)"
CACHE="${QV_GO_CACHE:-$HOME/.cache/qv-go}"
mkdir -p "$CACHE/mod" "$CACHE/build"
args=(run --rm --network host --user "$(id -u):$(id -g)"
  -v "$ROOT:$ROOT" -w "$ROOT"
  -v "$CACHE:/qv-go" -e GOMODCACHE=/qv-go/mod -e GOCACHE=/qv-go/build
  -e HOME=/tmp/qv-home)
if [ -S /var/run/docker.sock ]; then
  gid="$(stat -c %g /var/run/docker.sock 2>/dev/null || stat -f %g /var/run/docker.sock)"
  args+=(-v /var/run/docker.sock:/var/run/docker.sock --group-add "$gid")
fi
# The job's environment: the variables the Makefile and the tests read.
for v in $(compgen -e | grep -E '^(QV_|DATABASE_URL$|CGO_ENABLED$|CC$|CXX$|COMPOSE_|SOFTHSM2_CONF$)'); do args+=(-e "$v"); done

deps=mpc-party/.deps
api="$(docker version --format '{{.Server.APIVersion}}' 2>/dev/null || echo 0)"
if [ "$(printf '%s\n1.49\n' "$api" | sort -V | head -1)" = 1.49 ]; then
  absent=0; [ -e "$deps" ] || [ -L "$deps" ] || absent=1
  args+=(--mount "type=image,source=$IMAGE,target=$ROOT/$deps,image-subpath=opt/qv-ci/mpc-party/.deps")
  # The empty mount point Docker makes for a checkout that has no mpc-party/.deps goes again (rmdir: only while it is an empty directory).
  [ "$absent" = 0 ] || trap '[ -d "$deps" ] && [ ! -L "$deps" ] && rmdir "$deps" 2>/dev/null; true' EXIT
  docker "${args[@]}" "$IMAGE" "$@"
  exit
fi
if [ -e "$deps" ] && [ ! -L "$deps" ]; then
  echo "run-in-image: Docker API $api has no image mounts (needs 1.49), and mpc-party/.deps is a host build of cb-mpc; move it away: the image has its own (/opt/qv-ci/mpc-party/.deps)" >&2
  exit 1
fi
exec docker "${args[@]}" "$IMAGE" bash -c 'ln -sfn /opt/qv-ci/mpc-party/.deps mpc-party/.deps && exec "$@"' qv-ci "$@"
