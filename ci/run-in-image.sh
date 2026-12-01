#!/usr/bin/env bash
# Runs a command in the CI image, in the checkout, as the caller's user, on the host network (so 127.0.0.1 is the runner: Postgres, bitcoind,
# Temporal, Redpanda and anvil are where they are today), with the Docker socket (the tests run `docker compose restart bitcoind`).
# The checkout is mounted at its own path, so compose names its project the same as the host does. The Go module and build caches live in
# $QV_GO_CACHE (default ~/.cache/qv-go) on the host, which the jobs cache between runs.
#   ci/run-in-image.sh make test-e2e-btc-recovery
#
# cb-mpc comes from the image (/opt/qv-ci/mpc-party/.deps). The cgo directives of mpc-party/internal/cbmpc read ${SRCDIR}/../../.deps, so the
# container needs it at mpc-party/.deps of the checkout. A tmpfs is mounted there, on top of whatever the host has (a host build with macOS
# objects, a symlink, or nothing), and the entries of the image's cb-mpc are copied into it (69 MB, about 0.1 s) before the command runs:
# the entries, not the directory, whose times cp cannot set on the tmpfs root. Any Docker version does this (CI's runner has API 1.48).
# The host's mpc-party/.deps is never written: the tmpfs exists only in the container. When the host has nothing there, Docker leaves an empty
# directory as the mount point; it is removed again. A symlink to /opt/qv-ci/mpc-party/.deps (what older versions of this script left)
# already shows the image's cb-mpc in the container, and a tmpfs there would hide the copy's source: it gets no mount.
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
src=/opt/qv-ci/mpc-party/.deps
if [ -L "$deps" ] && [ "$(readlink "$deps")" = "$src" ]; then
  docker "${args[@]}" "$IMAGE" "$@"
  exit
fi
absent=0; [ -e "$deps" ] || [ -L "$deps" ] || absent=1
# The empty mount point Docker makes for a checkout that has no mpc-party/.deps goes again (rmdir: only while it is an empty directory).
[ "$absent" = 0 ] || trap '[ -d "$deps" ] && [ ! -L "$deps" ] && rmdir "$deps" 2>/dev/null; true' EXIT
args+=(--mount "type=tmpfs,target=$ROOT/$deps,tmpfs-mode=1777")
docker "${args[@]}" "$IMAGE" bash -c 'shopt -s dotglob && cp -a "$0"/* mpc-party/.deps/ && exec "$@"' "$src" "$@"
