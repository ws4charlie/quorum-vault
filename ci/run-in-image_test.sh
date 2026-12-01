#!/usr/bin/env bash
# Tests of ci/run-in-image.sh in scratch checkouts: whatever mpc-party/.deps holds on the host (a host build of cb-mpc, a symlink, nothing), the
# command runs with the image's cb-mpc at mpc-party/.deps, and the host's mpc-party/.deps is exactly as it was afterwards.
# Needs Docker and the CI image (ci/ensure-image.sh use). Runs in the prepush checks and in the build job of ci.yml.
set -uo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
fails=0; total=0
now() { perl -MTime::HiRes=time -e 'printf "%.3f\n", time'; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN{printf "%.2f", b-a}'; }
# A checkout with what ci/run-in-image.sh and ci/image-tag.sh read (the image tag must be the real one).
r="$tmp/r"
for f in ci/run-in-image.sh ci/image-tag.sh ci/qv-ci.Dockerfile ci/qv-ci.Dockerfile.dockerignore mpc-party/scripts/install-toolchain-linux.sh \
         mpc-party/scripts/fetch-build-cbmpc.sh mpc-party/cbmpc.pin go.mod mpc-party/go.mod mpc-party/api/go.mod; do
  mkdir -p "$r/$(dirname "$f")"; cp -p "$here/$f" "$r/$f"
done
[ "$(cd "$r" && ci/image-tag.sh)" = "$(cd "$here" && ci/image-tag.sh)" ] || { echo "FAIL: the scratch checkout has another image tag"; exit 1; }
d="$r/mpc-party/.deps"
# The state of the host's mpc-party/.deps: its kind, a symlink's target, and every path and file under it with its content.
state() {
  if [ -L "$d" ]; then echo "symlink -> $(readlink "$d")"
  elif [ -d "$d" ]; then echo dir; (cd "$d" && find . | LC_ALL=C sort && find . -type f | LC_ALL=C sort | xargs cat)
  elif [ -e "$d" ]; then echo other
  else echo absent; fi
}
# The command the container runs: cb-mpc's stamp, library and headers at mpc-party/.deps, where the cgo directives look.
probe='test -f mpc-party/.deps/BUILD_STAMP && test -f mpc-party/.deps/cb-mpc/lib/Release/libcbmpc.a && test -d mpc-party/.deps/cb-mpc/include && test -d mpc-party/.deps/openssl/include && ! test -e mpc-party/.deps/marker'
case_() { # case_ <description>   (after the setup of $d)
  local before after out rc
  before="$(state)"
  local t0; t0="$(now)"
  out="$(cd "$r" && ci/run-in-image.sh bash -c "$probe" 2>&1)"; rc=$?
  secs="$(since "$t0")"
  after="$(state)"
  total=$((total + 1))
  if [ "$rc" != 0 ]; then fails=$((fails + 1)); echo "FAIL: $1: the command failed ($rc): $out"
  elif [ "$before" != "$after" ]; then fails=$((fails + 1)); echo "FAIL: $1: mpc-party/.deps changed: before: $(head -1 <<<"$before") after: $(head -1 <<<"$after")"
  else echo "ok: $1 (${secs}s)"; fi
}
# The cost of the tmpfs and the copy: a bare container of the image, for comparison with the times of the cases.
t0="$(now)"; docker run --rm "$(cd "$r" && ci/image-tag.sh)" true >/dev/null 2>&1
echo "baseline: docker run of the image, no mount, no copy ($(since "$t0")s)"

mkdir -p "$d/cb-mpc/lib/Release"; echo "host build" > "$d/marker"; echo "mach-o" > "$d/cb-mpc/lib/Release/libcbmpc.a"
case_ "a host build (a directory with a marker)"
rm -rf "$d"; mkdir -p "$tmp/elsewhere"; echo "other build" > "$tmp/elsewhere/marker"; ln -s "$tmp/elsewhere" "$d"
case_ "a symlink to a directory outside the checkout"
echo "other build" | cmp -s - "$tmp/elsewhere/marker" || { fails=$((fails + 1)); echo "FAIL: the symlink's target changed"; }
rm -f "$d"; ln -s /opt/qv-ci/mpc-party/.deps "$d"
case_ "the symlink an older run-in-image left (dangling on a Mac)"
rm -f "$d"; ln -s /nonexistent/qv-deps "$d"
case_ "a dangling symlink to a path outside the checkout"
rm -f "$d"
case_ "no mpc-party/.deps"

echo "$((total - fails))/$total passed"
[ "$fails" = 0 ]
