#!/usr/bin/env bash
# Tests of keep mode's local guards (no cluster needed; kind.yml runs it before kind-up): the keep dir is never inside (or above) the repository, also
# through symbolic links and letter case, and kind-gate-forget removes only a lane keep dir, never a link, and asks first.   ci/kind/keep_test.sh
# Every refusal is checked by its own message (a case refused for another reason, or a broken lib.sh, fails), and a valid path must pass.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
t="$(mktemp -d)"; t="$(cd -P "$t" && pwd -P)"
export QV_KIND_KUBECONFIG="$t/kubeconfig" QV_KIND_NAME=qv-kind-keeptest
cleanup() { rm -rf "$t" "$root/ci/kind/.work/qv-kind-keeptest" "${fake:-}"; }   # lib.sh makes the work dir of the name it is given
trap cleanup EXIT
fail=0; ok() { echo "ok: $*"; }; bad() { echo "FAIL: $*"; fail=1; }
# kd LIB_DIR: keep_dir of the lib.sh in LIB_DIR; stdout to $t/out, stderr to $t/err
kd() { ( . "$1/lib.sh"; keep_dir ) > "$t/out" 2> "$t/err"; }
accept() { # name dir want
  if QV_KIND_KEEP_DIR="$2" kd "$here" && [ "$(cat "$t/out")" = "$3" ]; then ok "$1"; else bad "$1: got '$(cat "$t/out")' / $(cat "$t/err")"; fi
}
refuse() { # name dir message-part [lib-dir]
  if QV_KIND_KEEP_DIR="$2" kd "${4:-$here}"; then bad "$1: $2 accepted"
  elif grep -qF -- "$3" "$t/err"; then ok "$1"
  else bad "$1: refused for another reason: $(cat "$t/err")"; fi
}

# positive controls
if HOME=/h QV_KIND_KEEP_DIR= kd "$here" && [ "$(cat "$t/out")" = /h/.qv-kind-keep/qv-kind-keeptest ]; then ok "default ~/.qv-kind-keep/<name>"; else bad "default keep dir: $(cat "$t/out") $(cat "$t/err")"; fi
accept "QV_KIND_KEEP_DIR wins (a valid path outside the repository)" "$t/k/" "$t/k"
accept "a symlinked parent outside the repository is fine" "$(ln -s "$t" "$t/elsewhere" && echo "$t/elsewhere/k")" "$t/elsewhere/k"

# refusals, each by its own rule
refuse "relative path" relative/dir "must be an absolute path"
refuse ".. part" "$t/a/../b" "no . or .. parts"
refuse "the checkout itself" "$root" "inside the repository"
refuse "inside the checkout" "$root/ci/kind/.work/x" "inside the repository"
refuse "an ancestor of the checkout" "$(dirname "$root")" "contains the repository"
refuse "root" / "contains the repository"
ln -s "$root" "$t/link-to-repo"
refuse "a symlinked parent that points into the repository" "$t/link-to-repo/keep" "inside the repository"
refuse "a keep dir that is itself a link into the repository" "$t/link-to-repo" "inside the repository"
main="$(git -C "$root" worktree list --porcelain | sed -n '1s/^worktree //p')"
refuse "inside the main checkout of the repository" "$main/keep" "inside the repository"
if [ "$(uname -s)" = Darwin ]; then
  refuse "the checkout in another letter case (macOS)" "$(tr a-z A-Z <<< "$root")/keep" "inside the repository"
  # a checkout under /private/tmp and a keep dir given as /tmp/...: a copy of lib.sh at /private/tmp/<x>/ci/kind is a checkout there
  fake="$(mktemp -d /private/tmp/qv-keeptest.XXXXXX)"; mkdir -p "$fake/ci/kind"; cp "$here/lib.sh" "$here/versions.env" "$fake/ci/kind/"
  refuse "/tmp/... for a checkout under /private/tmp (macOS)" "/tmp/${fake#/private/tmp/}/keep" "inside the repository" "$fake/ci/kind"
else
  echo "skip: letter case and /tmp vs /private/tmp (macOS only)"
fi

# forget: a dir without the mark and a symbolic link are never removed; a lane keep dir only after a yes (YES=1, or "yes" at the prompt)
f() { QV_KIND_KEEP_DIR="$1" "$here/forget.sh" > "$t/out" 2> "$t/err"; }
mkdir -p "$t/other" && touch "$t/other/f"
if YES=1 f "$t/other" < /dev/null; then bad "forget removed a dir without the mark"; elif [ -f "$t/other/f" ] && grep -q "not a lane keep dir" "$t/err"; then ok "forget refuses an unmarked dir"; else bad "unmarked dir: $(cat "$t/err")"; fi
mkdir -p "$t/keep" && echo x > "$t/keep/.qv-kind-keep" && ln -s "$t/keep" "$t/keep-link"
if YES=1 f "$t/keep-link" < /dev/null; then bad "forget followed a link"; elif [ -d "$t/keep" ] && grep -q "symbolic link" "$t/err"; then ok "forget refuses a symbolic link"; else bad "link: $(cat "$t/err")"; fi
if f "$t/keep" < /dev/null; then bad "forget without YES and without a terminal ran"; elif [ -d "$t/keep" ] && grep -q "not a terminal" "$t/err"; then ok "forget asks first (no terminal: refused)"; else bad "no terminal: $(cat "$t/err")"; fi
# the prompt on a terminal (a pseudo-terminal from python3 gives forget.sh one), answered "no" and then "yes"
tty_forget() { # answer
  QV_KIND_KEEP_DIR="$t/keep" python3 -I -c '
import os, pty, subprocess, sys, time
m, s = pty.openpty()
p = subprocess.Popen([sys.argv[1]], stdin=s, stdout=s, stderr=s, close_fds=True)
os.close(s); time.sleep(1); os.write(m, (sys.argv[2] + "\n").encode())
out = b""
while True:
    try: b = os.read(m, 4096)
    except OSError: break
    if not b: break
    out += b
p.wait(); sys.stdout.write(out.decode(errors="replace"))' "$here/forget.sh" "$1" > "$t/out" 2>&1
}
if command -v python3 > /dev/null; then
  tty_forget no; if [ -d "$t/keep" ] && grep -q "kept $t/keep" "$t/out"; then ok "forget: the answer no keeps the dir"; else bad "answer no: $(cat "$t/out")"; fi
  tty_forget yes; if [ ! -e "$t/keep" ] && grep -q "removed $t/keep" "$t/out"; then ok "forget: the answer yes removes it"; else bad "answer yes: $(cat "$t/out")"; fi
  mkdir -p "$t/keep" && echo x > "$t/keep/.qv-kind-keep"
else
  bad "python3 is missing: the prompt is untested"
fi
if YES=1 f "$t/keep" < /dev/null && [ ! -e "$t/keep" ]; then ok "forget YES=1 removes the keep dir"; else bad "forget YES=1: $(cat "$t/err")"; fi
if YES=1 f "$t/keep" < /dev/null && grep -q "nothing to forget" "$t/out"; then ok "forget with no keep dir is a no-op"; else bad "forget with no keep dir: $(cat "$t/err")"; fi

[ "$fail" = 0 ] && echo "keep_test: all ok" || echo "keep_test: FAILED"
exit "$fail"
