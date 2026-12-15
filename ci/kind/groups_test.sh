#!/usr/bin/env bash
# Guard of the smoke's groups (ci/kind/smoke/groups, groups-lib.sh), no cluster: the real tree passes (every case in exactly one group, kind.yml's matrix runs exactly
# the file's groups), and each slip it is there for fails: a case left out of every group, a case in two groups, a group naming a case with no script, a group twice,
# an empty group, a matrix missing a group. A case added later and left out must fail CI, never be skipped.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/smoke/groups-lib.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fail=0; ok() { echo "ok: $*"; }; bad() { echo "FAIL: $*"; fail=1; }
groups_check "$here/smoke" "$here/smoke/groups" "$here/../../.github/workflows/kind.yml" > "$T/o" \
  && ok "the real groups cover every case once and match the kind.yml matrix ($(groups_names "$here/smoke/groups" | tr '\n' ' '))" || bad "the real groups: $(cat "$T/o")"
# a fake smoke dir: three cases and the files that are not cases
mkdir "$T/s"; for f in a b c run values-lib; do : > "$T/s/$f.sh"; done
printf 'g1 a b\ng2 c\n' > "$T/good"
printf 'jobs:\n  kind:\n    strategy:\n      matrix:\n        include:\n          - { group: g1, timeout: 30 }\n          - { group: g2, timeout: 30 }\n' > "$T/wf"
groups_check "$T/s" "$T/good" "$T/wf" > "$T/o" && ok "a good file passes (run.sh and *-lib.sh are not cases)" || bad "a good file failed: $(cat "$T/o")"
check() { # NAME FILE WANT-IN-OUTPUT [WORKFLOW]
  groups_check "$T/s" "$2" "${4:-}" > "$T/o"; rc=$?
  { [ $rc = 1 ] && grep -q "$3" "$T/o"; } && ok "$1 fails: $(head -1 "$T/o")" || bad "$1 passed ($rc): $(cat "$T/o")"
}
: > "$T/s/d.sh"; check "a new case in no group" "$T/good" "case d is in no group"; rm "$T/s/d.sh"
printf 'g1 a b\ng2 c b\n' > "$T/f"; check "a case in two groups" "$T/f" "case b is in 2 groups"
printf 'g1 a b x\ng2 c\n' > "$T/f"; check "a case with no script" "$T/f" "case x .* has no script"
printf 'g1 a b\ng1 c\n' > "$T/f"; check "a group named twice" "$T/f" "group g1 is named twice"
printf 'g1 a b c\ng2\n' > "$T/f"; check "an empty group" "$T/f" "group g2 has no case"
printf 'jobs:\n  kind:\n    strategy:\n      matrix:\n        include:\n          - { group: g1, timeout: 30 }\n' > "$T/wf1"
check "a matrix without a group" "$T/good" "the CI matrix" "$T/wf1"
# run.sh itself refuses a tree whose groups leave a case out (it would skip it otherwise)
cp -R "$here/smoke" "$T/real"; : > "$T/real/zz-new.sh"
"$T/real/run.sh" --list > "$T/o" 2>&1; rc=$?
{ [ $rc = 1 ] && grep -q 'case zz-new is in no group' "$T/o"; } && ok "run.sh with a case in no group fails before running anything" || bad "run.sh ran with a case left out ($rc): $(cat "$T/o")"
"$T/real/run.sh" --list --group base > "$T/o" 2>&1; [ $? = 1 ] && ok "so does one group's run (every CI job)" || bad "a group's run went on with a case left out: $(cat "$T/o")"
exit $fail
