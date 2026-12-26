#!/usr/bin/env bash
# Test of values_diff (ci/kind/smoke/values-lib.sh): a case that changed, removed or added a release fails; an unchanged lane passes; an entry in the allow file with a reason lets one through.
set -uo pipefail
. "$(dirname "$0")/smoke/values-lib.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fail=0; ok() { echo "ok: $*"; }; bad() { echo "FAIL: $*"; fail=1; }
tab() { printf '%s\t%s\n' "$1" "$2"; }
{ tab qv/qv-business aaa; tab qv-signing/qv-signing-core bbb; } > "$T/before"
cp "$T/before" "$T/same"
values_diff "$T/before" "$T/same" zone /dev/null > "$T/o" && ok "an unchanged lane passes" || bad "an unchanged lane failed: $(cat "$T/o")"
{ tab qv/qv-business aaa; tab qv-signing/qv-signing-core CHANGED; } > "$T/changed"
values_diff "$T/before" "$T/changed" dkg-flow /dev/null > "$T/o"; rc=$?
{ [ $rc = 1 ] && grep -q 'qv-signing/qv-signing-core CHANGED' "$T/o" && grep -q 'dkg-flow' "$T/o"; } && ok "a changed release fails the case: $(head -1 "$T/o")" || bad "a changed release passed ($rc): $(cat "$T/o")"
tab qv/qv-business aaa > "$T/removed"
values_diff "$T/before" "$T/removed" x /dev/null > "$T/o"; [ $? = 1 ] && grep -q REMOVED "$T/o" && ok "a removed release fails" || bad "a removed release passed"
{ cat "$T/before"; tab qv/extra ccc; } > "$T/added"
values_diff "$T/before" "$T/added" x /dev/null > "$T/o"; [ $? = 1 ] && grep -q ADDED "$T/o" && ok "an added release fails" || bad "an added release passed"
printf 'dkg-flow\tqv-signing/qv-signing-core\tthe test says so\n' > "$T/allow"
values_diff "$T/before" "$T/changed" dkg-flow "$T/allow" > "$T/o" && ok "a listed change passes" || bad "a listed change failed: $(cat "$T/o")"
values_diff "$T/before" "$T/changed" other-case "$T/allow" > "$T/o"; [ $? = 1 ] && ok "the list is per case" || bad "another case got the allowance"
printf 'dkg-flow\tqv/qv-business\treason\n' > "$T/allow2"
values_diff "$T/before" "$T/changed" dkg-flow "$T/allow2" > "$T/o"; [ $? = 1 ] && ok "the list is per release" || bad "another release got the allowance"
printf '# a comment\n*\t*\tall\n' > "$T/allow3"
values_diff "$T/before" "$T/changed" any "$T/allow3" > "$T/o" && ok "* matches any case and release" || bad "* did not match"
# the lane's own list: `gate` (anvil mode) after gate-sepolia or gate-base removes their release; another case may not
for r in qv/qv-business-base-sepolia qv/qv-business-base; do
  { cat "$T/before"; tab "$r" ddd; } > "$T/second"
  values_diff "$T/second" "$T/before" gate "$(dirname "$0")/smoke/values-changes" > "$T/o" && ok "gate may remove $r" || bad "gate may not remove $r: $(cat "$T/o")"
  values_diff "$T/second" "$T/before" zone "$(dirname "$0")/smoke/values-changes" > "$T/o"; [ $? = 1 ] && ok "zone may not remove $r" || bad "zone may remove $r"
done
exit $fail
