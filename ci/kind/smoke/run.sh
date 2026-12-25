#!/usr/bin/env bash
# The smoke set (design note K8s-deployment.md §9). Each case is a script here; this runs them in order and says which failed.
#   ci/kind/smoke/run.sh                  every case on this lane, in the order of the line @all of smoke/groups (the single-lane order; teesim last: it replaces the three parties)
#   ci/kind/smoke/run.sh --group NAME     one group's cases, in order: what one CI job runs on its own fresh lane (make kind-smoke GROUP=NAME)
#   ci/kind/smoke/run.sh case ...         these cases, in this order
#   ci/kind/smoke/run.sh --list [--group NAME]  print the cases that would run, run nothing
# Without explicit cases, every case must be in exactly one group (smoke/groups-lib.sh groups_check): a case left out fails the run, it is never skipped.
# Each case's whole output also goes to its own log file (QV_KIND_SMOKE_LOGS, default the lane's work dir), and the full output of every failed case is printed
# again at the end, so a CI log that shows only the tail still has the cause.
set -uo pipefail
here="$(dirname "${BASH_SOURCE[0]}")"
if [ "${1:-}" = "--pending" ]; then
  cat <<P
pending (not implemented, on purpose):
  none
P
  exit 0
fi
. "$here/groups-lib.sh"
list=0 group=""
while [ $# -gt 0 ]; do
  case "$1" in
    --list) list=1; shift ;;
    --group) group="${2:?--group NAME}"; shift 2 ;;
    *) break ;;
  esac
done
if [ $# -gt 0 ]; then
  [ -z "$group" ] || { echo "run.sh: give a group or cases, not both" >&2; exit 2; }
  cases=("$@")
else
  groups_check "$here" "$here/groups" >&2 || { echo "smoke: FAILED: the groups do not cover the cases exactly (above)" >&2; exit 1; }
  if [ -n "$group" ]; then
    names="$(group_cases "$here/groups" "$group")" || { echo "run.sh: no group $group (groups: $(groups_names "$here/groups" | tr '\n' ' '))" >&2; exit 2; }
  else
    names="$(group_cases "$here/groups" @all)"   # the single-lane order main ran before the split
  fi
  cases=(); while read -r c; do cases+=("$c"); done <<< "$names"
fi
if [ "$list" = 1 ]; then printf '%s\n' "${cases[@]}"; exit 0; fi
# never on a cluster that holds the Base mainnet wallet's key (gate-base.sh): the cases change the zone, onboard other Gates and end with teesim, which replaces the parties
( . "$here/../lib.sh"; . "$here/../gate-base.sh"; main_refuse_other run.sh kind-smoke sim && main_refuse_cluster run.sh kind-smoke ) || exit 1
logs="${QV_KIND_SMOKE_LOGS:-}"
if [ -z "$logs" ]; then logs="$(. "$here/../lib.sh" && echo "$WORK/smoke-logs")"; fi
mkdir -p "$logs"
# Around every case the Helm releases' values are recorded and compared (values-lib.sh): a case leaves the lane as it found it, or lists the change in values-changes with a reason.
. "$here/values-lib.sh"
snap() ( . "$here/../lib.sh"; . "$here/values-lib.sh"; values_snapshot "$1" )
fail=()
for c in "${cases[@]}"; do
  echo "=== $c"
  t=$SECONDS
  have_snap=0; snap "$logs/$c.values.before" 2> "$logs/$c.values.err" && have_snap=1
  if "$here/$c.sh" 2>&1 | tee "$logs/$c.log"; then ok=1; else ok=0; fi
  if [ "$have_snap" = 1 ]; then
    if snap "$logs/$c.values.after" > /dev/null 2>&1; then
      if ! msg="$(values_diff "$logs/$c.values.before" "$logs/$c.values.after" "$c" "$here/values-changes")"; then echo "$msg" | tee -a "$logs/$c.log"; ok=0; fi
    else echo "values: could not read the releases after case $c" | tee -a "$logs/$c.log"; ok=0; fi
  else echo "values: could not read the releases before case $c (is the lane up?)" | tee -a "$logs/$c.log"; ok=0; fi
  if [ "$ok" = 1 ]; then echo "--- $c: ok ($((SECONDS - t)) s)"; else echo "--- $c: FAILED ($((SECONDS - t)) s)"; fail+=("$c"); fi
done
[ ${#fail[@]} -eq 0 ] && { echo "smoke: all ok"; exit 0; }
for c in "${fail[@]}"; do
  echo "=== full output of the failed case $c ($logs/$c.log)"
  cat "$logs/$c.log"
  echo "=== end of $c"
done
echo "smoke: FAILED: ${fail[*]}"; exit 1
