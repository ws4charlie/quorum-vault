# The lane's release values, recorded around every smoke case (ci/kind/smoke/run.sh): a case leaves the Helm releases' values as it found them, or says so in ci/kind/smoke/values-changes.
# The slip this stops: dkg-flow (V13a) re-installed qv-signing-core with the lane's base config and reverted what gate.sh had applied; the next case, zone, failed in CI's order while
# the order the hand ran locally hid it.
#   values_snapshot FILE        one line per release: "<namespace>/<name><TAB><sha of `helm get values -a`>". Needs the lane's helm (lib.sh) and fails when it cannot read a release.
#   values_diff BEFORE AFTER CASE ALLOWFILE   prints a line per release the case added, removed or changed values of, unless ALLOWFILE lists it (case<TAB>release<TAB>reason; "*" matches
#                                             any case or release); returns 1 when something was printed.

values_snapshot() { # FILE
  local out="$1" ns name
  : > "$out"
  helm --kube-context "$CTX" ls -A -o json 2>/dev/null | jq -r '.[] | [.namespace, .name] | @tsv' | sort > "$out.list" || return 1
  [ -s "$out.list" ] || { echo "values_snapshot: helm lists no release (is the lane up?)" >&2; return 1; }
  while IFS=$'\t' read -r ns name; do
    printf '%s/%s\t%s\n' "$ns" "$name" "$(helm --kube-context "$CTX" get values -a -n "$ns" "$name" -o json 2>/dev/null | jq -S -c . | shasum | cut -c1-40)" >> "$out" || return 1
  done < "$out.list"
  rm -f "$out.list"
}

values_diff() { # BEFORE AFTER CASE ALLOWFILE
  local before="$1" after="$2" case_="$3" allow="${4:-/dev/null}" bad=0 rel b a
  allowed() { awk -F'\t' -v c="$case_" -v r="$1" '!/^#/ && NF >= 3 && ($1 == c || $1 == "*") && ($2 == r || $2 == "*") {found=1} END{exit !found}' "$allow" 2>/dev/null; }
  while IFS=$'\t' read -r rel b; do
    a="$(awk -F'\t' -v r="$rel" '$1 == r {print $2}' "$after")"
    if [ -z "$a" ]; then
      allowed "$rel" || { echo "case $case_: the release $rel was REMOVED"; bad=1; }
    elif [ "$a" != "$b" ]; then
      allowed "$rel" || { echo "case $case_: the values of the release $rel CHANGED (helm get values -a: $b -> $a)"; bad=1; }
    fi
  done < "$before"
  while IFS=$'\t' read -r rel a; do
    grep -q "^$rel	" "$before" || allowed "$rel" || { echo "case $case_: the release $rel was ADDED"; bad=1; }
  done < "$after"
  if [ "$bad" = 1 ]; then
    echo "case $case_ must leave the releases' values as it found them: restore them (an EXIT trap that upgrades the release again, as smoke/dkg-flow.sh and gate-onboarding.sh do) or, when the change is the case's purpose, list it with a reason in ci/kind/smoke/values-changes"
    return 1
  fi
  return 0
}
