# shellcheck shell=bash
# The smoke's groups (smoke/groups), shared by run.sh and ci/kind/groups_test.sh. Sourced; no cluster needed.
#   smoke_cases DIR                 the cases in DIR: every *.sh but run.sh and *-lib.sh, sorted
#   groups_names FILE               the group names, in order (not @all)
#   group_cases FILE NAME           NAME's cases, in order (nothing, status 1, when there is no such line); NAME @all is the single-lane order
#   matrix_groups WORKFLOW          the groups kind.yml's matrix runs: the `- { group: NAME, ... }` entries under `include:`, comments not counted
#   groups_check DIR FILE [WORKFLOW]  every case of DIR in exactly one group and exactly once in @all, no line naming a case that does not exist, no group twice,
#                                   a group never empty, no *-lib.sh executable (a library is sourced; an executable one would be a case run.sh never sees);
#                                   with WORKFLOW (kind.yml), its matrix lists exactly the file's groups. Prints each problem; status 1 if any
groups_lines() { sed -e 's/#.*//' "$1" | awk 'NF'; }
group_lines() { groups_lines "$1" | awk '$1 != "@all"'; }   # the groups only
smoke_cases() {
  local f n
  for f in "$1"/*.sh; do n="$(basename "$f" .sh)"; case "$n" in run|*-lib) ;; *) echo "$n" ;; esac; done | sort
}
groups_names() { group_lines "$1" | awk '{print $1}'; }
group_cases() {
  local out
  out="$(groups_lines "$1" | awk -v g="$2" '$1 == g {for (i = 2; i <= NF; i++) print $i; found = 1} END {exit !found}')" || return 1
  echo "$out"
}
matrix_groups() {
  # Only the list right under a line `include:`: each item `- { group: NAME, ... }`; a commented-out item (`# - { group: ... }`) or anything else ends nothing and counts for nothing.
  awk '
    /^[[:space:]]*include:[[:space:]]*(#.*)?$/ { inc = 1; next }
    inc && /^[[:space:]]*(#.*)?$/ { next }
    inc && /^[[:space:]]*-[[:space:]]*\{[[:space:]]*group:/ { s = $0; sub(/^[[:space:]]*-[[:space:]]*\{[[:space:]]*group:[[:space:]]*/, "", s); sub(/[^A-Za-z0-9_-].*/, "", s); print s; next }
    inc { inc = 0 }
  ' "$1"
}
groups_check() {
  local dir="$1" file="$2" wf="${3:-}" bad=0 c n f
  [ -s "$file" ] || { echo "groups: no file $file"; return 1; }
  for n in $(groups_names "$file" | sort | uniq -d); do echo "groups: group $n is named twice"; bad=1; done
  for n in $(group_lines "$file" | awk 'NF == 1 {print $1}'); do echo "groups: group $n has no case"; bad=1; done
  for f in "$dir"/*-lib.sh; do [ ! -x "$f" ] || { echo "groups: $f is executable: a *-lib.sh is a library (sourced), never a case; rename a case, or chmod -x a library"; bad=1; }; done
  [ "$(groups_lines "$file" | awk '$1 == "@all"' | wc -l | tr -d ' ')" = 1 ] || { echo "groups: $file needs exactly one line @all (the single-lane order)"; bad=1; }
  for c in $(smoke_cases "$dir"); do
    n="$(group_lines "$file" | awk -v c="$c" '{for (i = 2; i <= NF; i++) if ($i == c) k++} END {print k + 0}')"
    [ "$n" = 1 ] || { if [ "$n" = 0 ]; then echo "groups: case $c is in no group (add it to $file)"; else echo "groups: case $c is in $n groups"; fi; bad=1; }
    n="$(groups_lines "$file" | awk -v c="$c" '$1 == "@all" {for (i = 2; i <= NF; i++) if ($i == c) k++} END {print k + 0}')"
    [ "$n" = 1 ] || { echo "groups: case $c is $n times in @all (want once)"; bad=1; }
  done
  for c in $(groups_lines "$file" | awk '{for (i = 2; i <= NF; i++) print $i}' | sort -u); do
    [ -f "$dir/$c.sh" ] || { echo "groups: case $c (in $file) has no script $dir/$c.sh"; bad=1; }
  done
  if [ -n "$wf" ]; then
    local want got
    want="$(groups_names "$file" | sort | tr '\n' ' ')"
    got="$(matrix_groups "$wf" | sort | tr '\n' ' ')"
    [ "$want" = "$got" ] || { echo "groups: the CI matrix in $wf runs groups [${got% }], $file has [${want% }]"; bad=1; }
  fi
  return $bad
}
