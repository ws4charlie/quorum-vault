#!/usr/bin/env bash
# Stops and resumes signing for the wallet of the Gate that kind-gate onboarded (README "Stop and resume").
#   make kind-gate-pause     the Vault signs nothing for the Gate wallet from the moment it reports success, until kind-gate-resume
#   make kind-gate-resume    puts kind-gate's own setting back in force. Refused, and still paused, when anything but kind-gate and this script changed the setting
#                            (before the pause or during it): the databases' own append-only history says so. DROP_CHANGES=1 undoes those changes
# The pause is a gate setting (kindgate pause): the wallet stays Gate-governed, every limit is 0 and no usable Gate key is left. It is signed by the lane's two
# operators and applied to the guard databases of the gateway and of both cosigners, where each of them reads it at every decision. It is chosen over scaling the
# gateway or the cosigners to 0 because it is state of the signing side, not of a Deployment: pod restarts, a node restart and a helm upgrade keep it.
# The mark `paused` goes into the work dir and the keep dir first: kind-gate reads it and keeps the pause, also in a new cluster restored from that keep dir.
# A signature the Vault handed out before the pause stays valid until its validBefore (at most 600 s): nothing on this side can recall it.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cmd="${1:-}"
case "$cmd" in pause|resume) ;; *) echo "usage: pause.sh pause|resume" >&2; exit 2;; esac
. "$here/lib.sh"
trace_failures
cd "$QV_KIND_ROOT"
S="$WORK/secrets"; G="$WORK/gate"
[ ! -e "$WORK/gate-flow/base.json" ] && [ ! -e "$WORK/gate-flow/base.pending" ] || { echo "pause.sh: this lane's Gates were onboarded by kind-gate-flow: stop them in the console (change gate_setting)" >&2; exit 1; }
[ -s "$G/setting.json" ] && [ -s "$G/signing.json" ] || { echo "pause.sh: no Gate of kind-gate on cluster $QV_KIND_NAME ($G/setting.json): nothing to $cmd. Is QV_KIND_NAME set?" >&2; exit 1; }
GS_TMP="$G/pause-tmp.$$"; KEEP=""; LOCKED=""
PF_PIDS=() PF_LOGS=()
fwd() { pf_start "$2" "$3" "$4" || return 1; PF_PIDS+=("$PF_PID"); PF_LOGS+=("$PF_LOG"); printf -v "$1" %s "$PF_PORT"; }
cleanup() {
  local p
  for p in "${PF_PIDS[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null || true; done
  for p in "${PF_LOGS[@]:-}"; do [ -z "$p" ] || rm -f "${p:?}"; done
  rm -rf "${G:?}/pause-tmp.$$"
  [ -z "$LOCKED" ] || rm -rf "${G:?}/lock"
}
trap cleanup EXIT
( umask 077; mkdir -p "$GS_TMP" )
. "$here/gate-setting.sh"

# the lock of gate.sh and gate-flow.sh (gate.sh says how a stale one is taken over)
lock() {
  local L="${G:?}/lock" owner stale
  until mkdir "$L" 2>/dev/null; do
    owner=""; [ ! -s "$L/pid" ] || owner="$(cat "$L/pid" 2>/dev/null || true)"
    stale=""
    if [ -n "$owner" ]; then kill -0 "$owner" 2>/dev/null || stale=1
    elif [ -d "$L" ] && [ $(( $(date +%s) - $(file_mtime "$L" 2>/dev/null || date +%s) )) -gt 10 ]; then stale=1; fi
    if [ -n "$stale" ] && mv "$L" "$L.stale.$$" 2>/dev/null; then rm -rf "${G:?}/lock.stale.$$"; continue; fi
    echo "pause.sh: another run (pid ${owner:-?}) holds $L; waiting" >&2; sleep 2
  done
  echo $$ > "$L/pid"; LOCKED=1
}
build() { # the tools of this checkout; the ones the last kind-gate built when the build fails (a stop must not need a compiler)
  if go build -o "$GS_TMP/kindgate" ./ci/kind/tools/kindgate; then mv "$GS_TMP/kindgate" "$G/kindgate"; else [ -x "$G/kindgate" ] || return 1; fi
  if go build -o "$GS_TMP/qv-approvers" ./cmd/qv-approvers; then mv "$GS_TMP/qv-approvers" "$G/qv-approvers"; else [ -x "$G/qv-approvers" ] || return 1; fi
}
show_all() { # what each database has now, one by one, into $GS_TMP/show; one that does not answer is left out (and said)
  local n; : > "$GS_TMP/show"
  for n in $GS_ALL; do
    GS_ONLY="$n"
    if approvers gate-show > "$GS_TMP/show.1" 2> "$GS_TMP/show.err"; then cat "$GS_TMP/show.1" >> "$GS_TMP/show"
    else echo "$n: cannot read its gate setting: $(tail -1 "$GS_TMP/show.err")" >&2; fi
  done
}
history() { GS_ONLY="$GS_ALL"; with_guards "$G/kindgate" gate-history > "$GS_TMP/history"; }   # every signed setting of the three databases
shows() { "$G/kindgate" pause -show "$GS_TMP/show" -check "$1"; }   # paused|resumed: all three databases show it
# put SETTING: signs it as the next version and applies it to every database that answers
put() {
  local v rec=0 n
  v="$(gs_next "$GS_TMP/show")"; [ ! -s "$G/applied.json" ] || rec="$(jq .version "$G/applied.json")"
  [ -n "$v" ] || v=1
  [ "$v" -gt "$rec" ] || v=$((rec + 1))   # a database that did not answer may have the last applied version
  gs_sign "$1" "$v" "$GS_TMP/v.json" || { echo "pause.sh: could not sign the setting" >&2; return 1; }
  for n in $GS_ALL; do GS_ONLY="$n"; approvers gate-apply "$GS_TMP/v.json" >&2 || true; done
  jq -n --argjson v "$v" --argjson s "$(jq -cS . "$1")" '{version:$v, setting:$s}' > "$G/applied.json.tmp" && mv "$G/applied.json.tmp" "$G/applied.json"
}
pause_now() { # until all three show the pause, 3 tries
  local i
  for i in 1 2 3; do
    show_all
    if shows paused 2> /dev/null; then return 0; fi
    "$G/kindgate" pause -show "$GS_TMP/show" -setting "$G/setting.json" -out "$GS_TMP/pause.json" || return 1
    put "$GS_TMP/pause.json" || return 1
    show_all
    if shows paused; then return 0; fi
    [ "$i" = 3 ] || sleep 5
  done
  return 1
}

mark() { gs_mark_paused || echo "pause.sh: cannot write the mark \`paused\`; pausing all the same" >&2; }   # a stop goes on without it; gs_marked decides at the end
[ "$cmd" = resume ] || mark   # before anything slow: a kind-gate that starts now keeps the pause
build || { echo "pause.sh: cannot build kindgate and qv-approvers" >&2; exit 1; }
if [ "$cmd" = pause ]; then
  log "pause: the Gate wallet of $QV_KIND_NAME gets a setting that signs nothing, in: $GS_ALL"
  # once at once, without waiting for a kind-gate that may be running; then again under its lock, in case that run applied its own setting after ours
  pause_now || echo "pause.sh: the first pass did not reach all three; trying again under the lock" >&2
  lock
  mark   # again: a kind-gate-resume that was finishing when this run marked has removed the marks
  pause_now || { echo "pause.sh: NOT PAUSED EVERYWHERE (above: which). Run kind-gate-pause again until it succeeds; kind-gate keeps the pause meanwhile" >&2; exit 1; }
  gs_marked || { echo "pause.sh: the databases are paused, but the mark \`paused\` could not be written ($G, keep dir): run kind-gate-pause again" >&2; exit 1; }
  cat "$GS_TMP/show" >&2
  echo "PAUSED: the gateway and both cosigners sign nothing for the Gate wallet of $QV_KIND_NAME, until make kind-gate-resume"
  echo "a signature handed out before now stays valid until its validBefore (at most 600 s)"
  exit 0
fi

lock
KEEP="$(gs_keep_of_cluster)"
show_all
if ! gs_paused && shows resumed 2> /dev/null; then echo "not paused: nothing to resume on $QV_KIND_NAME"; exit 0; fi
history || { echo "pause.sh: NOT RESUMED, still paused: cannot read the settings of every guard database (above). Run kind-gate-resume again" >&2; exit 1; }
if ! "$G/kindgate" pause -history "$GS_TMP/history" -setting "$G/setting.json" -own "$G/$GS_OWN" -only-ours; then
  [ "${DROP_CHANGES:-}" = 1 ] || { echo "pause.sh: NOT RESUMED, still paused: kind-gate's setting would undo the change above (a key, limit or wallet). Look at it in the console (gate_setting changes). To undo it and resume: make kind-gate-resume DROP_CHANGES=1. To keep it: run kind-gate with it first (for a key: PUBKEY and KID), then the same" >&2; exit 1; }
  echo "pause.sh: DROP_CHANGES=1: the change above is undone" >&2
fi
gs_own
log "resume: kind-gate's own setting, in: $GS_ALL"
put "$G/setting.json"
show_all
history && "$G/kindgate" pause -history "$GS_TMP/history" -setting "$G/setting.json" -in-force && shows resumed || { echo "pause.sh: NOT RESUMED everywhere (above: which). The pause mark stays: run kind-gate-resume again, or kind-gate-pause to be sure it is stopped" >&2; exit 1; }
[ -z "$KEEP" ] || rm -f "${KEEP:?}/paused"
rm -f "${G:?}/paused"
cat "$GS_TMP/show" >&2
echo "RESUMED: the Gate wallet of $QV_KIND_NAME pays again under kind-gate's setting"
