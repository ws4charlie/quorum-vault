#!/usr/bin/env bash
# The Gate setting of a lane gate.sh onboarded, in the three guard databases (gateway, cosigner-b, cosigner-c): shared by gate.sh and pause.sh. Sourced after
# lib.sh, with $G (gate work dir), $S (secrets), $GS_TMP (a private temp dir) and fwd / PF_PIDS / PF_LOGS set.

# the three guard databases, each through its own port-forward with the certificate of the service that owns it (gateway: role and database
# qv_gateway_guard; cosigner B/C: role qv_cosigner_<b|c>_guard, database qv_cosigner_guard), as the chart's signed-settings Job logs in. A forward dies when
# Postgres resets a connection (kubectl "lost connection to pod"), so each qv-approvers call gets fresh ones.
GS_ALL="gateway cosigner-b cosigner-c"
GS_ONLY="$GS_ALL"   # the databases a call uses (pause.sh takes them one by one, so one that is down does not hold up the others)
guards_up() {
  local row name ns db role d port f
  guards=()
  for row in "gateway $NS_SIGN qv_gateway_guard qv_gateway_guard" "cosigner-b $NS_B qv_cosigner_guard qv_cosigner_b_guard" "cosigner-c $NS_C qv_cosigner_guard qv_cosigner_c_guard"; do
    read -r name ns db role <<< "$row"; d="$GS_TMP/$name"
    case " $GS_ONLY " in *" $name "*) ;; *) continue;; esac
    if [ ! -s "$d/tls.key" ]; then
      mkdir -p "$d"
      for f in tls.crt ca.crt tls.key; do ( umask 077; kn "$ns" get secret "qv-signing-$name-tls" -o jsonpath="{.data.${f//./\\.}}" | base64 -d > "$d/$f" ) || return 1; done; chmod 600 "$d/tls.key"
    fi
    fwd port "$ns" svc/qv-guard-rw 5432 || return 1
    guards+=(-guard-dsn "$name=postgres://$role@127.0.0.1:$port/$db?sslmode=verify-full&sslrootcert=$d/ca.crt&sslcert=$d/tls.crt&sslkey=$d/tls.key")
  done
}
approvers() { with_guards "$G/qv-approvers" "$@"; }   # CMD [FILE...]
with_guards() { # TOOL CMD [FILE...]: the tool with the Gate zone config and the guard databases of $GS_ONLY; the forwards it opened are closed after
  local tool="$1" cmd="$2" n="${#PF_PIDS[@]}" rc=0 i; shift 2
  if guards_up; then "$tool" "$cmd" -config "$G/signing.json" "${guards[@]}" "$@" || rc=$?; else rc=1; fi
  for ((i = n; i < ${#PF_PIDS[@]}; i++)); do kill "${PF_PIDS[$i]}" 2>/dev/null || true; rm -f "${PF_LOGS[$i]:?}"; done
  PF_PIDS=("${PF_PIDS[@]:0:$n}") PF_LOGS=("${PF_LOGS[@]:0:$n}")
  return $rc
}
# gs_next SHOW: the version after the highest one the databases of a gate-show output have
gs_next() { sed -n 's/.*(next version \([0-9]*\)).*/\1/p' "$1" | sort -n | tail -1; }
# gs_sign SETTING VERSION OUT: op1 signs with an Ed25519 key, op3 with a passkey (a software authenticator, simulated): a mixed set, verified by the gateway and both cosigners
gs_sign() {
  local chal
  "$G/qv-approvers" gate-sign -operator op1 -key "$S/op1.key" -setting "$1" -version "$2" -out "$3" 2>/dev/null || return 1
  chal="$("$G/qv-approvers" challenge -kind gate -file "$3")" || return 1
  "$G/kindgate" passkey-assert -ops "$S" -challenge "$chal" -out "$3.assertion" || return 1
  "$G/qv-approvers" attach -kind gate -file "$3" -operator op3 -assertion "$3.assertion" -out "$3"
}

# ---- the pause (pause.sh): a file `paused` in the work dir, and in the keep dir that holds this cluster's key, so it also survives kind-down and a restore.
# gate.sh reads it and keeps the pause setting; only pause.sh resume removes it.
GS_PAUSED=paused
gs_keep_of_cluster() { # the keep dir that holds the key of this work dir, if any
  local kd f
  kd="$(keep_dir 2>/dev/null || true)"; [ -n "$kd" ] && [ -f "$kd/$KEEP_MARK" ] || return 0
  for f in hot-1.json hot-main-1.json; do
    if [ -s "$kd/$f" ] && [ -s "$G/$f" ] && [ "$(jq -r .address "$kd/$f" | tr A-Z a-z)" = "$(jq -r .address "$G/$f" | tr A-Z a-z)" ]; then printf %s "$kd"; return 0; fi
  done
}
gs_paused() { [ -e "$G/$GS_PAUSED" ] || { [ -n "${KEEP:-}" ] && [ -e "$KEEP/$GS_PAUSED" ]; }; }
# gs_marked: every place that should hold the mark does (the work dir, and the keep dir that holds this cluster's key)
gs_marked() { local kd; kd="$(gs_keep_of_cluster)"; [ -e "$G/$GS_PAUSED" ] && { [ -z "$kd" ] || [ -e "$kd/$GS_PAUSED" ]; }; }
# gs_own: records setting.json as one that kind-gate put in force on this cluster, before it is applied. resume compares the databases' history with these
GS_OWN=own-settings
gs_own() { local s; s="$(jq -cS . "$G/setting.json")" && { grep -qxF -- "$s" "$G/$GS_OWN" 2>/dev/null || printf '%s\n' "$s" >> "$G/$GS_OWN"; }; }
# gs_keep_paused SHOW: whether gate.sh must keep the pause: a mark says so, or a database shows it (whatever became of the mark). When it cannot tell, it ends the
# script, before any setting is applied: only the exit code that means a sure "no" is one
gs_keep_paused() {
  local rc=0
  ! gs_paused || return 0
  "$G/kindgate" pause -show "$1" -check any-paused >&2 || rc=$?
  case "$rc" in 0) return 0;; 3) return 1;; esac
  echo "gate.sh: cannot tell whether a guard database is paused (above): no setting applied" >&2; exit 1
}
gs_mark_paused() {
  local kd; kd="$(gs_keep_of_cluster)"
  [ -e "$G/$GS_PAUSED" ] || ( umask 077; date -u +%Y-%m-%dT%H:%M:%SZ > "$G/$GS_PAUSED" ) || return 1
  [ -z "$kd" ] || [ -e "$kd/$GS_PAUSED" ] || ( umask 077; cp "$G/$GS_PAUSED" "$kd/$GS_PAUSED" )
}
