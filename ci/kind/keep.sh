#!/usr/bin/env bash
# Keep mode for Gate's keyset hot-1 (QV_KIND_KEEP_GATE=1 or make KEEP=1; README "Keep mode"). Sourced by gate.sh after lib.sh, with $G (gate work dir) and
# fwd/log set. Gate's shard-1 address must stay the same across kind-down / kind-up (a testnet faucet funds it once), so the keyset is kept OUTSIDE .work:
#   save:    after the DKG, each party exports its own encrypted share of hot-1 (`mpc-party backup export`, inside its pod, under a recovery key made once
#            in the keep dir), and the keep dir gets the three backups, the recovery key pair, hot-1.json (public) and wallet_id
#   check:   on every keep-mode run with a kept hot-1, EACH party's status (A, B and C, kindctl status: read only) must show the kept address, resolved,
#            all on one generation; a party that holds another hot-1 fails the run
#   restore: the parties that lack hot-1 (a fresh cluster: all three; a run that died halfway: the rest) restore their share (`mpc-party backup restore
#            -no-records`: the lane never changes its admin set or recovery-key registry), the three restart, reconcile and prove the keyset, and the check
#            above runs again. Nothing makes a new keyset on that path.
# A refresh of hot-1 would move the parties to a new generation and make the kept (generation 1) backups stale; the lane never refreshes hot-1.
# The three backups plus the recovery private key are the whole signing key. This is a testnet-only lane: the keep dir is 0700, its files 0600, and its
# README says what it holds. Nothing here prints key material.
KEEP=""
PARTY_TMP=/var/lib/qv/party/keep-tmp   # on the party's data volume, outside data_dir; removed after every step
CFG_IN_POD=/etc/qv/config/party.json

party_ns() { case "$1" in a) echo "$NS_SIGN";; b) echo "$NS_B";; c) echo "$NS_C";; esac; }
pexec() { local r="$1"; shift; kn "$(party_ns "$r")" exec -i "qv-party-$r-0" -c mpc-party -- "$@"; }
ptmp_clear() { pexec "$1" rm -rf "$PARTY_TMP" < /dev/null; }
KEEP_DIRTY=""   # set once a step may have put a secret into a party's tmp: keep_cleanup then clears all three
pput() { KEEP_DIRTY=1; pexec "$1" sh -c "umask 077; mkdir -p $PARTY_TMP && cat > $PARTY_TMP/$2" < "$3"; }   # role name src: a 0600 file in the party's tmp
pget() { ( umask 077; pexec "$1" cat "$PARTY_TMP/$2" < /dev/null > "$3" ); }

# keep_cleanup: gate.sh's exit trap in keep mode. No secret stays behind on a failure: the parties' tmp (recovery key, backups) and the keep dir's tmp.
keep_cleanup() {
  local r
  if [ -n "$KEEP_DIRTY" ]; then for r in a b c; do kn "$(party_ns "$r")" exec "qv-party-$r-0" -c mpc-party --request-timeout=20s -- rm -rf "$PARTY_TMP" < /dev/null > /dev/null 2>&1 || true; done; fi
  [ -z "$KEEP" ] || rm -rf "$KEEP/tmp"
}

# keep_open: resolves the keep dir and makes it (0700, files 0600, with its README and mark) or checks that an existing one is the lane's own
keep_open() {
  KEEP="$(keep_dir)"
  [ ! -L "$KEEP" ] || { echo "gate.sh: keep dir $KEEP is a symbolic link: refused" >&2; return 1; }
  if [ -d "$KEEP" ] && [ -n "$(ls -A "$KEEP")" ] && [ ! -e "$KEEP/$KEEP_MARK" ]; then
    echo "gate.sh: keep dir $KEEP exists, is not empty and is not a lane keep dir (no $KEEP_MARK): refused. Set QV_KIND_KEEP_DIR to another path" >&2; return 1
  fi
  ( umask 077; mkdir -p "$KEEP" ); chmod 700 "$KEEP"
  [ -e "$KEEP/$KEEP_MARK" ] || ( umask 077; echo "$QV_KIND_NAME" > "$KEEP/$KEEP_MARK" )
  [ -e "$KEEP/README" ] || ( umask 077; cat > "$KEEP/README" <<EOF
QuorumVault kind lane, cluster $QV_KIND_NAME: AgentGate's keyset hot-1 (hot shard 1), kept across make kind-down / kind-up (keep mode).

TESTNET ONLY. These files are SECRET: the three party backups (hot-1-a/b/c.backup) together with recovery.private are the whole signing
key of the address in hot-1.json. Never use this key or address on a mainnet, never copy these files into a repository, never share them.

  hot-1.json         public: keyset id, public key, address
  wallet_id          public: the Gate wallet id
  recovery.*         the lane's recovery key pair (made by mpc-party backup gen-recovery-key)
  hot-1-*.backup     each party's share, encrypted to recovery.public (mpc-party backup export)

make kind-gate KEEP=1 restores the keyset into a new cluster; make kind-gate-forget deletes this directory.
A refresh of hot-1 would make these generation-1 backups stale; the lane never refreshes hot-1.
EOF
  )
  find "$KEEP" -mindepth 1 -maxdepth 1 -type f -exec chmod 600 {} +
}

# keep_save: backs up the hot-1 the parties hold now into the keep dir (files land in tmp first; hot-1.json last, as the mark of a complete save)
keep_save() {
  local t="$KEEP/tmp" r out
  log "keep mode: back up keyset hot-1 (parties A, B, C) into $KEEP"
  rm -rf "$t"; ( umask 077; mkdir "$t" )
  if [ ! -s "$KEEP/recovery.private" ] || [ ! -s "$KEEP/recovery.public" ]; then
    ptmp_clear a
    KEEP_DIRTY=1
    pexec a sh -c "umask 077; mkdir -p $PARTY_TMP && mpc-party backup gen-recovery-key -private $PARTY_TMP/r.private -public $PARTY_TMP/r.public > /dev/null" < /dev/null
    pget a r.private "$t/recovery.private"; pget a r.public "$t/recovery.public"
    ptmp_clear a
    [ -s "$t/recovery.private" ] && [ -s "$t/recovery.public" ] || { echo "gate.sh: keep: no recovery key came back from party A" >&2; return 1; }
    mv "$t/recovery.public" "$KEEP/recovery.public"; mv "$t/recovery.private" "$KEEP/recovery.private"
  fi
  for r in a b c; do
    ptmp_clear "$r"
    pput "$r" r.public "$KEEP/recovery.public"
    out="$(pexec "$r" mpc-party backup export -config "$CFG_IN_POD" -keyset hot-1 -recovery-public "$PARTY_TMP/r.public" -out "$PARTY_TMP/b" < /dev/null 2>&1)" || {
      ptmp_clear "$r"; echo "gate.sh: keep: export on party $r failed: $out" >&2; return 1; }
    grep -q 'VERIFIED' <<< "$out" || { ptmp_clear "$r"; echo "gate.sh: keep: export on party $r did not report VERIFIED: $out" >&2; return 1; }
    pget "$r" b "$t/hot-1-$r.backup"
    ptmp_clear "$r"
    [ -s "$t/hot-1-$r.backup" ] || { echo "gate.sh: keep: no backup came back from party $r" >&2; return 1; }
    echo "keep: party $r: $(grep VERIFIED <<< "$out" | head -1 | sed 's/ written to .* and VERIFIED/ VERIFIED/')" >&2
  done
  ( umask 077; cp "$G/wallet_id" "$t/wallet_id"; cp "$G/hot-1.json" "$t/hot-1.json" )
  for r in a b c; do mv "$t/hot-1-$r.backup" "$KEEP/"; done
  mv "$t/wallet_id" "$KEEP/wallet_id"; mv "$t/hot-1.json" "$KEEP/hot-1.json"
  rm -rf "$t"
}

# Party status helpers. keep_fwd opens a forward to each party's caller port (the gateway-party certificate, pinned by each party's own certificate);
# pstat ROLE writes that party's hot-1 status to $G/tmp/st-ROLE.json and returns kindctl's code: 0 resolved, 3 absent, 4 present and not resolved.
# Any other code (a caller port that still refuses right after kind-up or a restart) is retried, 6 times 10 s apart.
keep_fwd() {
  local r ns
  fwd_stop
  for r in a b c; do
    ns="$(party_ns "$r")"
    printf -v "PIN_$r" %s "$(kn "$ns" get secret "qv-signing-mpc-party-$r-tls" -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -hex | awk '{print $NF}')"
    fwd "PORT_$r" "$ns" "svc/qv-party-$r-caller" 7001
  done
}
pstat() {
  local r="$1" port pin rc i
  port="PORT_$r"; pin="PIN_$r"
  for i in 1 2 3 4 5 6; do
    rc=0; "$G/kindctl" status -addr "127.0.0.1:${!port}" -cert "$G/tmp/gwp.crt" -key "$G/tmp/gwp.key" -pin "${!pin}" -id hot-1 > "$G/tmp/st-$r.json" 2> "$G/tmp/st-$r.err" || rc=$?
    case "$rc" in 0|3|4) return "$rc";; esac
    [ "$i" = 6 ] && { echo "gate.sh: keep: cannot read hot-1 from party $r: $(cat "$G/tmp/st-$r.err")" >&2; return 1; }
    sleep 10
  done
}
lc() { tr A-Z a-z <<< "$1"; }

# keep_parties: every party must hold the kept hot-1. Returns 0 when all three are resolved on the kept address and one generation; 10 when some lack it
# (ABSENT lists them, to restore) or are not resolved yet; exits when a party holds another hot-1 or the generations differ.
keep_parties() {
  local r rc want addr gens="" pending=""
  want="$(lc "$(jq -r .address "$KEEP/hot-1.json")")"; ABSENT=""
  for r in a b c; do
    rc=0; pstat "$r" || rc=$?
    case "$rc" in
      3) ABSENT="$ABSENT $r"; pending=1; continue;;
      0|4) ;;
      *) return 1;;
    esac
    addr="$(lc "$(jq -r '.address // ""' "$G/tmp/st-$r.json")")"
    if [ -n "$addr" ] && [ "$addr" != "$want" ]; then
      echo "gate.sh: keep: party $r holds another keyset hot-1 ($addr), the keep dir holds $want. Either make kind-down and kind-up (the keep dir is restored into a fresh cluster) or make kind-gate-forget (a new key and address)" >&2
      exit 1
    fi
    [ "$rc" = 0 ] || { pending=1; continue; }
    gens="$gens $(jq -r .generation "$G/tmp/st-$r.json")"
  done
  [ -z "$pending" ] || return 10
  gens="$(tr ' ' '\n' <<< "$gens" | sed '/^$/d' | sort -u | paste -sd' ' -)"
  case "$gens" in *' '*) echo "gate.sh: keep: the parties hold hot-1 on different generations: $gens" >&2; exit 1;; esac
  echo "keep: parties A, B, C hold hot-1 $want, resolved, generation $gens" >&2
}

# keep_restore ROLE...: restores hot-1 from the keep dir into the given parties (a party that already has it on disk counts as restored)
keep_restore() {
  local r out rc
  log "keep mode: restore keyset hot-1 from $KEEP into parties:$(printf ' %s' "$@")"
  for r in "$@"; do [ -s "$KEEP/hot-1-$r.backup" ] || { echo "gate.sh: keep: $KEEP/hot-1-$r.backup is missing" >&2; return 1; }; done
  for r in "$@"; do
    ptmp_clear "$r"
    pput "$r" r.private "$KEEP/recovery.private"
    pput "$r" b "$KEEP/hot-1-$r.backup"
    rc=0; out="$(pexec "$r" mpc-party backup restore -config "$CFG_IN_POD" -recovery-private "$PARTY_TMP/r.private" -file "$PARTY_TMP/b" -no-records < /dev/null 2>&1)" || rc=$?
    ptmp_clear "$r"
    if [ "$rc" != 0 ]; then
      # a run that died after this party's restore and before the restart: the share is on disk already (the tool refuses to write it twice)
      grep -q 'already has keyset "hot-1"' <<< "$out" || { echo "gate.sh: keep: restore on party $r failed: $out" >&2; return 1; }
      echo "keep: party $r already holds hot-1 on disk" >&2
    else
      echo "keep: party $r: $(grep '^restored' <<< "$out" | head -1)" >&2
    fi
    # test hook of the lane (KS1a partial-restore proof): stop right after this party's restore, as a run killed there would
    [ "${QV_KIND_KEEP_STOP_AFTER:-}" != "restore-$r" ] || { echo "gate.sh: stopping after the restore on party $r (QV_KIND_KEEP_STOP_AFTER)" >&2; exit 3; }
  done
}

# keep_sync FILE: makes the cluster's parties hold the kept hot-1 (restore where missing, then restart all three) and writes its public result to FILE
keep_sync() {
  local out="$1" rc i r
  keep_fwd
  rc=0; keep_parties || rc=$?
  if [ "$rc" = 10 ]; then
    # shellcheck disable=SC2086
    [ -z "$ABSENT" ] || keep_restore $ABSENT
    log "keep mode: restart parties A, B, C (they reconcile and prove hot-1 at start)"
    for r in a b c; do kn "$(party_ns "$r")" rollout restart "statefulset/qv-party-$r" > /dev/null; done
    for r in a b c; do kn "$(party_ns "$r")" rollout status "statefulset/qv-party-$r" --timeout=240s > /dev/null; done
    keep_fwd   # the forwards went with the old pods
    for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
      rc=0; keep_parties || rc=$?
      [ "$rc" = 0 ] && break
      [ "$rc" = 10 ] && [ -n "$ABSENT" ] && { echo "gate.sh: keep: parties$ABSENT still have no hot-1 after the restore and restart" >&2; return 1; }
      { [ "$rc" = 10 ] && [ "$i" != 12 ]; } || { echo "gate.sh: keep: the parties do not show a resolved hot-1 after the restore" >&2; return 1; }
      sleep 10
    done
  elif [ "$rc" != 0 ]; then return 1; fi
  jq '{keyset, public_key, address}' "$G/tmp/st-a.json" > "$out"
}

# keep_check_address FILE: fails when FILE's address is not the one the keep dir recorded
keep_check_address() {
  local want got
  want="$(jq -r .address "$KEEP/hot-1.json")"; got="$(jq -r .address "$1")"
  [ -n "$want" ] && [ "$want" != null ] || { echo "gate.sh: keep: $KEEP/hot-1.json has no address" >&2; return 1; }
  if [ "$(lc "$got")" != "$(lc "$want")" ]; then
    echo "gate.sh: keep: keyset hot-1 on cluster $QV_KIND_NAME is $got, but the keep dir $KEEP holds $want. Either make kind-down and kind-up (the keep dir is restored into a fresh cluster) or make kind-gate-forget (a new key and address)" >&2
    return 1
  fi
  echo "keep: hot-1 address $got is the kept one" >&2
}
