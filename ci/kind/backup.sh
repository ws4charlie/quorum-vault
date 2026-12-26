#!/usr/bin/env bash
# The encrypted backup of the Base mainnet wallet's key (README "Backup and restore"): one file made from the keep dir that kind-gate CHAIN=base keeps.
#   make kind-gate-backup OUT=/abs/file         writes ONE encrypted file (scrypt, AES-256-GCM; 0600) and opens it again
#   make kind-gate-backup-check IN=/abs/file    proves that it decrypts and is the whole key of its wallet address; touches no cluster and no keep dir
#                                               [ADDRESS=0x...] fails unless it is that wallet's (default: the keep dir's or work dir's, if this machine has one)
#   make kind-gate-restore IN=/abs/file         writes a new keep dir from it, marked paused; make kind-up, kind-gate and kind-gate-resume do the rest
# The passphrase comes from a prompt on the terminal, or from PASSPHRASE_FILE=/abs/file (0600 or 0400). It is never an argument and never written anywhere:
# kindgate reads it on descriptor 3. The file and the passphrase together ARE the wallet's key: store them apart, off this machine.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cmd="${1:-}" FILE="${2:-}"
case "$cmd" in backup|check|restore) ;; *) echo "usage: backup.sh backup|check|restore FILE" >&2; exit 2;; esac
what=IN; [ "$cmd" != backup ] || what=OUT
die() { echo "backup.sh: $*" >&2; exit "${rc:-1}"; }
[ -n "$FILE" ] || rc=2 die "give the file: $what=/abs/file"
case "$FILE" in /*) ;; *) rc=2 die "$what=$FILE must be an absolute path";; esac
. "$here/lib.sh"; . "$here/gate-sepolia.sh"; . "$here/gate-base.sh"
trace_failures
cd "$QV_KIND_ROOT"
KEEP="$(keep_dir)"
T="$(mktemp -d "${TMPDIR:-/tmp}/qv-gate-backup.XXXXXX")"   # 0700; holds the tool and, during check, public data only
RESTORING=""
cleanup() { rm -rf "${T:?}"; [ -z "$RESTORING" ] || rm -rf "${RESTORING:?}"; }
trap cleanup EXIT
ours() { case "$1" in "$MAIN_CHAIN"|"$MAIN_SIM_MARK") ;; *) return 1;; esac; }

case "$cmd" in
  backup)
    [ -f "$KEEP/$KEEP_MARK" ] || die "no keep dir for $QV_KIND_NAME ($KEEP). Is QV_KIND_NAME set?"
    ours "$(keep_mark_of "$KEEP")" || die "the keep dir $KEEP is not a CHAIN=base one (mark '$(keep_mark_of "$KEEP")'): only the Base mainnet wallet is backed up"
    [ ! -e "$FILE" ] && [ ! -L "$FILE" ] || die "$FILE exists: a backup is never overwritten"
    [ -d "$(dirname "$FILE")" ] || die "no directory $(dirname "$FILE")"
    # the same path rules as a keep dir: absolute, not in (or above) the repository; and not in the keep dir, which kind-gate-forget deletes
    ( QV_KIND_KEEP_DIR="$FILE" keep_dir > /dev/null ) 2> "$T/err" || die "OUT: $(sed 's/^keep dir //' "$T/err")"
    case "$(real_path "$(dirname "$FILE")")/" in "$(real_path "$KEEP")"/*) die "OUT is inside the keep dir: kind-gate-forget would delete it with the key";; esac ;;
  check) [ -s "$FILE" ] || die "no backup file $FILE" ;;
  restore)
    [ -s "$FILE" ] || die "no backup file $FILE"
    [ ! -e "$KEEP" ] && [ ! -L "$KEEP" ] || die "the keep dir $KEEP exists: a restore never writes over one. Use another QV_KIND_NAME, or kind-gate-forget it first if its key is really not needed" ;;
esac

# ---- the passphrase, into the shell variable $pass only
pass=""
if [ -n "${PASSPHRASE_FILE:-}" ]; then
  [ -f "$PASSPHRASE_FILE" ] || die "no passphrase file $PASSPHRASE_FILE"
  case "$(file_mode "$PASSPHRASE_FILE")" in 600|400) ;; *) die "the passphrase file $PASSPHRASE_FILE has mode $(file_mode "$PASSPHRASE_FILE"): want 0600";; esac
  IFS= read -r pass < "$PASSPHRASE_FILE" || [ -n "$pass" ] || die "the passphrase file is empty"
  pass="${pass%$'\r'}"
else
  [ -t 0 ] || rc=2 die "not a terminal: give PASSPHRASE_FILE=/abs/file (0600)"
  IFS= read -rsp "Passphrase of the backup (at least 12 characters): " pass; echo >&2
  if [ "$cmd" = backup ]; then
    again=""; IFS= read -rsp "Again: " again; echo >&2
    [ "$pass" = "$again" ] || die "the two passphrases differ: nothing written"
  fi
fi
[ -n "$pass" ] || die "the passphrase is empty"
go build -o "$T/kindgate" ./ci/kind/tools/kindgate
kg() { "$T/kindgate" "$@" -passphrase-fd 3 3< <(printf '%s' "$pass"); }   # printf is the shell's own: the passphrase is on no command line

# prove FILE ADDRESS: the file decrypts; the address is the one of the public key; the recovery key in it opens each party's share envelope (kindgate); and, in
# the mpc-party image, each share is proven to belong to the public key (publicly verifiable encryption; only public data goes in, no network)
PROVE_IMAGES="qv-image/mpc-party-dev:local qv-image/mpc-party:local"
prove() {
  local r out img i
  kg backup-open -in "$1" ${2:+-address "$2"} -public-dir "$T/pub" > "$T/info.json" || return 1
  jq -r '"decrypts: keyset \(.keyset), chain \(.chain), made \(.created) from cluster \(.cluster)\nwallet address \(.address): matches the public key and all three party shares"' "$T/info.json"
  img=""; for i in $PROVE_IMAGES; do if docker image inspect "$i" > /dev/null 2>&1; then img="$i"; break; fi; done
  if [ -z "$img" ]; then
    echo "NOT RUN: mpc-party backup verify (the proof of each share's content): no image $PROVE_IMAGES on this machine (make kind-up builds one)"
    return 0
  fi
  for r in a b c; do
    out="$(docker run --rm --network none --read-only --user "$(id -u):$(id -g)" -v "$T/pub:/w:ro" --entrypoint mpc-party "$img" \
      backup verify -file "/w/$MAIN_KEYSET-$r.backup" -recovery-public /w/recovery.public 2>&1)" \
      || { echo "party $r: mpc-party backup verify FAILED: $out" >&2; return 1; }
    echo "party $r: $(tail -1 <<< "$out")"
  done
}
addr_of() { jq -r '.address // empty' "$1/$MAIN_KEYSET.json" 2> /dev/null || true; }

case "$cmd" in
  backup)
    a="$(addr_of "$KEEP")"; [ -n "$a" ] || die "the keep dir $KEEP holds no $MAIN_KEYSET yet: run kind-gate CHAIN=base first"
    kg backup-seal -dir "$KEEP" -keyset "$MAIN_KEYSET" -cluster "$QV_KIND_NAME" -out "$FILE" || die "not written"
    prove "$FILE" "$a" || die "the file $FILE was written but does not check: do not rely on it"
    echo "backup written: $FILE (0600), wallet $a"
    echo "copy it off this machine, keep the passphrase somewhere else, and run make kind-gate-backup-check IN=<the copy>" ;;
  check)
    want="${ADDRESS:-}"; from="ADDRESS"
    [ -n "$want" ] || { want="$(addr_of "$KEEP")"; from="the keep dir $KEEP"; }
    [ -n "$want" ] || { want="$(addr_of "$WORK/gate")"; from="the work dir"; }
    prove "$FILE" "$want" || die "the backup does NOT check"
    if [ -n "$want" ]; then echo "OK: the backup is the key of wallet $want (from $from)"
    else echo "OK: the backup is the key of the address above. This machine knows no wallet address to compare: compare it yourself, or give ADDRESS=0x..."; fi ;;
  restore)
    prove "$FILE" "${ADDRESS:-}" || die "the backup does not check: nothing restored"
    ours "$(jq -r .chain "$T/info.json")" || die "the backup is of chain $(jq -r .chain "$T/info.json"): refused"
    ( umask 077; mkdir -p "$(dirname "$KEEP")" )
    RESTORING="$KEEP.restoring.$$"
    kg backup-open -in "$FILE" -dir "$RESTORING" > /dev/null || die "not restored"
    ( umask 077; echo "$QV_KIND_NAME" > "$RESTORING/$KEEP_MARK"; date -u +%Y-%m-%dT%H:%M:%SZ > "$RESTORING/paused" )
    [ ! -e "$KEEP" ] || die "the keep dir $KEEP appeared meanwhile: not restored"
    mv "$RESTORING" "$KEEP"; RESTORING=""
    echo "restored: $KEEP holds wallet $(jq -r .address "$T/info.json"), marked PAUSED"
    echo "next: make kind-up, the same make kind-gate (it restores the key, no DKG, and keeps the pause), then make kind-gate-resume"
    echo "resume only when the old cluster is gone for good: two clusters with one key would each allow the whole limits" ;;
esac
