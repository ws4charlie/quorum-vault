#!/usr/bin/env bash
# Deletes this cluster's keep dir (Gate's keyset hot-1 kept by keep mode, README "Keep mode"): the next kind-gate makes a new key and address.
#   make kind-gate-forget [YES=1]      asks first unless YES=1
#   make kind-gate-forget YES=1 REAL=1 a keep dir of the real chain (marked by kind-gate CHAIN=base-sepolia): refused without REAL=1
#   make kind-gate-forget YES=1 MAINNET=0x...  a keep dir of Base mainnet (kind-gate CHAIN=base): refused unless MAINNET is its wallet address; REAL=1 is not enough
# It removes only a lane keep dir (one with the mark gate.sh writes), never another directory QV_KIND_KEEP_DIR may point at.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
KEEP="$(keep_dir)"
[ ! -L "$KEEP" ] || { echo "forget.sh: $KEEP is a symbolic link: not removed" >&2; exit 1; }
[ -e "$KEEP" ] || { echo "no keep dir for $QV_KIND_NAME ($KEEP): nothing to forget"; exit 0; }
[ -d "$KEEP" ] && [ -f "$KEEP/$KEEP_MARK" ] || { echo "forget.sh: $KEEP is not a lane keep dir (no $KEEP_MARK): not removed" >&2; exit 1; }
. "$KDIR/gate-base.sh"
chain=""; [ ! -s "$KEEP/chain" ] || chain="$(cat "$KEEP/chain")"
# a keep dir a real-mode run marked (kind-gate CHAIN=base-sepolia, gate-sepolia.sh) holds a key funded on a real chain: a second explicit flag
ks=hot-1; [ ! -e "$KEEP/$MAIN_KEYSET.json" ] || ks="$MAIN_KEYSET"
addr="$(jq -r '.address // "?"' "$KEEP/$ks.json" 2>/dev/null || echo '?')"
# Base mainnet (kind-gate CHAIN=base): real money. By the dir's mark, the cluster's work dir, or an unmarked key of that name; REAL=1 is not enough
main=""
if [ "$chain" = "$MAIN_CHAIN" ] || [ -e "$WORK/gate/$MAIN_WORK_MARK" ] || { [ -z "$chain" ] && [ "$ks" = "$MAIN_KEYSET" ]; }; then main=1; ks="$MAIN_KEYSET"; fi
if [ -n "$main" ]; then
  [ "$addr" != "?" ] || [ ! -s "$WORK/gate/$MAIN_WORK_MARK" ] || addr="$(cat "$WORK/gate/$MAIN_WORK_MARK")"
  case "$addr" in 0x*) ;; *) addr=none;; esac   # a run that stopped before the DKG: no key yet
  warn="this is the key of the Base MAINNET wallet $addr (real money); deleting the keep dir loses it unless a backup exists (make kind-gate-backup-check IN=<file>)"
  [ "$(tr A-Z a-z <<< "${MAINNET:-}")" = "$(tr A-Z a-z <<< "$addr")" ] || { echo "forget.sh: refusing: $warn. REAL=1 is not enough: name the wallet, make kind-gate-forget YES=1 MAINNET=$addr, if that is meant" >&2; exit 1; }
  echo "forget.sh: $warn" >&2
  chain=""
elif [ "$chain" = "$MAIN_SIM_MARK" ]; then chain=""   # the base stand-in's key: nothing real
# so is a keep dir whose cluster's work dir records the real-mode key (gate-sepolia.sh sep_mark_work: the mark outlives the keep dir's own)
elif [ -s "$WORK/gate/real-chain" ]; then chain="${chain:-base-sepolia}"; [ "$addr" != "?" ] || addr="$(cat "$WORK/gate/real-chain")"; fi
if [ -n "$chain" ]; then
  warn="this key is funded on the real Base Sepolia ($chain) at $addr; deleting the keep dir loses it"
  [ "${REAL:-}" = 1 ] || { echo "forget.sh: refusing: $warn. Give YES=1 REAL=1 (make kind-gate-forget YES=1 REAL=1) if that is meant" >&2; exit 1; }
  echo "forget.sh: $warn" >&2
fi
if [ "${YES:-}" != 1 ]; then
  [ -t 0 ] || { echo "forget.sh: not a terminal: give YES=1 to delete $KEEP" >&2; exit 2; }
  if [ -n "$chain" ]; then
    printf 'Delete %s (Gate keyset hot-1, address %s, funded on the real Base Sepolia)? The key cannot be recovered; the funds on that address are lost. Type yes: ' "$KEEP" "$addr"
  elif [ -n "$main" ]; then
    printf 'Delete %s (Gate keyset %s, address %s on Base MAINNET)? Without a backup the key cannot be recovered and the funds are lost. Type yes: ' "$KEEP" "$ks" "$addr"
  else
    printf 'Delete %s (Gate keyset hot-1, address %s)? The key cannot be recovered; funds on that address are lost to the lane. Type yes: ' "$KEEP" "$addr"
  fi
  read -r ans; [ "$ans" = yes ] || { echo "kept $KEEP"; exit 1; }
fi
rm -rf "$KEEP"
echo "removed $KEEP (address $addr is forgotten)"
