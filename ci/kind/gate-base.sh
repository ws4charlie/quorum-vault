#!/usr/bin/env bash
# The Base mainnet mode of kind-gate (gate.sh --chain base; README "Gate on Base mainnet (pilot)"): a small, capped mainnet pilot. Sourced after lib.sh and
# gate-sepolia.sh, whose steps it shares: this file has only what differs (the chain's profile) and the guards that keep the mainnet key apart from every other mode.
#
# Two forms, told apart by the URL in RPC_URL_FILE (required, no default):
#   https://...             Base mainnet, port 443 only. Real money: at most 0.05 USDC per payment, 0.50 per hour, 1.00 per day (kindgate refuses more).
#   http://<svc>.<ns>.svc:P the in-cluster stand-in (smoke/gate-base.sh, CI), with a private chain id. Its key is never a mainnet key: another mark.
#
# Key isolation, both ways. What marks a mainnet key:
#   the keep dir's file `chain`                 base (real), base-stand-in (the stand-in's, only with QV_KIND_BASE_SIM_KEEP=1), base-sepolia, or none (anvil)
#   the work dir's $G/real-chain-base           the wallet's address ("pending" before the DKG). Only kind-down removes it, together with the parties
#   the annotation quorumvault.io/gate-key-mode on namespace qv-signing: the same, on the cluster itself, for a lost work dir
# Any one of them that says base refuses every other mode (main_held, main_refuse_cluster); base accepts only a key those marks say was born in base mode.
MAIN_CHAIN=base MAIN_KEYSET=hot-main-1 MAIN_SIM_MARK=base-stand-in MAIN_WORK_MARK=real-chain-base MAIN_ANNOT=quorumvault.io/gate-key-mode

# base_profile: the names gate-sepolia.sh's steps use, for this chain
base_profile() {
  SEP_CHAIN=$MAIN_CHAIN SEP_TITLE="Base mainnet" SEP_USDC=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 SEP_DEFAULT_RPC=""
  SEP_REL=qv-business-base SEP_SECRET=qv-custody-config-base
  SEP_REAL_MARK=$MAIN_WORK_MARK SEP_KEEP_MARK=$MAIN_CHAIN SEP_SHARD0=main-0 SEP_CONFIRMATIONS=300 SEP_START=base-start-height
  GATE_KEYSET=$MAIN_KEYSET
}

# main_keep_dirs: every keep dir this cluster may use, one per line
main_keep_dirs() {
  local d
  for d in "$(keep_dir 2>/dev/null || true)" "${QV_KIND_KEEP_DIR:-}" "$HOME/.qv-kind-keep/$QV_KIND_NAME"; do [ -z "$d" ] || printf '%s\n' "$d"; done
}
keep_mark_of() { cat "$1/chain" 2>/dev/null || true; }   # DIR: its chain mark, empty if none

# main_held: prints why the work dir or a keep dir of this cluster says a mainnet key is here, and nothing when none does. Its status is 0 both times: another one means it
# could not look (lib.sh trace_failures says why "no" is not a status)
main_held() {
  local d m
  if [ -e "$WORK/gate/$MAIN_WORK_MARK" ]; then echo "the work dir records the Base mainnet wallet $(cat "$WORK/gate/$MAIN_WORK_MARK")"; return 0; fi
  while read -r d; do
    m="$(keep_mark_of "$d")"
    if [ "$m" = "$MAIN_CHAIN" ]; then echo "the keep dir $d is marked $MAIN_CHAIN"; return 0; fi
    # an unmarked mainnet-named key file is taken for the real thing
    if [ -z "$m" ] && [ -e "$d/$MAIN_KEYSET.json" ]; then echo "the keep dir $d holds a $MAIN_KEYSET with no mark"; return 0; fi
  done <<< "$(main_keep_dirs)"
  return 0
}
main_refuse_msg() { echo "$1: refusing $2: this cluster holds the key of the Base mainnet wallet ($3), and it runs in no mode but CHAIN=base. Use another cluster (QV_KIND_NAME) with its own keep dir" >&2; }

# main_refuse_other SCRIPT MODE: every other mode calls it first (no cluster needed). It also refuses the base stand-in's keep dir: that key belongs to its mode
main_refuse_other() {
  local why d
  why="$(main_held)" || { echo "$1: cannot tell whether this cluster holds the key of the Base mainnet wallet: refused" >&2; return 1; }
  if [ -n "$why" ]; then main_refuse_msg "$1" "$2" "$why"; return 1; fi
  while read -r d; do
    [ "$(keep_mark_of "$d")" != "$MAIN_SIM_MARK" ] || [ "${3:-}" = sim ] || { echo "$1: refusing $2: the keep dir $d is the base stand-in's (mark $MAIN_SIM_MARK). Use another QV_KIND_KEEP_DIR" >&2; return 1; }
  done <<< "$(main_keep_dirs)"
}

# main_cluster_mode: the cluster's own mark (empty: none). Fails when it cannot be read: a guard that cannot look does not pass
main_cluster_mode() { k get namespace "$NS_SIGN" -o json | jq -r --arg a "$MAIN_ANNOT" '.metadata.annotations[$a] // ""'; }
# main_refuse_cluster SCRIPT MODE: the same guard from the cluster's mark
main_refuse_cluster() {
  local m
  m="$(main_cluster_mode)" || { echo "$1: cannot read the cluster's key mark (namespace $NS_SIGN): refused" >&2; return 1; }
  [ "$m" != "$MAIN_CHAIN" ] || { main_refuse_msg "$1" "$2" "namespace $NS_SIGN is annotated $MAIN_ANNOT=$MAIN_CHAIN"; return 1; }
}
main_mark_cluster() { k annotate namespace "$NS_SIGN" "$MAIN_ANNOT=$1" --overwrite > /dev/null; }

# base_refuse_keep: the keep dir of a base run (real or stand-in, SEP_KEEP_MARK) must be new or this mode's own
base_refuse_keep() {
  local kd m f
  kd="$(keep_dir)" || return 1
  [ -d "$kd" ] || return 0
  m="$(keep_mark_of "$kd")"
  if [ -n "$m" ] && [ "$m" != "$SEP_KEEP_MARK" ]; then echo "gate.sh: refusing base mode: the keep dir $kd is marked $m, not $SEP_KEEP_MARK: another mode's key never becomes this wallet. Use another QV_KIND_NAME" >&2; return 1; fi
  for f in "$kd"/hot-1.json "$kd"/hot-1-*.backup; do
    [ ! -e "$f" ] || { echo "gate.sh: refusing base mode: the keep dir $kd holds another mode's keyset hot-1. Use another QV_KIND_NAME" >&2; return 1; }
  done
  for f in "$kd/$MAIN_KEYSET".json "$kd/$MAIN_KEYSET"-*.backup "$kd"/recovery.private; do
    [ -n "$m" ] || [ ! -e "$f" ] || { echo "gate.sh: refusing base mode: the keep dir $kd holds key files but no $SEP_KEEP_MARK mark: where they were made is unknown" >&2; return 1; }
  done
}

# base_refuse_work: real base starts only on a cluster no other mode has used, and goes on only with the key it made there
base_refuse_work() {
  local f a
  for f in hot-1.json real-chain sep-0.json; do
    [ ! -e "$G/$f" ] || { echo "gate.sh: refusing base mode: another mode has run on this cluster ($G/$f): its keys never become the mainnet wallet. Use a fresh cluster (another QV_KIND_NAME, or kind-down and kind-up)" >&2; return 1; }
  done
  [ -e "$G/$MAIN_KEYSET.json" ] || return 0
  a="$(jq -r .address "$G/$MAIN_KEYSET.json" | tr A-Z a-z)"
  [ -s "$G/$MAIN_WORK_MARK" ] && [ "$(tr A-Z a-z < "$G/$MAIN_WORK_MARK")" = "$a" ] && return 0
  echo "gate.sh: refusing base mode: this cluster's $MAIN_KEYSET ($a) was not made by CHAIN=base on Base mainnet (the stand-in made it). Run make kind-down and make kind-up first" >&2
  return 1
}

# base_claim_cluster: before the first key. The cluster's mark must be free or ours, then it is ours; the work dir's mark goes with it
base_claim_cluster() {
  local m
  m="$(main_cluster_mode)" || { echo "gate.sh: cannot read the cluster's key mark (namespace $NS_SIGN): refused" >&2; return 1; }
  if [ -n "$m" ] && [ "$m" != "$MAIN_CHAIN" ]; then echo "gate.sh: refusing base mode: this cluster is marked $m ($MAIN_ANNOT). Use a fresh cluster" >&2; return 1; fi
  main_mark_cluster "$MAIN_CHAIN"
  [ -s "$G/$MAIN_WORK_MARK" ] || ( umask 077; echo pending > "$G/$MAIN_WORK_MARK" )
}
