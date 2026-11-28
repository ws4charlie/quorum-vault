#!/usr/bin/env bash
# Guards of kind-gate's base-sepolia mode that need no cluster (smoke/gate-sepolia.sh runs this first):
#   - FUND / --fund is refused with CHAIN=base-sepolia (nothing is minted on the real chain), by make and by gate.sh
#   - the RPC URL: https (the real chain) or an in-cluster http://<svc>.<ns>.svc:<port> (the stand-in); anything else is refused
#   - sep_guard_real_key refuses a cluster whose hot-1 is the key a real-mode run kept (funded), and only that one
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
fails=0 n=0
ok() { n=$((n + 1)); }
no() { n=$((n + 1)); fails=$((fails + 1)); echo "FAIL: $*"; }
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
echo x > "$t/pub"

out="$(make -s kind-gate CHAIN=base-sepolia PUBKEY="$t/pub" KID=k OUT="$t/o" FUND=1 2>&1)" && no "make accepted FUND with CHAIN=base-sepolia" || { grep -q "FUND is refused" <<< "$out" && ok || no "make: wrong refusal: $out"; }
out="$(ci/kind/gate.sh --chain base-sepolia --pubkey "$t/pub" --kid k --out "$t/o" --fund 1 2>&1)" && no "gate.sh accepted --fund with --chain base-sepolia" || { grep -q "\-\-fund is refused" <<< "$out" && ok || no "gate.sh: wrong refusal: $out"; }
out="$(ci/kind/gate.sh --chain mainnet --pubkey "$t/pub" --kid k --out "$t/o" 2>&1)" && no "gate.sh accepted --chain mainnet" || ok
out="$(ci/kind/gate.sh --pubkey "$t/pub" --kid k --out "$t/o" --fund 1 --rpc-url-file "$t/pub" 2>&1)" && no "gate.sh accepted --rpc-url-file in anvil mode" || ok

# the helpers, sourced as gate.sh does (lib.sh first)
(
  set +e
  . ci/kind/lib.sh > /dev/null 2>&1
  G="$t/g"; mkdir -p "$G"; HOME="$t/home"; mkdir -p "$HOME"; unset QV_KIND_KEEP_DIR
  . ci/kind/gate-sepolia.sh
  f=0
  for u in "https://sepolia.base.org" "https://base-sepolia.g.alchemy.com/v2/KEY" "http://base-sepolia.qv-sepolia-sim.svc:8545"; do
    echo "$u" > "$t/u"; sep_init "$t/u" 2> /dev/null || { echo "FAIL: refused $u"; f=1; }
  done
  [ "$(cat "$G/rpc_url")" = "http://base-sepolia.qv-sepolia-sim.svc:8545" ] && [ "$SEP_SIM" = 1 ] && [ "$SEP_PORT" = 8545 ] || { echo "FAIL: stand-in URL not read"; f=1; }
  echo "https://base-sepolia.g.alchemy.com/v2/KEY" > "$t/u"; sep_init "$t/u"; [ -z "$SEP_SIM" ] && [ "$SEP_HOST" = base-sepolia.g.alchemy.com ] || { echo "FAIL: real URL host"; f=1; }
  [ "$(stat -f %Lp "$G/rpc_url" 2>/dev/null || stat -c %a "$G/rpc_url")" = 600 ] || { echo "FAIL: the URL file is not 0600"; f=1; }
  for u in "http://sepolia.base.org" "http://10.0.0.1:8545" "ftp://x"; do
    echo "$u" > "$t/u"; sep_init "$t/u" 2> /dev/null && { echo "FAIL: accepted $u"; f=1; }
  done
  # the real-key guard
  echo '{"address":"0x00000000000000000000000000000000000000aa"}' > "$t/h1.json"
  echo '{"address":"0x00000000000000000000000000000000000000bb"}' > "$t/h2.json"
  sep_guard_real_key "$t/h1.json" test 2> /dev/null || { echo "FAIL: refused with no keep dir"; f=1; }
  kd="$HOME/.qv-kind-keep/$QV_KIND_NAME"; mkdir -p "$kd"; cp "$t/h1.json" "$kd/hot-1.json"
  sep_guard_real_key "$t/h1.json" test 2> /dev/null || { echo "FAIL: refused a keep dir not marked base-sepolia"; f=1; }
  KEEP="$kd"; sep_mark_keep
  sep_guard_real_key "$t/h1.json" test 2> /dev/null && { echo "FAIL: the kept real key was not refused"; f=1; }
  sep_guard_real_key "$t/h2.json" test 2> /dev/null || { echo "FAIL: another key was refused"; f=1; }
  exit $f
) && ok || no "gate-sepolia.sh helpers (above)"

[ "$fails" = 0 ] && echo "gate-sepolia_test: $n/$n checks passed" || { echo "gate-sepolia_test: $fails of $n failed"; exit 1; }
