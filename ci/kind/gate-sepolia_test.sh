#!/usr/bin/env bash
# Guards of kind-gate's base-sepolia mode that need no cluster (smoke/gate-sepolia.sh runs this first). Every refusal is checked by its own message.
#   - FUND / --fund refused with CHAIN=base-sepolia (nothing is minted on the real chain), by make and by gate.sh; other refusals of the interface
#   - the RPC URL (kindgate urlinfo through sep_init): https = real, http://<svc>.<ns>.svc[:port] = the stand-in; anything else, and user:pw@, refused
#   - the real-key guard: refuses the key a real-mode run made or kept, from the keep dir's mark AND from the work dir's mark alone (kind-gate-forget
#     cannot clear the latter); and wired into gate.sh itself, which stops before touching the cluster
#   - real mode refuses a key another mode made; the stand-in never uses keep mode, whatever QV_KIND_KEEP_GATE says
#   - kind-gate-forget refuses a keep dir marked with a chain unless REAL=1
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
root="$PWD"
fails=0 n=0
ok() { n=$((n + 1)); }
no() { n=$((n + 1)); fails=$((fails + 1)); echo "FAIL: $*"; }
# refused NAME WANT CMD...: the command fails and its output has WANT
refused() { local name="$1" want="$2" out; shift 2
  if out="$("$@" 2>&1)"; then no "$name: accepted"; elif grep -qF -- "$want" <<< "$out"; then ok; else no "$name: refused for another reason: $out"; fi; }
t="$(mktemp -d)"; t="$(cd -P "$t" && pwd -P)"
FAKE=qv-kind-septest
export QV_KIND_KUBECONFIG="$t/kubeconfig"
# the tests set HOME (the default keep dir): Go keeps the caller's module and build caches
export GOPATH="$(go env GOPATH)" GOMODCACHE="$(go env GOMODCACHE)" GOCACHE="$(go env GOCACHE)"
trap 'rm -rf "$t" "$root/ci/kind/.work/$FAKE"' EXIT
echo x > "$t/pub"

# ---- stat: only lib.sh calls it (file_mode, file_mtime): GNU stat takes -f too (filesystem status), with another meaning, so a BSD-first call passes on a Mac and
# lies on Linux (KS1b CI, #183). file_mode of a 0600 file is 600 on either
others="$(grep -rlE '(^|[^a-z_])stat -[fc]' ci/kind --include='*.sh' --exclude-dir=.work | grep -vx ci/kind/lib.sh || true)"
[ -z "$others" ] && ok || no "a stat call outside lib.sh (use file_mode / file_mtime): $others"
( umask 077; : > "$t/mode600" ); touch -t 202601020304.05 "$t/mode600"
m="$( . ci/kind/lib.sh > /dev/null 2>&1; file_mode "$t/mode600"; file_mtime "$t/mode600" )"
[ "$m" = "600
$(date -j -f %Y%m%d%H%M.%S 202601020304.05 +%s 2>/dev/null || date -d '2026-01-02 03:04:05' +%s)" ] && ok || no "file_mode / file_mtime of a 0600 file touched at 2026-01-02 03:04:05: got $(tr '\n' ' ' <<< "$m")"

# ---- the interface
refused "make: FUND with CHAIN=base-sepolia" "FUND is refused" make -s kind-gate CHAIN=base-sepolia PUBKEY="$t/pub" KID=k OUT="$t/o" FUND=1
refused "gate.sh: --fund with --chain base-sepolia" "--fund is refused" ci/kind/gate.sh --chain base-sepolia --pubkey "$t/pub" --kid k --out "$t/o" --fund 1
refused "gate.sh: --chain mainnet" "--chain must be evm-kind" ci/kind/gate.sh --chain mainnet --pubkey "$t/pub" --kid k --out "$t/o"
refused "gate.sh: --rpc-url-file in anvil mode" "--rpc-url-file is for --chain base-sepolia" ci/kind/gate.sh --pubkey "$t/pub" --kid k --out "$t/o" --fund 1 --rpc-url-file "$t/pub"

# ---- the helpers, sourced as gate.sh does (lib.sh first), on a fake cluster name
mkdir -p "$t/g"; go build -o "$t/g/kindgate" ./ci/kind/tools/kindgate || { echo "FAIL: build kindgate"; exit 1; }
(
  set +e
  export QV_KIND_NAME=$FAKE; . ci/kind/lib.sh > /dev/null 2>&1
  G="$t/g"; HOME="$t/home"; mkdir -p "$HOME"; unset QV_KIND_KEEP_DIR
  . ci/kind/gate-sepolia.sh
  f=0; fail() { echo "FAIL: $*"; f=1; }
  for u in "https://sepolia.base.org" "https://base-sepolia.g.alchemy.com/v2/KEY" "https://rpc.example.com:8443/?k=KEY" "http://base-sepolia.qv-sepolia-sim.svc:8545"; do
    echo "$u" > "$t/u"; sep_init "$t/u" 2> "$t/err" || fail "sep_init refused $u: $(cat "$t/err")"
  done
  [ "$(cat "$G/rpc_url")" = "http://base-sepolia.qv-sepolia-sim.svc:8545" ] && [ "$SEP_SIM" = 1 ] && [ "$SEP_PORT" = 8545 ] || fail "stand-in URL not read ($SEP_SIM $SEP_PORT)"
  echo "https://rpc.example.com:8443/?k=KEY" > "$t/u"; sep_init "$t/u"
  [ -z "$SEP_SIM" ] && [ "$SEP_HOST" = rpc.example.com ] && [ "$SEP_PORT" = 8443 ] || fail "real URL: host $SEP_HOST port $SEP_PORT (egress goes to the URL's port)"
  [ "$(file_mode "$G/rpc_url")" = 600 ] || fail "the URL file is not 0600"
  for c in "http://sepolia.base.org|must be https" "http://10.0.0.1:8545|must be https" "ftp://x|must be https" "https://u:SECRET@rpc.example.com/|user part"; do
    echo "${c%%|*}" > "$t/u"
    if sep_init "$t/u" 2> "$t/err"; then fail "sep_init accepted ${c%%|*}"
    elif ! grep -qF "${c##*|}" "$t/err"; then fail "sep_init refused ${c%%|*} for another reason: $(cat "$t/err")"; fi
    grep -q SECRET "$t/err" && fail "a refusal printed the URL's secret"
  done
  # the real-key guard
  echo '{"address":"0x00000000000000000000000000000000000000aa"}' > "$t/h1.json"
  echo '{"address":"0x00000000000000000000000000000000000000bb"}' > "$t/h2.json"
  sep_guard_real_key "$t/h1.json" test 2> /dev/null || fail "guard refused with no mark at all"
  kd="$HOME/.qv-kind-keep/$QV_KIND_NAME"; mkdir -p "$kd"; cp "$t/h1.json" "$kd/hot-1.json"
  sep_guard_real_key "$t/h1.json" test 2> /dev/null || fail "guard refused a keep dir not marked base-sepolia"
  KEEP="$kd"; sep_mark_keep
  sep_guard_real_key "$t/h1.json" test 2> "$t/err" && fail "guard: the kept real key (keep dir mark) was not refused"
  grep -qF "is the key kept for the real Base Sepolia" "$t/err" || fail "guard: wrong message: $(cat "$t/err")"
  [ "$(cat "$G/$SEP_REAL_MARK" 2>/dev/null)" = 0x00000000000000000000000000000000000000aa ] || fail "guard: a trip on the keep dir's mark did not write the work dir's mark"
  sep_guard_real_key "$t/h2.json" test 2> /dev/null || fail "guard refused another key"
  # the work dir's mark alone (the keep dir forgotten)
  rm -rf "$kd" "$G/$SEP_REAL_MARK"; sep_guard_real_key "$t/h1.json" test 2> /dev/null || fail "guard refused with no mark left"
  sep_mark_work 0x00000000000000000000000000000000000000AA
  sep_guard_real_key "$t/h1.json" test 2> "$t/err" && fail "guard: the work dir's mark alone did not refuse the real key"
  grep -qF "is the key kept for the real Base Sepolia" "$t/err" || fail "guard (work dir mark): wrong message: $(cat "$t/err")"
  # real mode never promotes a key another mode made
  rm -f "$G/$SEP_REAL_MARK"; cp "$t/h2.json" "$G/hot-1.json"
  sep_refuse_used_key 2> "$t/err" && fail "real mode accepted a hot-1 another mode made"
  grep -qF "was made by another mode" "$t/err" || fail "used key: wrong message: $(cat "$t/err")"
  sep_mark_work 0x00000000000000000000000000000000000000bb; sep_refuse_used_key 2> /dev/null || fail "real mode refused its own key (work dir mark)"
  exit $f
) && ok || no "gate-sepolia.sh helpers (above)"

# ---- the guards wired into gate.sh: a fake cluster whose work dir has the lane configs and a hot-1; gate.sh must stop before touching the cluster
W="$root/ci/kind/.work/$FAKE"; G2="$W/gate"
setup() { rm -rf "$W"; mkdir -p "$W/cfg" "$G2"; echo '{}' > "$W/cfg/signing.json"; echo '{}' > "$W/cfg/custody-evm.json"; cp "$1" "$G2/hot-1.json"; }
gs() { QV_KIND_NAME=$FAKE HOME="$t/home2" QV_KIND_KEEP_DIR="$t/kd2" "$@"; }
mkdir -p "$t/home2"
echo '{"address":"0x00000000000000000000000000000000000000aa"}' > "$t/h1.json"; echo '{"address":"0x00000000000000000000000000000000000000bb"}' > "$t/h2.json"
setup "$t/h1.json"
echo 0x00000000000000000000000000000000000000aa > "$G2/real-chain"
refused "gate.sh anvil mode on a cluster with the real key (work dir mark)" "refusing evm-kind mode" gs ci/kind/gate.sh --pubkey "$t/pub" --kid k --fund 1 --out "$t/o1"
echo "http://base-sepolia.qv-sepolia-sim.svc:8545" > "$t/sim"
refused "gate.sh stand-in on a cluster with the real key" "refusing base-sepolia mode: this cluster's hot-1" gs ci/kind/gate.sh --chain base-sepolia --pubkey "$t/pub" --kid k --out "$t/o2" --rpc-url-file "$t/sim"
setup "$t/h2.json"
refused "gate.sh real mode with a key another mode made" "was made by another mode" gs ci/kind/gate.sh --chain base-sepolia --pubkey "$t/pub" --kid k --out "$t/o3"
rm -rf "$W"; mkdir -p "$W/cfg" "$G2"; echo '{}' > "$W/cfg/signing.json"; echo '{}' > "$W/cfg/custody-evm.json"
rm -rf "$t/kd2"; mkdir -p "$t/kd2"; echo x > "$t/kd2/.qv-kind-keep"; cp "$t/h2.json" "$t/kd2/hot-1.json"
refused "gate.sh real mode with an unmarked keep dir (anvil mode's KEEP=1)" "that anvil mode kept (no base-sepolia mark)" gs ci/kind/gate.sh --chain base-sepolia --pubkey "$t/pub" --kid k --out "$t/o5"
[ ! -e "$t/kd2/chain" ] && ok || no "real mode marked an anvil keep dir before refusing it"
rm -rf "$t/kd2"
setup "$t/h2.json"
out="$(gs env QV_KIND_KEEP_GATE=1 QV_KIND_GATE_STOP_AFTER=mode ci/kind/gate.sh --chain base-sepolia --pubkey "$t/pub" --kid k --out "$t/o4" --rpc-url-file "$t/sim" 2>&1)"
if grep -qF "stand-in), keep off" <<< "$out" && [ ! -e "$t/kd2" ]; then ok; else no "the stand-in kept keep mode from QV_KIND_KEEP_GATE=1 (or made a keep dir): $out"; fi

# ---- a keep dir made by 5bb907b's real mode (AgentGate's funded one has this exact layout): accepted unchanged by the later guards
fx="$t/kd-5bb907b"; mkdir -p "$fx"
( umask 077; cd "$fx"; echo qv-kind-other > .qv-kind-keep; echo "QuorumVault kind lane ..." > README; echo base-sepolia > chain
  for f in hot-1-a.backup hot-1-b.backup hot-1-c.backup recovery.private recovery.public; do echo opaque > "$f"; done
  echo '{"keyset":"hot-1","public_key":"02aa","address":"0x00000000000000000000000000000000000000cC"}' > hot-1.json
  echo 11111111-2222-4333-8444-555555555555 > wallet_id )
chmod 700 "$fx"; before="$(cd "$fx" && ls -la | awk '{print $1, $NF}' | sort; shasum ./* ./.qv-kind-keep)"
rm -rf "$W"; mkdir -p "$W/cfg"; echo '{}' > "$W/cfg/signing.json"; echo '{}' > "$W/cfg/custody-evm.json"
out="$(QV_KIND_NAME=$FAKE HOME="$t/home2" QV_KIND_KEEP_DIR="$fx" QV_KIND_GATE_STOP_AFTER=mode ci/kind/gate.sh --chain base-sepolia --pubkey "$t/pub" --kid k --out "$t/o6" 2>&1)"
grep -qF "mode base-sepolia, keep 1" <<< "$out" && ok || no "a 5bb907b keep dir was not accepted by real mode's checks: $out"
mkdir -p "$G2"; cp "$fx/hot-1.json" "$G2/hot-1.json"   # also with the cluster's work dir holding the same key (a later run on the same cluster)
out="$(QV_KIND_NAME=$FAKE HOME="$t/home2" QV_KIND_KEEP_DIR="$fx" QV_KIND_GATE_STOP_AFTER=mode ci/kind/gate.sh --chain base-sepolia --pubkey "$t/pub" --kid k --out "$t/o7" 2>&1)"
grep -qF "mode base-sepolia, keep 1" <<< "$out" && ok || no "a 5bb907b keep dir with the same key in the work dir was refused: $out"
[ "$before" = "$(cd "$fx" && ls -la | awk '{print $1, $NF}' | sort; shasum ./* ./.qv-kind-keep)" ] && ok || no "real mode's checks changed the 5bb907b keep dir"
refused "forget: a 5bb907b keep dir without REAL=1" "funded on the real Base Sepolia (base-sepolia) at 0x00000000000000000000000000000000000000cC" env QV_KIND_NAME=$FAKE QV_KIND_KEEP_DIR="$fx" YES=1 ci/kind/forget.sh
rm -rf "$W"

# ---- kind-gate-forget
mk_keep() { rm -rf "$t/kd3"; mkdir -p "$t/kd3"; echo x > "$t/kd3/.qv-kind-keep"; cp "$t/h1.json" "$t/kd3/hot-1.json"; [ -z "$1" ] || echo "$1" > "$t/kd3/chain"; }
fg() { QV_KIND_NAME=$FAKE QV_KIND_KEEP_DIR="$t/kd3" "$@" < /dev/null; }
mk_keep base-sepolia
refused "forget: a real-chain keep dir without REAL=1" "this key is funded on the real Base Sepolia (base-sepolia) at 0x00000000000000000000000000000000000000aa" fg env YES=1 ci/kind/forget.sh
[ -d "$t/kd3" ] && ok || no "forget removed the real-chain keep dir without REAL=1"
refused "make kind-gate-forget YES=1 (no REAL=1)" "Give YES=1 REAL=1" fg make -s kind-gate-forget YES=1
if fg env YES=1 REAL=1 ci/kind/forget.sh > /dev/null 2>&1 && [ ! -e "$t/kd3" ]; then ok; else no "forget YES=1 REAL=1 did not remove the real-chain keep dir"; fi
mk_keep base-sepolia
if fg make -s kind-gate-forget YES=1 REAL=1 > /dev/null 2>&1 && [ ! -e "$t/kd3" ]; then ok; else no "make kind-gate-forget YES=1 REAL=1 did not pass REAL"; fi
mk_keep ""
if fg env YES=1 ci/kind/forget.sh > /dev/null 2>&1 && [ ! -e "$t/kd3" ]; then ok; else no "forget of an unmarked keep dir needs no REAL=1"; fi
# an unmarked keep dir whose cluster's work dir records the real key: refused too (the work dir's mark counts as a chain mark)
mk_keep ""; mkdir -p "$G2"; echo 0x00000000000000000000000000000000000000aa > "$G2/real-chain"
refused "forget: the work dir's real mark without REAL=1" "funded on the real Base Sepolia" fg env YES=1 ci/kind/forget.sh
[ -d "$t/kd3" ] && ok || no "forget removed a keep dir of a cluster with the work dir's real mark"
rm -f "$G2/real-chain"

[ "$fails" = 0 ] && echo "gate-sepolia_test: $n/$n checks passed" || { echo "gate-sepolia_test: $fails of $n failed"; exit 1; }
