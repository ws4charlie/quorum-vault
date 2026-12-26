#!/usr/bin/env bash
# Guards of kind-gate's Base mainnet mode that need no cluster (smoke/gate-base.sh and kind.yml run it). Every refusal is checked by its own message.
#   - the interface: FUND refused, RPC_URL_FILE required; a missing, http, user:password@ or not-443 URL is refused with no cluster and before any key, and no
#     output ever carries the URL's secret
#   - key isolation, both ways, across the modes (anvil, base-sepolia real and stand-in, base stand-in, kind-gate-flow, kind-smoke, base): from the work dir's
#     mark, a keep dir's mark, an unmarked mainnet-named key, and the cluster's annotation (a stub kubectl)
#   - the limits' ceiling; kind-gate-forget; the refusals of pause and backup
#   - the word FAILED: no successful run prints it, a real failure does (lib.sh trace_failures)
# The parts that need a node or real key shares: kindgate's Go tests (token checks, backup) and smoke/gate-base.sh.
# The sections share nothing (each has its own cluster name and home), so they run at the same time:   gate-base_test.sh [interface|marks|cluster|base|keep|pause|trace]
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
root="$PWD"
sec="${1:-}"
if [ -z "$sec" ]; then
  o="$(mktemp -d)"; trap 'rm -rf "${o:?}"' EXIT
  go build -o "$o/kindgate" ./ci/kind/tools/kindgate || { echo "gate-base_test: cannot build kindgate"; exit 1; }
  pids=(); secs="interface marks cluster base keep pause trace"
  for s in $secs; do KINDGATE_BUILT="$o/kindgate" "$0" "$s" > "$o/$s" 2>&1 & pids+=("$!"); done
  rc=0; i=0
  for s in $secs; do wait "${pids[$i]}" || rc=1; i=$((i + 1)); cat "$o/$s"; done
  [ $rc = 0 ] && echo "gate-base_test: all ok (${SECONDS} s)" || echo "gate-base_test: FAILED"
  exit $rc
fi
fails=0 n=0
ok() { n=$((n + 1)); }
no() { n=$((n + 1)); fails=$((fails + 1)); echo "FAIL: $*"; }
t="$(mktemp -d)"; t="$(cd -P "$t" && pwd -P)"
: > "$t/all-output"
# refused NAME WANT CMD...: the command fails and its output has WANT
refused() { local name="$1" want="$2" out; shift 2
  if out="$("$@" 2>&1 < /dev/null)"; then no "$name: accepted"; elif grep -qF -- "$want" <<< "$out"; then ok; else no "$name: refused for another reason: $out"; fi
  printf '%s\n' "$out" >> "$t/all-output"; }
# says NAME WANT CMD...: the output has WANT (the test hook ends gate.sh with 3 after the mode is decided)
says() { local name="$1" want="$2" out; shift 2; out="$("$@" 2>&1 < /dev/null)"; if grep -qF -- "$want" <<< "$out"; then ok; else no "$name: $out"; fi; printf '%s\n' "$out" >> "$t/all-output"; }
FAKE=qv-kind-basetest-$sec
export QV_KIND_KUBECONFIG="$t/kubeconfig" QV_KIND_NAME=$FAKE
export GOPATH="$(go env GOPATH)" GOMODCACHE="$(go env GOMODCACHE)" GOCACHE="$(go env GOCACHE)"
export HOME="$t/home"; mkdir -p "$HOME"
unset QV_KIND_KEEP_DIR QV_KIND_KEEP_GATE QV_KIND_BASE_SIM_KEEP PASSPHRASE_FILE ADDRESS MAINNET REAL YES CHAIN
W="$root/ci/kind/.work/$FAKE"; G="$W/gate"; KD="$HOME/.qv-kind-keep/$FAKE"
trap 'rm -rf "${t:?}" "${root:?}/ci/kind/.work/qv-kind-basetest-${sec:?}"' EXIT
echo x > "$t/pub"
why="holds the key of the Base mainnet wallet"
A=0x00000000000000000000000000000000000000aa B=0x00000000000000000000000000000000000000bb
cp -p "${KINDGATE_BUILT:-/none}" "$t/kindgate" 2>/dev/null || go build -o "$t/kindgate" ./ci/kind/tools/kindgate || exit 1
clean() { rm -rf "${root:?}/ci/kind/.work/qv-kind-basetest-${sec:?}" "${t:?}/home/.qv-kind-keep"; mkdir -p "$W/cfg" "$G"; echo '{}' > "$W/cfg/signing.json"; echo '{}' > "$W/cfg/custody-evm.json"; cp -p "$t/kindgate" "$G/kindgate"; }
key() { mkdir -p "$(dirname "$1")"; echo "{\"keyset\":\"k\",\"public_key\":\"02\",\"address\":\"$2\"}" > "$1"; }
keepdir() { mkdir -p "$KD"; echo x > "$KD/.qv-kind-keep"; [ -z "$1" ] || echo "$1" > "$KD/chain"; }
echo "https://rpc.example.com/v2/SECRETKEY" > "$t/real"; echo "http://base.qv-base-sim.svc:8545" > "$t/sim"; echo "http://base-sepolia.qv-sepolia-sim.svc:8545" > "$t/sepsim"
gate() { ci/kind/gate.sh --pubkey "$t/pub" --kid k --out "$t/o" "$@"; }
base() { gate --chain base --rpc-url-file "${1:-$t/real}"; }
stop() { QV_KIND_GATE_STOP_AFTER=mode "$@"; }

if [ "$sec" = interface ]; then
grep -q "MaxScanLagBlocks: 600}" ci/kind/tools/kindgate/sepolia.go && ok || no "reconcile.max_scan_lag_blocks is not 600: 150 blocks pass between two scans, the default bound is 32"
# final after 60 s on the real chains, which make 5 blocks a second; the stand-ins (automine) at once
[ "$(cat ci/kind/gate-base.sh ci/kind/gate-sepolia.sh | grep -o "SEP_CONFIRMATIONS=[0-9]*" | sort | uniq -c | xargs)" = "2 SEP_CONFIRMATIONS=300" ] && grep -q 'if \[ -n "$SEP_SIM" \]; then l1=none conf=0 scan=10s; else l1="" conf="$SEP_CONFIRMATIONS" scan=30s; fi' ci/kind/gate.sh && ok || no "confirmations are not 300, or the scan not every 30 s, on base and base-sepolia"
# ---- the interface, with no cluster at all: nothing of a key may appear
rm -rf "${root:?}/ci/kind/.work/qv-kind-basetest-${sec:?}"
mk() { make -s kind-gate CHAIN=base PUBKEY="$t/pub" KID=k OUT="$t/o" "$@"; }
refused "make: FUND" "FUND is refused with CHAIN=base" mk FUND=1 RPC_URL_FILE="$t/real"
refused "make: no RPC_URL_FILE" "RPC_URL_FILE is required" mk
refused "gate.sh: --fund" "--fund is refused with --chain base" gate --chain base --fund 1 --rpc-url-file "$t/real"
refused "gate.sh: no RPC URL file" "needs --rpc-url-file" gate --chain base
refused "gate.sh: a missing RPC URL file" "no RPC URL file" base "$t/none"
i=0
for c in "http://mainnet.base.org/SECRETKEY|must be https" "https://user:SECRETKEY@rpc.example.com/|user part" "https://rpc.example.com:8443/SECRETKEY|reached on 443 only" \
  "http://10.0.0.1:8545/SECRETKEY|must be https" "SECRETKEY|has no host" "https://base.qv-base-sim.svc/SECRETKEY|must name a public host"; do
  i=$((i + 1)); echo "${c%%|*}" > "$t/u$i"; refused "bad URL $i (no cluster)" "${c##*|}" mk RPC_URL_FILE="$t/u$i"
done
for c in 0 10001 10x; do refused "RPC_LOG_CHUNK=$c" "must be 1 to 10000 blocks" mk RPC_URL_FILE="$t/u1" RPC_LOG_CHUNK="$c"; done
refused "a log chunk on anvil" "is for --chain base-sepolia and --chain base" gate --fund 1 --rpc-log-chunk 10
refused "a good URL with no cluster" "run make kind-up first" base
[ -z "$(find "$W" -name 'hot-*' -o -name 'main-0*' -o -name 'real-chain*')" ] && [ ! -e "$KD" ] && ok || no "a refused run left key files or a keep dir"
fi   # interface

if [ "$sec" = marks ]; then
# ---- a mainnet key refuses every other mode, from each mark alone
others() { # MARK-NAME
  refused "$1: anvil" "$why" gate --fund 1
  refused "$1: anvil KEEP=1" "$why" env QV_KIND_KEEP_GATE=1 ci/kind/gate.sh --pubkey "$t/pub" --kid k --out "$t/o" --fund 1
  refused "$1: base-sepolia" "$why" gate --chain base-sepolia
  refused "$1: base-sepolia stand-in" "$why" gate --chain base-sepolia --rpc-url-file "$t/sepsim"
  refused "$1: base stand-in" "$why" base "$t/sim"
  refused "$1: base stand-in that keeps its key" "$why" env QV_KIND_BASE_SIM_KEEP=1 ci/kind/gate.sh --pubkey "$t/pub" --kid k --out "$t/o" --chain base --rpc-url-file "$t/sim"
  refused "$1: kind-gate-flow" "$why" ci/kind/gate-flow.sh --pubkey "$t/pub" --kid k --out "$t/o"
  refused "$1: kind-smoke" "$why" ci/kind/smoke/run.sh gate
}
clean; echo pending > "$G/real-chain-base"; others "work dir mark"
clean; keepdir base; others "keep dir mark"
clean; keepdir ""; key "$KD/hot-main-1.json" $A; others "unmarked hot-main-1 in the keep dir"
clean; mkdir -p "$t/kd2"; echo x > "$t/kd2/.qv-kind-keep"; echo base > "$t/kd2/chain"
refused "QV_KIND_KEEP_DIR of another cluster's mainnet key: anvil" "$why" env QV_KIND_KEEP_DIR="$t/kd2" ci/kind/gate.sh --pubkey "$t/pub" --kid k --out "$t/o" --fund 1
fi   # marks

if [ "$sec" = cluster ]; then
# ---- and from the cluster's own annotation (work dir and keep dir lost): a stub kubectl answers for the cluster
mkdir -p "$t/bin"
cat > "$t/bin/kubectl" <<'S'
#!/usr/bin/env bash
case "$*" in
  *"get namespace qv-signing -o json"*) [ -z "${STUB_DOWN:-}" ] || exit 1; echo "{\"metadata\":{\"annotations\":{\"quorumvault.io/gate-key-mode\":\"${STUB_MODE:-}\"}}}" ;;
  *"annotate namespace qv-signing"*) echo "$*" >> "$STUB_LOG" ;;
  *) echo "stub kubectl: $*" >&2; exit 1 ;;
esac
S
chmod +x "$t/bin/kubectl"; export STUB_LOG="$t/stub.log"; : > "$STUB_LOG"
stub() { env PATH="$t/bin:$PATH" "$@"; }
clean
refused "annotation: anvil, before its DKG" "$why" stub env STUB_MODE=base ci/kind/gate.sh --pubkey "$t/pub" --kid k --out "$t/o" --fund 1
refused "annotation unreadable: anvil" "cannot read the cluster's key mark" stub env STUB_DOWN=1 ci/kind/gate.sh --pubkey "$t/pub" --kid k --out "$t/o" --fund 1
key "$G/hot-1.json" $B
refused "annotation: anvil with a hot-1" "$why" stub env STUB_MODE=base ci/kind/gate.sh --pubkey "$t/pub" --kid k --out "$t/o" --fund 1
refused "annotation: kind-smoke" "$why" stub env STUB_MODE=base ci/kind/smoke/run.sh gate
( set +e; . ci/kind/lib.sh > /dev/null 2>&1; . ci/kind/gate-sepolia.sh; . ci/kind/gate-base.sh; base_profile; PATH="$t/bin:$PATH"; f=0
  STUB_MODE=base-stand-in; export STUB_MODE; base_claim_cluster 2> "$t/err" && f=1; grep -q "is marked base-stand-in" "$t/err" || f=1
  STUB_MODE=""; base_claim_cluster || f=1
  grep -q "gate-key-mode=base " "$STUB_LOG" || f=1; [ "$(cat "$G/real-chain-base")" = pending ] || f=1
  exit $f ) && ok || no "base_claim_cluster: a stand-in's cluster is refused, a free one marked"
fi   # cluster

if [ "$sec" = base ]; then
# ---- base takes no key another mode made or used
clean; keepdir base-sepolia; key "$KD/hot-1.json" $B
refused "base: a base-sepolia keep dir" "is marked base-sepolia, not base" base
clean; keepdir base-stand-in; key "$KD/hot-main-1.json" $B
refused "base: the stand-in's keep dir" "is marked base-stand-in, not base" base
refused "anvil: the stand-in's keep dir" "is the base stand-in's" gate --fund 1
clean; keepdir ""; key "$KD/hot-1.json" $B
refused "base: anvil's keep dir (KEEP=1)" "holds another mode's keyset hot-1" base
clean; keepdir base; key "$KD/hot-main-1.json" $A; key "$KD/hot-1.json" $B
refused "base: hot-1 next to its own key" "holds another mode's keyset hot-1" base
clean; keepdir ""; key "$KD/hot-main-1.json" $A
refused "base: key files with no mark" "holds key files but no base mark" base
for f in hot-1.json sep-0.json; do clean; key "$G/$f" $B; refused "base: a cluster with $f" "another mode has run on this cluster" base; done
clean; echo $B > "$G/real-chain"; refused "base: a cluster of base-sepolia" "another mode has run on this cluster" base
clean; key "$G/hot-main-1.json" $B; refused "base: the stand-in's key in the work dir" "was not made by CHAIN=base" base
echo $A > "$G/real-chain-base"; refused "base: a key that is not the marked one" "was not made by CHAIN=base" base
[ ! -e "$KD" ] && ok || no "a refused base run made a keep dir"

# ---- what base accepts: a fresh cluster, its own key, a restored keep dir; and the stand-in never keeps by KEEP=1
clean; says "base: a fresh cluster" "mode base, keep 1" stop base
key "$G/hot-main-1.json" $A; echo $A > "$G/real-chain-base"; keepdir base; key "$KD/hot-main-1.json" $A
says "base: its own key again" "mode base, keep 1" stop base
clean; keepdir base; key "$KD/hot-main-1.json" $A; says "base: a restored keep dir on a fresh cluster" "mode base, keep 1" stop base
clean; says "stand-in: KEEP=1 does nothing" "mode base (stand-in), keep off" env QV_KIND_KEEP_GATE=1 QV_KIND_GATE_STOP_AFTER=mode ci/kind/gate.sh --pubkey "$t/pub" --kid k --out "$t/o" --chain base --rpc-url-file "$t/sim"
says "stand-in: its own switch" "mode base (stand-in), keep 1" env QV_KIND_BASE_SIM_KEEP=1 QV_KIND_GATE_STOP_AFTER=mode ci/kind/gate.sh --pubkey "$t/pub" --kid k --out "$t/o" --chain base --rpc-url-file "$t/sim"
fi   # base

if [ "$sec" = keep ]; then
# ---- the limits: the ceiling is refused above, not at
( . ci/kind/lib.sh > /dev/null 2>&1; set +e; f=0
  lim() { "$t/kindgate" cfg-sepolia -chain base "$@" > "$t/lim" 2>&1; cat "$t/lim" >> "$t/all-output"; grep -q "$W0" "$t/lim"; }; W0="above the Base mainnet pilot's ceiling"
  for a in "-per-payment 50001" "-per-hour 500001" "-per-day 1000001"; do lim $a || { echo "limit $a not refused"; f=1; }; done
  lim -per-payment 50000 -per-hour 500000 -per-day 1000000 && f=1
  exit $f ) && ok || no "limits"
[ "$(sed -n 's/^[[:space:]]*baseUSDC *= "\(0x[0-9a-fA-F]*\)".*/\1/p' ci/kind/tools/kindgate/chains.go)" = "$( . ci/kind/gate-base.sh; base_profile; echo "$SEP_USDC")" ] && ok || no "gate-base.sh and kindgate name different USDC addresses"

# ---- kind-gate-forget
fg() { ci/kind/forget.sh; }
clean; keepdir base; key "$KD/hot-main-1.json" $A
refused "forget: YES=1" "Base MAINNET wallet $A" env YES=1 ci/kind/forget.sh
refused "forget: YES=1 REAL=1" "REAL=1 is not enough" env YES=1 REAL=1 ci/kind/forget.sh
refused "forget: another wallet" "REAL=1 is not enough" env YES=1 REAL=1 MAINNET=$B ci/kind/forget.sh
refused "forget: no YES" "not a terminal" env MAINNET=$A ci/kind/forget.sh
[ -s "$KD/hot-main-1.json" ] && ok || no "a refused forget removed the key"
says "make kind-gate-forget with the wallet" "removed $KD" make -s kind-gate-forget YES=1 MAINNET=$A
clean; keepdir ""; key "$KD/hot-main-1.json" $A; refused "forget: an unmarked mainnet key" "REAL=1 is not enough" env YES=1 REAL=1 ci/kind/forget.sh
clean; keepdir ""; echo $A > "$G/real-chain-base"; refused "forget: the work dir's mark alone" "Base MAINNET wallet $A" env YES=1 REAL=1 ci/kind/forget.sh
clean; keepdir base-stand-in; key "$KD/hot-main-1.json" $A; says "forget: the stand-in's needs only YES=1" "removed $KD" env YES=1 ci/kind/forget.sh

# ---- pause and backup: their refusals
clean; refused "pause: no Gate" "no Gate of kind-gate on cluster $FAKE" make -s kind-gate-pause
refused "resume: no Gate" "no Gate of kind-gate on cluster $FAKE" make -s kind-gate-resume
( umask 077; echo "a long passphrase" > "$t/pass" ); cp "$t/pass" "$t/pass-open"; chmod 644 "$t/pass-open"
bk() { env PASSPHRASE_FILE="${P:-$t/pass}" ci/kind/backup.sh "$@"; }
refused "backup: no OUT" "give the file: OUT=" make -s kind-gate-backup
refused "backup: a relative OUT" "must be an absolute path" bk backup x
refused "backup: no keep dir" "no keep dir for $FAKE" bk backup "$t/b"
keepdir base-sepolia; refused "backup: another mode's keep dir" "is not a CHAIN=base one" bk backup "$t/b"
clean; keepdir base; refused "backup: OUT in the repository" "is inside the repository" bk backup "$root/ci/b"
refused "backup: OUT in the keep dir" "inside the keep dir" bk backup "$KD/b"
: > "$t/exists"; refused "backup: OUT exists" "never overwritten" bk backup "$t/exists"
refused "backup: no key yet" "holds no hot-main-1 yet" bk backup "$t/b"
P="$t/pass-open" refused "backup: a readable passphrase file" "want 0600" bk backup "$t/b"
refused "backup: no terminal, no file" "not a terminal" ci/kind/backup.sh backup "$t/b"
echo "{}" > "$t/junk"; refused "check: not a backup" "not a kind-gate backup file" bk check "$t/junk"
refused "restore: over a keep dir" "never writes over one" bk restore "$t/junk"
[ ! -e "$t/b" ] && ok || no "a refused backup wrote its file"
fi   # keep

if [ "$sec" = pause ]; then
# ---- pause.sh itself, against three fake guard databases (files with one signed setting per line, append-only as the real table) and a stub kubectl
S1='{"audience":"qv","keys":[{"kid":"k1","public_key":"x"}],"wallets":[{"wallet_id":"w1","partition":"qv-us/base/USDC/hot/omnibus/1","limits":{"USDC":{"per_payment":"50000","per_hour":"500000","per_day":"1000000"}}}]}'
bin="$t/bin"; db="$t/db"; mkdir -p "$bin" "$db"
cat > "$bin/kubectl" <<'X'
#!/usr/bin/env bash
case " $* " in *" port-forward "*) echo "Forwarding from 127.0.0.1:5432 -> 5432"; exec sleep 300;; *" get secret "*) echo eA==;; esac
X
printf '#!/bin/sh\nexit 1\n' > "$bin/go"   # pause.sh then uses the tools in $G: these
cat > "$t/approvers" <<'X'
#!/usr/bin/env bash
cmd="$1"; shift; dbs=() files=()
while [ $# -gt 0 ]; do case "$1" in -config) shift 2;; -guard-dsn) dbs+=("${2%%=*}"); shift 2;; -setting) set_="$2"; shift 2;; -version) v="$2"; shift 2;; -out) out="$2"; shift 2;; -*) shift 2;; *) files+=("$1"); shift;; esac; done
cur() { tail -1 "$FAKE_DB/$1" | jq .version; }
case "$cmd" in
  gate-show) for d in "${dbs[@]}"; do tail -1 "$FAKE_DB/$d" | jq -r --arg d "$d" '"\($d) version \(.version), audience \"\(.setting.audience)\", keys \([.setting.keys[].kid]|join(",")), wallets \([.setting.wallets[]|"\(.wallet_id) (\(.partition))"]|join(", ")) (next version \(.version+1))"'; done;;
  gate-sign) jq -c --argjson v "$v" '{version:$v,setting:.,envelope:false}' "$set_" > "$out";;
  gate-apply) for d in "${dbs[@]}"; do [ "$(jq .version "${files[0]}")" -gt "$(cur "$d")" ] || { echo "not higher" >&2; exit 1; }; jq -c . "${files[0]}" >> "$FAKE_DB/$d"; done;;
esac
X
cat > "$t/kindgate-fake" <<X
#!/usr/bin/env bash
case "\$1" in passkey-assert) exit 0;; gate-history) for d in gateway cosigner-b cosigner-c; do jq -cs --arg d \$d '{(\$d):.}' "\$FAKE_DB/\$d"; done | jq -cs add;; *) exec "$t/kindgate" "\$@";; esac
X
chmod +x "$bin"/* "$t/approvers" "$t/kindgate-fake"
dbs="gateway cosigner-b cosigner-c"
lane() { clean; cp "$t/kindgate-fake" "$G/kindgate"; cp "$t/approvers" "$G/qv-approvers"; echo '{}' > "$G/signing.json"; echo "$S1" > "$G/setting.json"
  keepdir base-stand-in; key "$KD/hot-main-1.json" $A; key "$G/hot-main-1.json" $A
  for d in $dbs; do echo "$S1" | jq -c '{version:1,setting:.,envelope:false}' > "$db/$d"; done; }
ps_() { PATH="$bin:$PATH" FAKE_DB="$db" "$@"; }
put_db() { local f="$1" d; shift; for d in ${*:-$dbs}; do tail -1 "$db/$d" | jq -c "{version:(.version+1),setting:(.setting|$f),envelope:true}" >> "$db/$d"; done; }   # a change signed in the console
state() { local d; for d in $dbs; do tail -1 "$db/$d" | jq -r '.setting.keys[0].kid'; done | sort -u | tr '\n' ' '; }
is() { [ "$2" = "$3" ] && ok || no "$1: '$2', want '$3'"; }
marked() { [ -e "$G/paused" ] && [ -e "$KD/paused" ] && echo yes || echo no; }

lane; says "pause" "PAUSED: the gateway and both cosigners" ps_ ci/kind/pause.sh pause; is "pause: databases" "$(state)" "kind-gate-paused "; is "pause: marks" "$(marked)" yes
says "resume" "RESUMED:" ps_ ci/kind/pause.sh resume; is "resume: databases" "$(state)" "k1 "; is "resume: marks" "$(marked)" no
says "a second resume" "nothing to resume" ps_ ci/kind/pause.sh resume

# 1. a pause that starts while a resume is finishing: the test is that resume. It holds the lock until the pause has marked, applied and waits, then resumes and removes the marks
ps_ ci/kind/pause.sh pause > /dev/null 2>&1
mkdir "$G/lock"; echo $$ > "$G/lock/pid"
ps_ ci/kind/pause.sh pause > "$t/race" 2>&1 & pp=$!
until grep -q "holds .*; waiting" "$t/race" || [ -z "$(jobs -r)" ]; do sleep 0.1; done
for d in $dbs; do jq -cn --argjson s "$S1" --argjson v "$(($(tail -1 "$db/$d" | jq .version) + 1))" '{version:$v,setting:$s,envelope:false}' >> "$db/$d"; done
rm -f "${G:?}/paused" "${KD:?}/paused"; rm -rf "${G:?}/lock"
wait $pp; grep -q "^PAUSED:" "$t/race" && ok || no "race: $(tail -3 "$t/race")"
is "race: databases" "$(state)" "kind-gate-paused "; is "race: the marks are back" "$(marked)" yes
# the mark cannot be written: paused all the same, but never reported as PAUSED
lane; chmod 500 "$KD"; refused "no mark" "could not be written" ps_ ci/kind/pause.sh pause; chmod 700 "$KD"; is "no mark: databases" "$(state)" "kind-gate-paused "
grep -q "^PAUSED:" <<< "$(tail -5 "$t/all-output")" && no "no mark: said PAUSED" || ok

# 2. a change somebody signed is never undone silently
for c in 'limit before|.wallets[0].limits.USDC.per_day="5"|' 'key before|.keys[0].kid="k9"|' 'limit during||.wallets[0].limits={"USDC":{"per_payment":"1","per_hour":"1","per_day":"1"}}'; do
  IFS='|' read -r name before during <<< "$c"; lane
  [ -z "$before" ] || put_db "$before"; says "$name: pause" "PAUSED:" ps_ ci/kind/pause.sh pause; [ -z "$during" ] || put_db "$during"
  refused "$name: resume" "NOT RESUMED, still paused" ps_ ci/kind/pause.sh resume; is "$name: databases" "$(state)" "kind-gate-paused "; is "$name: marks" "$(marked)" yes
done
# the override names exactly what it drops: a left-over flag, another list, or a change made after the operator looked is refused
drop() { env QV_KIND_RESUME_DROP="$1" PATH="$bin:$PATH" FAKE_DB="$db" make -s kind-gate-resume; }
refused "drop: the old flag" "NOT RESUMED, still paused" env DROP_CHANGES=1 PATH="$bin:$PATH" FAKE_DB="$db" make -s kind-gate-resume
refused "drop: 1" "NOT RESUMED, still paused" drop 1
refused "drop: too few" "gateway:3,cosigner-b:3,cosigner-c:3" drop gateway:3,cosigner-b:3
put_db '.wallets[0].limits.USDC.per_day="2"' cosigner-b; refused "drop: a later change" "cosigner-b:4" drop gateway:3,cosigner-b:3,cosigner-c:3
is "drop refused: databases" "$(state)" "kind-gate-paused "
says "drop: exactly" "RESUMED:" drop gateway:3,cosigner-b:4,cosigner-b:3,cosigner-c:3; is "drop: databases" "$(state)" "k1 "
ps_ ci/kind/pause.sh pause > /dev/null 2>&1; refused "drop: left over, nothing to drop" "there are none" drop gateway:3,cosigner-b:4,cosigner-b:3,cosigner-c:3
# half-applied, then run again: a pause that reached only the gateway, a resume that reached only the gateway
lane; ps_ ci/kind/pause.sh pause > /dev/null 2>&1; for d in cosigner-b cosigner-c; do sed -i.bak '$d' "$db/$d"; done
says "half a pause, again" "PAUSED:" ps_ ci/kind/pause.sh pause; is "half a pause: databases" "$(state)" "kind-gate-paused "
jq -cn --argjson s "$S1" --argjson v "$(($(tail -1 "$db/gateway" | jq .version) + 1))" '{version:$v,setting:$s,envelope:false}' >> "$db/gateway"
says "half a resume, again" "RESUMED:" ps_ ci/kind/pause.sh resume; is "half a resume: databases" "$(state)" "k1 "

# 3. the databases disagree about a wallet's partition: a stop is made, with a warning; resume refuses
lane; put_db '.wallets[0].partition="qv-us/base/USDC/hot/omnibus/2"' cosigner-b
says "disagreement: pause" "WARNING: the databases disagree" ps_ ci/kind/pause.sh pause; is "disagreement: databases" "$(state)" "kind-gate-paused "
is "disagreement: the highest version's partition" "$(for d in $dbs; do tail -1 "$db/$d" | jq -r '.setting.wallets[].partition'; done | sort -u)" qv-us/base/USDC/hot/omnibus/2
refused "disagreement: resume" "NOT RESUMED, still paused" ps_ ci/kind/pause.sh resume

# gate.sh keeps a pause a database shows, applies its own setting only on a sure "not paused", and stops when it cannot tell
keeps() { ( G="$G" S=x GS_TMP=x KEEP=""; . ci/kind/lib.sh; . ci/kind/gate-setting.sh; if gs_keep_paused "$1"; then echo keep; else echo apply; fi ) 2>/dev/null || echo abort; }
clean; line() { echo "$1 version 1, audience \"qv\", keys $2, wallets w1 (p) (next version 2)"; }
{ line gateway k1; line cosigner-b k1; line cosigner-c k1; } > "$t/s1"; is "gate.sh: not paused" "$(keeps "$t/s1")" apply
sed 's/^cosigner-b\(.*\)k1/cosigner-b\1kind-gate-paused/' "$t/s1" > "$t/s2"; is "gate.sh: one paused, no mark" "$(keeps "$t/s2")" keep
echo "cosigner-c what is this" >> "$t/s1"; is "gate.sh: a line it does not know" "$(keeps "$t/s1")" abort
is "gate.sh: no tool" "$(rm -f "${G:?}/kindgate"; keeps "$t/s2")" abort
grep -q '^if gs_keep_paused "$G/tmp/show.txt"; then$' ci/kind/gate.sh && ok || no "gate.sh does not ask gs_keep_paused"
fi   # pause

if [ "$sec" = trace ]; then
# ---- FAILED means a failure. Only bash 3.2 (macOS) runs the ERR trap in a $(...) whose status the caller handles, so on Linux the runs below cannot show a
# false one; the check of the scripts' text at the end works on both
quiet() { # NAME WANT CMD...: the output has WANT and no FAILED
  local name="$1" want="$2" out; shift 2; out="$("$@" 2>&1 < /dev/null)"
  if grep -q "FAILED (exit" <<< "$out"; then no "$name: $out"; elif grep -qF -- "$want" <<< "$out"; then ok; else no "$name: $out"; fi; }
cat > "$t/tr.sh" <<'X'
#!/usr/bin/env bash
. ci/kind/lib.sh; trace_failures; G="$WORK/gate"; . ci/kind/gate-sepolia.sh; . ci/kind/gate-base.sh; . ci/kind/gate-setting.sh; mkdir -p "$G/tmp"
eval "$1"; echo END
X
tr_() { bash "$t/tr.sh" "$1"; }
clean; quiet "gate.sh: anvil" "stopping (QV_KIND_GATE_STOP_AFTER=mode)" stop gate --fund 1
clean; quiet "gate.sh: base-sepolia stand-in" "stopping (QV_KIND_GATE_STOP_AFTER=mode)" stop gate --chain base-sepolia --rpc-url-file "$t/sepsim"
clean; quiet "gate.sh: base-sepolia" "stopping (QV_KIND_GATE_STOP_AFTER=mode)" stop gate --chain base-sepolia
clean; quiet "gate.sh: base stand-in" "stopping (QV_KIND_GATE_STOP_AFTER=mode)" stop base "$t/sim"
clean; quiet "gate.sh: base" "stopping (QV_KIND_GATE_STOP_AFTER=mode)" stop base
clean; quiet "main_refuse_other: no mainnet key" END tr_ 'main_refuse_other x y'
clean; mkdir -p "$KD"; quiet "the first mark of a keep dir" END tr_ 'KEEP="$(keep_dir)"; sep_mark_keep; [ "$(cat "$KEEP/chain")" = base-sepolia ]'
clean; quiet "the pause mark, with a keep dir that is refused" END env QV_KIND_KEEP_DIR=relative bash "$t/tr.sh" 'gs_mark_paused; gs_marked'
clean; quiet "a pull that succeeds at the second try" END tr_ 'sleep() { :; }; docker() { [ -e "$G/pulled" ] || { : > "$G/pulled"; echo "rate limit"; return 1; }; }; pull_retry x@y'
clean; mkdir -p "$KD"; echo b > "$KD/hot-1-a.backup"; echo r > "$KD/recovery.private"
quiet "a restore of a share the party already has" "already holds hot-1 on disk" tr_ '. ci/kind/keep.sh; KEEP="$(keep_dir)"
  pexec() { case "$*" in *"backup restore"*) echo "party already has keyset \"hot-1\""; return 1;; esac; }; keep_restore a'
# a real failure is still named
says "a failing command" "FAILED (exit 1): tr.sh:" tr_ 'grep -q x /dev/null'
says "a failing command in a function in \$(...)" "FAILED (exit 1): tr.sh:" tr_ 'f() { grep -q x /dev/null; }; v="$(f)"'
says "a restore that fails" "restore on party a failed: no such party" tr_ '. ci/kind/keep.sh; KEEP="$(keep_dir)"; pexec() { case "$*" in *"backup restore"*) echo "no such party"; return 1;; esac; }; keep_restore a'
says "a pull that never succeeds" "FAILED (exit 1): " tr_ 'sleep() { :; }; docker() { echo "rate limit"; return 1; }; pull_retry x@y'
# main_held cannot look: refused, and it names the command where bash does so in a $(...) whose status is handled
broken='main_keep_dirs() { return 5; }; main_held() { local d; d="$(main_keep_dirs)" || return 5; }; main_refuse_other x y'
clean; refused "main_held fails" "cannot tell whether this cluster holds the key" tr_ "$broken"
[ "${BASH_VERSINFO[0]}" != 3 ] || says "main_held fails: named" "FAILED (exit 5)" tr_ "$broken"
# the text: `if v="$(f)"` and the like take a status inside $(...) for an answer
bad_="$(for f in $(grep -l '^trace_failures$' ci/kind/*.sh) ci/kind/{lib,keep,gate-setting,gate-sepolia,gate-base,gate-flow-lib}.sh; do grep -HnE '^[^#]*(if|elif|while|until|!) +(! +)?[A-Za-z_]+="?\$\(' "$f"; done)"
[ -z "$bad_" ] && ok || no "a command inside \$(...) answers by its status (lib.sh trace_failures): $bad_"
fi   # trace

grep -q SECRETKEY "$t/all-output" && no "an output carries the URL's secret" || ok
grep -q "a long passphrase" "$t/all-output" && no "an output carries the passphrase" || ok
[ "$fails" = 0 ] && echo "gate-base_test $sec: $n/$n checks passed (${SECONDS} s)" || { echo "gate-base_test $sec: $fails of $n failed"; exit 1; }
