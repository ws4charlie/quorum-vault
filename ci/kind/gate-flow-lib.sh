#!/usr/bin/env bash
# The gate_onboarding console flow (V13b) as the kind lane drives it: shared by the entry ci/kind/gate-flow.sh (make kind-gate-flow) and the smoke case
# ci/kind/smoke/gate-onboarding.sh, so the two cannot drift. Source it after lib.sh, with:
#   d    a 0700 scratch dir of the caller (tokens, flow records, forwards' files; the caller removes it)
#   S    the lane's secrets dir ($WORK/secrets)
# It defines (each returns non-zero on failure and says why on stderr; nothing secret is printed):
#   gf_tools DIR                  builds qv-party-admin, kindzone, qv-seal and kindgate into DIR (GFB)
#   gf_ceremony_values            the ceremony runner's overlay of qv-signing-core (stdout)
#   gf_dkg_values                 the core's and worker's DKG settings (overlay of qv-business, stdout)
#   gf_apply_overlays             helm upgrades: qv-business with biz_values, qv-signing-core --reuse-values with sign_values' overlays; waits for the runner
#   gf_login                      console.sh (console-admin-1 and the others), the forwards of core and Keycloak, a console-admin token
#   gf_stop                       ends the forwards gf_login and the others opened
#   con, kw, v2                   the console API as console-admin, kindwd, the v2 API as the lane's ops user
#   getflow FLOW / stepst NAME / await_step FLOW NAME STATUS [TRIES] / gf_failed_why
#   gf_reconcile STATEFILE        when the core's record of the gate setting is behind the zone (gate.sh applies its setting outside the console), one gate_setting
#                                 flow that the operators approve brings it up to date; nothing when the base is confirmed or there is no setting
#   gf_bootstrap_setting KID PUBKEY   a zone with no gate setting gets its first one (audience, this Gate's key, no wallet) through a console change; nothing otherwise
#   gf_params OUTFILE SLUG KID PUBFILE CSRFILE SEALPUB FUND
#   gf_start PARAMSFILE IDEMKEY   POST /flows (gate_onboarding): sets FLOW; the same key and params give back the same flow
#   gf_dkg_sign FLOW              the two dev admin keys sign the DKG's party request offline and upload the signatures (a second upload counts once)
#   gf_approve_change KIND CHG WHO...  the approvals still missing (bob, carol, auto), read first from the console's approvals queue
#   gf_shard_approve FLOW         bob and carol (operators, passkeys) and the lane's approver approve the shard record
#   gf_setting_approve FLOW       bob and carol approve the gate setting
#   gf_fund FLOW FUND JOURNAL     mints USDC on anvil so the flow's new address holds FUND (the mints go to JOURNAL, for gf_book)
#   gf_drive FLOW FUND JOURNAL    runs the flow to its end from whatever step it is in (resumable): acts on each waiting step once, retries a failed step once,
#                                 waits; 0 when it succeeded
#   gf_collect FLOW SEALKEY DIR   from the finished flow: DIR/tls.crt (the cert step's), DIR/client_secret (the idp step's sealed secret, opened with SEALKEY), GF_WALLET, GF_ADDR, GF_CLIENT, GF_SHARD
#   gf_book JOURNAL               books the mints of JOURNAL on the flow's shard (the operator's seed: the flow does not book a funding)
#   gf_out OUT DIR TLSKEY         writes the OUT contract (gate.sh step 9's files and flow_id) from DIR (gf_collect) and the CSR's key
#   gf_network GNS                NetworkPolicies: GNS may reach core:8443, keycloak:8443, anvil:8545; Service qv-core (as gate.sh step 8)
#   gf_pay OUT GATEKEY KID GNS    a Gate-style call from a pod in GNS with OUT and Gate's key: an x402 USDC payment the zone signs; prints kindgatepay's JSON
#   gf_contract A B               compares two OUT dirs: the same file names, each file of the same format (values are not compared)
: "${d:?gate-flow-lib.sh: the caller sets d, its 0700 scratch dir, before sourcing}"
GF_PFS=() GF_PFLOGS=()
API=https://qv-core.qv.svc:8443/console/v1
CORG=tenant-kind-smoke
GF_REDIRECT=http://localhost:5173/callback
gf_fwd() { pf_start "$2" "$3" "$4"; GF_PFS+=("$PF_PID"); GF_PFLOGS+=("$PF_LOG"); printf -v "$1" %s "$PF_PORT"; }
gf_stop() { local p; for p in "${GF_PFS[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null || true; done; for p in "${GF_PFLOGS[@]:-}"; do [ -z "$p" ] || rm -f "$p"; done; GF_PFS=() GF_PFLOGS=(); return 0; }
gf_pf_end() { kill "$1" 2>/dev/null; [ -z "${2:-}" ] || rm -f "$2"; return 0; }   # PID LOG: a forward of one call

gf_tools() {
  GFB="$1"; mkdir -p "$GFB"
  ( cd mpc-party && go build -o "$GFB/qpa" ./cmd/qv-party-admin ) || { echo "gate-flow: build qv-party-admin" >&2; return 1; }
  go build -o "$GFB/kindzone" ./ci/kind/tools/kindzone && go build -o "$GFB/qv-seal" ./cmd/qv-seal && go build -o "$GFB/kindgate" ./ci/kind/tools/kindgate \
    && go build -o "$GFB/kindwd" ./ci/kind/tools/kindwd || { echo "gate-flow: build the lane's tools" >&2; return 1; }
  CGO_ENABLED=0 GOOS=linux GOARCH="$(arch)" go build -o "$GFB/kindgatepay" ./ci/kind/tools/kindgatepay || { echo "gate-flow: build kindgatepay" >&2; return 1; }
  GF_KEYS=(); local k; while read -r k; do GF_KEYS+=("$k"); done < <(go run ./ci/kind/tools/kindctl adminkey -seed "$S/admin.seed")
  [ ${#GF_KEYS[@]} = 3 ] || { echo "gate-flow: the lane's admin keys: ${#GF_KEYS[@]}, want 3 ($S/admin.seed.*)" >&2; return 1; }
}

# ---- the overlays: the ceremony runner on, the core's DKG settings
gf_pin() { kn "$1" get secret "$2" -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -hex | awk '{print $NF}'; }
gf_ceremony_values() {
  local PA PB PC k
  PA="$(gf_pin "$NS_SIGN" qv-signing-mpc-party-a-tls)"; PB="$(gf_pin "$NS_B" qv-signing-mpc-party-b-tls)"; PC="$(gf_pin "$NS_C" qv-signing-mpc-party-c-tls)"
  [ -n "$PA" ] && [ -n "$PB" ] && [ -n "$PC" ] || { echo "gate-flow: the parties' certificate pins" >&2; return 1; }
  echo "ceremony:"; echo "  enabled: true"; echo "  adminThreshold: 2"; echo "  pollSeconds: 3"; echo "  adminKeys:"; for k in "${GF_KEYS[@]}"; do echo "    - \"$k\""; done
  echo "  parties:"; echo "    - \"A=qv-party-a-caller.$NS_SIGN.svc:7001@$PA\""; echo "    - \"B=qv-party-b-caller.$NS_B.svc:7001@$PB\""; echo "    - \"C=qv-party-c-caller.$NS_C.svc:7001@$PC\""
}
gf_dkg_values() { local k; echo "dkg:"; echo "  threshold: 2"; echo "  adminKeys:"; for k in "${GF_KEYS[@]}"; do echo "    - \"$k\""; done; }
gf_apply_overlays() {
  local x f ov=()
  for f in "$WORK"/values-signing-*.yaml; do [ ! -e "$f" ] || ov+=(-f "$f"); done
  # shellcheck disable=SC2046
  hm upgrade --install qv-business deploy/helm/qv-business -n "$NS_BIZ" $(biz_values) $(trust_args "$NS_BIZ") --wait --timeout 6m > "$d/biz.log" 2>&1 || { cat "$d/biz.log" >&2; echo "gate-flow: helm upgrade qv-business" >&2; return 1; }
  # the zone's release keeps its values (the zone config gate.sh or the base set) and takes the lane's signing overlays on top
  hm upgrade qv-signing-core deploy/helm/qv-signing-core -n "$NS_SIGN" --reuse-values ${ov[@]+"${ov[@]}"} --wait --timeout 6m > "$d/signing.log" 2>&1 \
    || { cat "$d/signing.log" >&2; echo "gate-flow: helm upgrade qv-signing-core" >&2; return 1; }
  for x in core worker; do kn "$NS_BIZ" rollout status deploy/qv-business-$x --timeout=180s > /dev/null || return 1; done
  kn "$NS_SIGN" rollout status deploy/qv-signing-core-ceremony --timeout=180s > /dev/null || { echo "gate-flow: the ceremony runner did not start" >&2; return 1; }
}

# ---- the console as console-admin-1, the forwards
gf_login() {
  local i
  ISS=https://keycloak.localhost:8443/realms/quorumvault R1="$GF_REDIRECT"
  . "$QV_KIND_ROOT/ci/kind/smoke/console-lib.sh"
  kc() { curl -sS --cacert "$d/console/ca.crt" --connect-to "keycloak.localhost:8443:127.0.0.1:$P_KC" "$@"; }   # console-lib's, with this lib's dir
  # tried three times: once (V15, a lane under load) the first TLS call to Keycloak right after the business release's upgrade was refused and the next run passed
  for i in 1 2 3; do
    ci/kind/console.sh --redirects "$GF_REDIRECT" --org "$CORG" --out "$d/console" > "$d/console.log" 2>&1 || { cat "$d/console.log" >&2; echo "gate-flow: console.sh failed" >&2; return 1; }
    gf_forwards && gf_adminlogin && return 0
    echo "gate-flow: console login attempt $i failed; trying again" >&2; sleep 10
  done
  echo "gate-flow: could not log in as console-admin-1" >&2; return 1
}
gf_forwards() { # (re)start the port-forwards of core and Keycloak (a core restart ends the first)
  gf_stop; gf_fwd P_KC "$NS_BIZ" svc/keycloak 8443; gf_fwd P_CORE "$NS_BIZ" svc/qv-business-core 8443
}
gf_adminlogin() { # a fresh console-admin token
  pwfile console-admin-1 "$d/console/users.json"
  login console-admin-1 "$R1" && [ "$(exchange "$VERIFIER")" = 200 ] || return 1
  ( umask 077; jq -r '"Authorization: Bearer " + .access_token' "$d/tok.json" > "$d/auth.h" )
}
con() { curl -sS --cacert "$S/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -H @"$d/auth.h" "$@"; }
kw() { "$GFB/kindwd" -core "127.0.0.1:$P_CORE" -kc "127.0.0.1:$P_KC" -ca "$S/ca-business.crt" -secrets "$S" -rpc http://127.0.0.1:1 -btc http://127.0.0.1:1 "$@"; }
v2() { local o; o="$(kw v2 -user ops -method "$1" -path "$2" ${3:+-data "$3"} 2> "$d/v2.err")" || { cat "$d/v2.err" >&2; echo 000; return 0; }; printf '%s' "$o" | sed '1d' > "$d/v2.body"; printf '%s' "$o" | head -n1; }
getflow() { gf_adminlogin && con -o "$d/f.json" "$API/flows/$1"; }
stepst() { jq -r --arg n "$1" '.steps[] | select(.name==$n) | .status' "$d/f.json"; }
stepres() { jq -r --arg n "$1" --arg k "$2" '.steps[] | select(.name==$n) | .result[$k] // empty' "$d/f.json"; }
await_step() { # FLOW NAME STATUS [TRIES]: waits (3 s apart) until the step has the status; stops early when the flow failed
  local i; for i in $(seq 1 "${4:-60}"); do getflow "$1"; [ "$(stepst "$2")" = "$3" ] && return 0; [ "$(jq -r .status "$d/f.json")" = failed ] && return 1; sleep 3; done; return 1
}
gf_failed_why() { { kn "$NS_BIZ" logs deploy/qv-business-worker --since=30m 2>&1 | grep -E 'flow step failed|ALERT' | tail -3 | cut -c1-500; } || true; jq -c '{status, steps: [.steps[] | select(.status != "pending" and .status != "done") | {name,status,error_code,error_msg}]}' "$d/f.json"; }

# ---- the gate setting: the core's record brought up to date when the zone's setting was applied outside the console
gf_reconcile() { # STATEFILE: keeps the retry count of this lane's reconcile (the entry: in the lane's gate-flow dir)
  local i rf code st="${1:?gf_reconcile STATEFILE}" n=1 base key rc
  for i in $(seq 1 40); do
    code="$(con -o "$d/draft.json" -w '%{http_code}' "$API/gate-settings/draft")"
    [ "$code" = 200 ] && { jq -e '.version == 0 or .base_confirmed == true' "$d/draft.json" > /dev/null && return 0; jq -e '.consistent == true' "$d/draft.json" > /dev/null && break; }
    sleep 3; gf_adminlogin
  done
  jq -e '.consistent == true' "$d/draft.json" > /dev/null 2>&1 || { echo "gate-flow: the zone's checkers do not agree on the setting in force: $(head -c 300 "$d/draft.json")" >&2; return 1; }
  echo "gate-flow: the core's record of the gate setting is behind the zone (applied outside the console): one gate_setting flow brings it up to date" >&2
  # a change must differ from the setting in force: every wallet's per_payment one unit up
  jq -c '{kind:"gate_setting", params: {setting: (.setting | .wallets |= map(.limits |= with_entries(.value.per_payment = ((.value.per_payment | tonumber) + 1 | tostring))))}}' "$d/draft.json" > "$d/recon.json"
  # The key is the lane's and the zone version's only (any caller, any kid: one reconcile per version). A run stopped after the POST gets its flow back (200)
  # and finishes it. STATEFILE holds three lines: the base key, the retry count N (key suffix -rN from 2 on) and the flow posted under that key. The key moves on
  # only when the flow under the current key is failed or cancelled, never while it is live (two live gate_setting changes at one version): see gf_recon_next.
  base="kind-recon-$QV_KIND_NAME-v$(jq -r .version "$d/draft.json")"
  if [ -s "$st" ] && [ "$(head -1 "$st")" = "$base" ]; then n="$(sed -n 2p "$st")"; [[ "$n" =~ ^[0-9]+$ ]] || n=1; fi
  for _ in 1 2 3; do
    key="$base"; [ "$n" -le 1 ] || key="$base-r$n"
    code="$(con -o "$d/rf.json" -w '%{http_code}' -H "Idempotency-Key: $key" -H 'Content-Type: application/json' -d @"$d/recon.json" "$API/flows")"
    if [ "$code" = 409 ]; then   # the key holds a flow with another setting (the draft moved): what that flow is decides
      rf="$(gf_recon_next "$st" "$base" "$n" "$key")" || return 1
      if [ "$rf" = next ]; then n=$((n + 1)); continue; fi
      echo "gate-flow: reconcile key $key holds the live flow $rf: resuming it" >&2
    else
      { [ "$code" = 201 ] || [ "$code" = 200 ]; } || { echo "gate-flow: the reconciling gate_setting flow: $code $(head -c 400 "$d/rf.json")" >&2; return 1; }
      rf="$(jq -r .id "$d/rf.json")"
      printf '%s\n%s\n%s\n' "$base" "$n" "$rf" > "$st"
    fi
    # test hook (V15 fix2): stop as a Ctrl-C would, right after the reconcile's POST
    [ "${QV_KIND_GATE_FLOW_STOP_AFTER:-}" != recon-post ] || { echo "gate-flow: stopping after the reconcile's POST, flow $rf (QV_KIND_GATE_FLOW_STOP_AFTER=recon-post)" >&2; exit 3; }
    rc=0; gf_settle_setting_flow "$rf" || rc=$?
    [ "$rc" = 2 ] || return "$rc"
    # the flow under this key is failed or cancelled (gf_settle_setting_flow read it): the next key
    n=$((n + 1)); printf '%s\n%s\n' "$base" "$n" > "$st"
    echo "gate-flow: the reconciling flow $rf ($key) is $(jq -r .status "$d/rf.json"): retrying with a new flow ($base-r$n)" >&2
  done
  echo "gate-flow: the reconcile failed 3 times in this run" >&2; return 1
}

# gf_recon_next STATEFILE BASE N KEY: KEY (409) holds a flow with another body. Prints the flow's id when it is live (running, waiting: resume it), "next"
# (and records N+1) when it is failed or cancelled; refuses (1) otherwise. The flow is the one STATEFILE records for KEY; with none recorded (a run stopped
# between the POST and the record), the key moves on only when no gate_setting flow is live at all, else the live ones are named and the run stops.
gf_recon_next() {
  local st="$1" base="$2" n="$3" key="$4" prev="" s live
  [ "$(sed -n 1p "$st" 2>/dev/null)" = "$base" ] && [ "$(sed -n 2p "$st")" = "$n" ] && prev="$(sed -n 3p "$st")"
  if [ -n "$prev" ]; then
    gf_adminlogin
    [ "$(con -o "$d/prev.json" -w '%{http_code}' "$API/flows/$prev")" = 200 ] || { echo "gate-flow: reconcile key $key: its flow $prev cannot be read: $(head -c 300 "$d/prev.json")" >&2; return 1; }
    s="$(jq -r .status "$d/prev.json")"
    case "$s" in
      running|waiting) echo "$prev"; return 0 ;;
      failed|cancelled) printf '%s\n%s\n' "$base" "$((n + 1))" > "$st"; echo "gate-flow: reconcile key $key holds flow $prev, $s: retrying as $base-r$((n + 1))" >&2; echo next; return 0 ;;
      *) echo "gate-flow: reconcile key $key holds flow $prev ($s), with another setting than the zone's now: the record and the zone disagree again; look at the console's gate_setting changes, then remove $st to start over" >&2; return 1 ;;
    esac
  fi
  gf_adminlogin
  live="$(for s in running waiting; do con "$API/flows?kind=gate_setting&status=$s" | jq -r '.flows[].id'; done)"
  if [ -n "$live" ]; then
    echo "gate-flow: reconcile key $key was used with another setting, no flow is recorded for it, and gate_setting flows are live: $(echo "$live" | paste -sd " " -); finish or cancel them in the console, then run again" >&2; return 1
  fi
  printf '%s\n%s\n' "$base" "$((n + 1))" > "$st"; echo "gate-flow: reconcile key $key was used with another setting and no gate_setting flow is live: retrying as $base-r$((n + 1))" >&2; echo next
}

# ---- the zone's first gate setting: the onboarding flow's setting is the setting in force plus its Gate's key and wallet, and its audience, skew and TTL come from
# that setting only; a zone with no setting yet (no gate.sh, no earlier flow) gets one first, through the console as every later one: the audience (the core's gate
# section's) and the Gate's own key, no wallet (a setting needs one key at least). bob and carol approve it. Nothing when a setting is in force.
gf_bootstrap_setting() { # KID GATE_PUBKEY_STRING
  local i code aud rf s
  for i in $(seq 1 40); do code="$(con -o "$d/draft.json" -w '%{http_code}' "$API/gate-settings/draft")"; [ "$code" = 200 ] && break; sleep 3; gf_adminlogin; done
  [ "$code" = 200 ] || { echo "gate-flow: GET gate-settings/draft: $code $(head -c 300 "$d/draft.json")" >&2; return 1; }
  jq -e '.version == 0' "$d/draft.json" > /dev/null || return 0
  aud="$(kn "$NS_BIZ" get secret qv-custody-config -o jsonpath='{.data.config\.json}' | base64 -d | jq -r '.gate.audience // empty')"
  [ -n "$aud" ] || { echo "gate-flow: the core's config has no gate audience" >&2; return 1; }
  echo "gate-flow: the zone has no gate setting yet: the first one (audience $aud, key $1, no wallet) through a console gate_setting change" >&2
  jq -nc --arg a "$aud" --arg kid "$1" --arg pk "$2" '{kind:"gate_setting", params:{setting:{audience:$a, skew_seconds:30, max_ttl_seconds:600, keys:[{kid:$kid, public_key:$pk}], wallets:[]}}}' > "$d/boot.json"
  code="$(con -o "$d/bf.json" -w '%{http_code}' -H "Idempotency-Key: kind-gate-first-setting-$1" -H 'Content-Type: application/json' -d @"$d/boot.json" "$API/flows")"
  { [ "$code" = 201 ] || [ "$code" = 200 ]; } || { echo "gate-flow: the first gate_setting flow: $code $(head -c 400 "$d/bf.json")" >&2; return 1; }
  rf="$(jq -r .id "$d/bf.json")"
  gf_settle_setting_flow "$rf" && return 0
  echo "gate-flow: the first gate_setting flow $rf did not succeed ($(jq -r .status "$d/rf.json")): cancel it if it runs, then run again with another KID" >&2; return 1
}
gf_settle_setting_flow() { # FLOW of kind gate_setting: bob and carol approve its change; waits until it succeeded. 2: the flow is failed or cancelled
  local rf="$1" rchg="" i s
  for i in $(seq 1 40); do
    gf_adminlogin; con -o "$d/rf.json" "$API/flows/$rf"; s="$(jq -r .status "$d/rf.json")"
    case "$s" in failed|cancelled) return 2 ;; esac
    rchg="$(jq -r '.steps[0].result.change_id // empty' "$d/rf.json")"; [ -n "$rchg" ] && break; sleep 3
  done
  [ -n "$rchg" ] || { echo "gate-flow: gate_setting flow $rf made no change: $(jq -c '[.status, [.steps[] | {name,status,error_code,error_msg}]]' "$d/rf.json")" >&2; return 1; }
  gf_approve_change gate_setting "$rchg" bob carol || return 1
  for i in $(seq 1 60); do gf_adminlogin; con -o "$d/rf.json" "$API/flows/$rf"; s="$(jq -r .status "$d/rf.json")"; [ "$s" = succeeded ] && return 0; case "$s" in failed|cancelled) return 2 ;; esac; sleep 3; done
  echo "gate-flow: gate_setting flow $rf is $(jq -r .status "$d/rf.json")" >&2; return 1
}
# gf_approve_change KIND CHANGE WHO...: each of WHO (bob, carol: passkeys in the console; auto: the lane's approver) approves the change unless it already did or the
# change is no longer pending. The change's approvals are read first (GET /console/v1/approvals/KIND/ID): the core takes a repeat of bob's or carol's approval (2xx), but
# the lane's approver writes the row itself and refuses a change that is not pending, so a rerun after a stop between two approvals asks only those still missing.
gf_approve_change() {
  local kind="$1" chg="$2" who st n=0; shift 2
  for who in "$@"; do
    gf_adminlogin
    if [ "$(con -o "$d/appr.json" -w '%{http_code}' "$API/approvals/$kind/$chg")" = 200 ]; then
      st="$(jq -r .status "$d/appr.json")"
      if jq -e --arg w "$who" 'any(.approvals[]; .approver == $w)' "$d/appr.json" > /dev/null; then echo "gate-flow: $who already approved $kind $chg" >&2; continue; fi
      [ "$st" = pending ] || { echo "gate-flow: $kind $chg is $st: $who does not approve" >&2; continue; }
    fi
    case "$who" in
      auto) gf_db approve -change "$chg" -seed "$S/auto-approver.seed" -actor auto >&2 || { echo "gate-flow: the approver's approval of $kind $chg" >&2; return 1; } ;;
      *) kw approve-change -id "$chg" -user "$who" -passkey "$S/op-$who.passkey" >&2 || { echo "gate-flow: $who's approval of $kind $chg" >&2; return 1; } ;;
    esac
    n=$((n + 1))
    # test hook (V15 fix2): stop as a Ctrl-C would, after the first approval this call gave
    [ "${QV_KIND_GATE_FLOW_STOP_AFTER:-}" != one-approval ] || [ "$n" != 1 ] || { echo "gate-flow: stopping after $who's approval of $kind $chg (QV_KIND_GATE_FLOW_STOP_AFTER=one-approval)" >&2; exit 3; }
  done
  return 0
}

# ---- the flow's params and start
gf_params() { # OUTFILE SLUG KID PUBFILE CSRFILE SEALPUB FUND (atomic USDC; 0: no await_funding)
  local chain
  chain="$(kn "$NS_BIZ" get secret qv-custody-config -o jsonpath='{.data.config\.json}' | base64 -d | jq -r '.chain.name // empty')"
  [ -n "$chain" ] || { echo "gate-flow: no chain name in the core's custody config" >&2; return 1; }
  jq -nc --arg s "$2" --arg c "$chain" --arg kid "$3" --rawfile gp "$4" --rawfile csr "$5" --arg seal "$6" --arg fund "$7" \
    '{slug:$s, chain:$c, gate_kid:$kid, gate_public_key:($gp|rtrimstr("\n")), name:($s), delivery:{mode:"sealed", sealed_public_key:$seal},
      limits:{USDC:{per_payment:"50000", per_hour:"500000", per_day:"1000000"}}, csr_pem:$csr, dkg:{scheme:"ecdsa-2of3"}}
     + (if $fund == "0" then {} else {await_funding:{asset:"USDC", min:$fund}} end)' > "$1"
}
gf_start() { # PARAMSFILE IDEMKEY
  local code
  jq -c '{kind:"gate_onboarding", params: .}' "$1" > "$d/start.json"
  code="$(con -o "$d/flow.json" -w '%{http_code}' -H "Idempotency-Key: $2" -H 'Content-Type: application/json' -d @"$d/start.json" "$API/flows")"
  { [ "$code" = 201 ] || [ "$code" = 200 ]; } || { echo "gate-flow: POST /flows: $code $(head -c 600 "$d/flow.json")" >&2; return 1; }
  FLOW="$(jq -r .id "$d/flow.json")"
}

# ---- the waiting steps' actions
gf_dkg_sign() { # FLOW: uses $d/f.json (getflow first)
  local chg c i rc=0
  chg="$(stepres dkg_propose change_id)"; [ -n "$chg" ] || { echo "gate-flow: dkg_propose has no change" >&2; return 1; }
  c="$(v2 GET "/v2/changes/$chg/party-request")"; [ "$c" = 200 ] || { echo "gate-flow: party-request: $c $(head -c 300 "$d/v2.body")" >&2; return 1; }
  cp "$d/v2.body" "$d/request.json"
  for i in 0 1; do
    "$GFB/qpa" sign -key "$S/admin.seed.$i" -in "$d/request.json" -out "$d/signed-$i.json" 2> /dev/null || { echo "gate-flow: admin $i could not sign" >&2; rc=1; continue; }
    jq -nc --arg p "$(jq -r '.signatures[0].public_key' "$d/signed-$i.json")" --arg s "$(jq -r '.signatures[0].signature' "$d/signed-$i.json")" '{admin_pubkey:$p, signature:$s}' > "$d/up.json"
    c="$(v2 POST "/v2/changes/$chg/party-signatures" "$d/up.json")"; { [ "$c" = 200 ] || [ "$c" = 201 ]; } || { echo "gate-flow: admin $i's signature: $c $(head -c 200 "$d/v2.body")" >&2; rc=1; }
  done
  return $rc
}
gf_core_certs() { # the core's client certificate for the business database, into $d/core
  local g
  [ -s "$d/core/tls.key" ] && return 0
  mkdir -p "$d/core"; for g in tls.crt tls.key ca.crt; do kn "$NS_BIZ" get secret qv-core-tls -o jsonpath="{.data.${g//./\\.}}" | base64 -d > "$d/core/$g"; done; chmod 600 "$d/core/tls.key"
}
gf_db() { # SUBCOMMAND ARGS...: kindzone against the business database as qv_core (the approver's approval is stored as the core's role, as in shard-record.sh)
  local sub="$1" pid port rc=0; shift
  gf_core_certs
  pf_start "$NS_BIZ" svc/qv-business-db-rw 5432 || return 1; pid="$PF_PID"; port="$PF_PORT"; local plog="$PF_LOG"
  "$GFB/kindzone" "$sub" "$@" -dsn "postgres://qv_core@127.0.0.1:$port/quorumvault?sslmode=verify-ca&sslrootcert=$d/core/ca.crt&sslcert=$d/core/tls.crt&sslkey=$d/core/tls.key" || rc=$?
  gf_pf_end "$pid" "$plog"; return $rc
}
gf_shard_approve() {
  local chg
  chg="$(stepres shard_propose change_id)"; [ -n "$chg" ] || { echo "gate-flow: shard_propose has no change" >&2; return 1; }
  gf_approve_change shard_activation "$chg" bob carol auto
}
gf_setting_approve() {
  local chg
  # the live change: after a re-proposal (OB2) setting_propose still names the first, cancelled one; setting_await_approval's note (waiting) or result (done) names the latest
  chg="$(stepres setting_await_approval change_id)"
  if [ -z "$chg" ]; then
    # a note without a change (waiting_for the zone's setting) means the first change is cancelled and the re-proposal is not made yet: approving setting_propose's change would be the dead one
    [ -z "$(stepres setting_await_approval reason)" ] || { echo "gate-flow: the zone's gate setting is not settled yet ($(stepres setting_await_approval reason)): no live change to approve" >&2; return 1; }
    chg="$(stepres setting_propose change_id)"
  fi
  [ -n "$chg" ] || { echo "gate-flow: setting_propose has no change" >&2; return 1; }
  gf_approve_change gate_setting "$chg" bob carol
}
gf_fund() { # FLOW FUND JOURNAL
  local addr p
  addr="$(stepres verify_key address)"; [ -n "$addr" ] || { echo "gate-flow: verify_key has no address" >&2; return 1; }
  [ "$2" != 0 ] || return 0
  pf_start "$NS_BIZ" svc/anvil 8545 || return 1; p="$PF_PID"; local plog="$PF_LOG"
  "$GFB/kindgate" usdc -rpc "http://127.0.0.1:$PF_PORT" -chain-id "$QV_KIND_CHAIN_ID" -state "$WORK/gate/usdc.json" -to "$addr" -fund "$2" -pending "$3" > "$d/usdc.addr" \
    || { gf_pf_end "$p" "$plog"; echo "gate-flow: kindgate usdc (funding $addr)" >&2; return 1; }
  gf_pf_end "$p" "$plog"; return 0
}

# gf_drive FLOW FUND JOURNAL: the flow to its end, from any step (a run that died resumes here). Each waiting step's action runs once per call; an action that
# fails because it was already done (an approval given before the crash) is fine: the flow moves on or the wait below runs out and says where it stopped.
gf_drive() {
  local flow="$1" i s did=" " n fs retried=" "
  for i in $(seq 1 600); do
    getflow "$flow" || { sleep 3; gf_forwards; continue; }
    s="$(jq -r '.status // empty' "$d/f.json")"
    case "$s" in
      succeeded) return 0 ;;
      failed)
        # a resumed run retries the failed step once (POST .../retry: every step is idempotent by the flow's id); a second failure ends the run
        fs="$(jq -r '[.steps[] | select(.status=="failed") | .name][0] // empty' "$d/f.json")"
        case "$retried" in *" $fs "*) fs="" ;; esac
        if [ -n "$fs" ]; then
          echo "gate-flow: step $fs failed ($(jq -r --arg n "$fs" '.steps[] | select(.name==$n) | .error_code + ": " + .error_msg' "$d/f.json")): retrying it once" >&2
          retried="$retried$fs "
          con -o "$d/retry.json" -X POST "$API/flows/$flow/steps/$fs/retry" > /dev/null; sleep 3; continue
        fi
        echo "gate-flow: flow $flow is failed: $(gf_failed_why)" >&2; return 1 ;;
      cancelled) echo "gate-flow: flow $flow is cancelled" >&2; return 1 ;;
    esac
    for n in dkg_await_approval shard_await_approval setting_await_approval await_funding; do
      case "$did" in *" $n "*) continue ;; esac
      case "$(stepst "$n")" in waiting|running) ;; *) continue ;; esac
      echo "gate-flow: step $n" >&2
      case "$n" in
        dkg_await_approval) gf_dkg_sign "$flow" || true ;;
        shard_await_approval) gf_shard_approve "$flow" || true ;;
        setting_await_approval) gf_setting_approve "$flow" || continue ;; # not settled yet: look again on the next round (not marked done)
        await_funding) gf_fund "$flow" "$2" "$3" || true ;;
      esac
      did="$did$n "
    done
    sleep 3
  done
  echo "gate-flow: flow $flow did not finish in 30 min: $(gf_failed_why)" >&2; return 1
}

# ---- the result
gf_collect() { # FLOW SEALKEY DIR: needs the succeeded flow in $d/f.json
  local blob
  jq -e '.status == "succeeded"' "$d/f.json" > /dev/null || { echo "gate-flow: the flow has not succeeded" >&2; return 1; }
  GF_WALLET="$(jq -r '.steps[-1].result.wallet_id // empty' "$d/f.json")"; GF_ADDR="$(jq -r '.steps[-1].result.address // empty' "$d/f.json")"
  GF_CLIENT="$(stepres idp client_id)"; GF_SHARD="$(stepres shard_propose index)"
  [ -n "$GF_WALLET" ] && [ -n "$GF_ADDR" ] && [ -n "$GF_CLIENT" ] && [ -n "$GF_SHARD" ] || { echo "gate-flow: the finished flow lacks wallet, address, client or shard" >&2; return 1; }
  mkdir -p "$3"; chmod 700 "$3"
  stepres cert cert_pem > "$3/tls.crt"; grep -q 'BEGIN CERTIFICATE' "$3/tls.crt" || { echo "gate-flow: the cert step has no certificate" >&2; return 1; }
  blob="$(jq -r '.steps[] | select(.name=="idp") | .result.delivery.sealed // empty' "$d/f.json")"
  [ -n "$blob" ] || { echo "gate-flow: the idp step delivered no sealed secret" >&2; return 1; }
  printf '%s\n' "$blob" > "$d/blob"
  ( umask 077; "$GFB/qv-seal" open -key "$2" -in "$d/blob" -out "$d/client_secret.nl" 2> "$d/open.err" && { tr -d '\n' < "$d/client_secret.nl"; echo; } > "$3/client_secret" ) \
    || { echo "gate-flow: qv-seal could not open the client secret" >&2; rm -f "$d/client_secret.nl"; return 1; }
  rm -f "$d/client_secret.nl"
}
gf_book() { # JOURNAL: needs GF_SHARD
  local pa pd rc=0
  kn "$NS_BIZ" get secret qv-custody-config -o jsonpath='{.data.config\.json}' | base64 -d > "$d/custody.json"
  gf_core_certs
  pf_start "$NS_BIZ" svc/anvil 8545 || return 1; pa="$PF_PID"; local P_A="$PF_PORT" la="$PF_LOG"
  pf_start "$NS_BIZ" svc/qv-business-db-rw 5432 || { gf_pf_end "$pa" "$la"; return 1; }; pd="$PF_PID"; local ld="$PF_LOG"
  "$GFB/kindgate" book -cfg "$d/custody.json" -org "$CORG" -shard "$GF_SHARD" -rpc "http://127.0.0.1:$P_A" -pending "$1" \
    -dsn "postgres://qv_core@127.0.0.1:$PF_PORT/quorumvault?sslmode=verify-ca&sslrootcert=$d/core/ca.crt&sslcert=$d/core/tls.crt&sslkey=$d/core/tls.key" >&2 || rc=1
  gf_pf_end "$pa" "$la"; gf_pf_end "$pd" "$ld"
  [ $rc = 0 ] || echo "gate-flow: booking the funding" >&2
  return $rc
}
gf_out() { # OUT DIR TLSKEY: the contract of gate.sh step 9 (one file per value) and flow_id; needs GF_WALLET, GF_ADDR, GF_CLIENT, FLOW
  local out="$1" aud usdc
  aud="$(kn "$NS_BIZ" get secret qv-custody-config -o jsonpath='{.data.config\.json}' | base64 -d | jq -r '.gate.audience // empty')"
  usdc="$(jq -r '.address // empty' "$WORK/gate/usdc.json" 2>/dev/null)"
  [ -n "$aud" ] && [ -n "$usdc" ] || { echo "gate-flow: no gate audience in the core's config or no USDC in $WORK/gate/usdc.json" >&2; return 1; }
  [ -d "$out" ] || { mkdir -p "$out"; chmod 700 "$out"; }
  # flow_id FIRST: an OUT a stopped run left half-written says whose it is, so the next run (same kid) takes it up
  printf '%s\n' "$FLOW" > "$out/flow_id"
  # test hook (V15 fix2): stop as a Ctrl-C would, in the middle of OUT
  [ "${QV_KIND_GATE_FLOW_STOP_AFTER:-}" != out ] || { cp "$2/tls.crt" "$out/tls.crt"; echo "gate-flow: stopping while OUT is written (QV_KIND_GATE_FLOW_STOP_AFTER=out)" >&2; exit 3; }
  cp "$2/tls.crt" "$out/tls.crt"; ( umask 077; cp "$3" "$out/tls.key"; cp "$2/client_secret" "$out/client_secret" ); chmod 600 "$out/tls.key" "$out/client_secret"
  cp "$S/ca-business.crt" "$out/ca.crt"; cp "$S/ca-business.crt" "$out/token_ca.crt"
  w() { printf '%s\n' "$2" > "$out/$1"; }
  w vault_url "https://qv-core.$NS_BIZ.svc:8443"
  w token_url "https://keycloak.$NS_BIZ.svc:8443/realms/quorumvault/protocol/openid-connect/token"
  w client_id "$GF_CLIENT"
  w audience "$aud"
  w wallet_id "$GF_WALLET"
  w wallet_address "$GF_ADDR"
  w chain_id "$QV_KIND_CHAIN_ID"
  w rpc_url "http://anvil.$NS_BIZ.svc:8545"
  w usdc_address "$usdc"
}

# ---- the Gate namespace's network (gate.sh step 8, anvil mode): the same objects, so gate.sh and this entry agree on them
gf_network() {
  local gns="$1" core_sel
  k create namespace "$gns" --dry-run=client -o yaml | k apply -f - > /dev/null
  core_sel='{"app.kubernetes.io/name":"qv","app.kubernetes.io/instance":"qv-business","app.kubernetes.io/component":"core"}'
  np() { jq -n --arg n "qv-gate-$gns-$1" --arg ns "$NS_BIZ" --arg g "$gns" --argjson sel "$2" --argjson p "$3" \
    '{apiVersion:"networking.k8s.io/v1",kind:"NetworkPolicy",metadata:{name:$n,namespace:$ns,labels:{"quorumvault.io/gate-onboarding":$g}},
      spec:{podSelector:{matchLabels:$sel},policyTypes:["Ingress"],ingress:[{from:[{namespaceSelector:{matchLabels:{"kubernetes.io/metadata.name":$g}}}],ports:[{port:$p,protocol:"TCP"}]}]}}'; }
  { np core "$core_sel" 8443; np keycloak '{"app":"keycloak"}' 8443; np anvil '{"app":"chain-stub","chain":"anvil"}' 8545
    jq -n --arg ns "$NS_BIZ" --argjson sel "$core_sel" '{apiVersion:"v1",kind:"Service",metadata:{name:"qv-core",namespace:$ns},
      spec:{type:"ClusterIP",selector:$sel,ports:[{name:"https",port:8443,targetPort:"https",protocol:"TCP"}]}}'
  } | jq -s '{apiVersion:"v1",kind:"List",items:.}' | k apply -f - > /dev/null
}

# ---- a Gate-style call: a pod in GNS with only OUT and Gate's key mounted pays 0.01 USDC by x402 (kindgatepay)
gf_pay() { # OUT GATEKEY KID GNS
  local out="$1" key="$2" kid="$3" gns="$4" pod=kind-gate-flow-pay img=nginx:1.27-alpine res
  kn "$gns" delete pod "$pod" --ignore-not-found --wait=true --timeout=120s > /dev/null
  kn "$gns" delete secret kind-gate-flow-out kind-gate-flow-key --ignore-not-found > /dev/null
  kn "$gns" create secret generic kind-gate-flow-out --from-file="$out" > /dev/null || return 1
  kn "$gns" create secret generic kind-gate-flow-key --from-file=gate.key="$key" > /dev/null || return 1
  jq -n --arg ns "$gns" --arg n "$pod" --arg img "$img" '{apiVersion:"v1",kind:"Pod",metadata:{name:$n,namespace:$ns,labels:{app:"kind-gate-smoke"}},
    spec:{restartPolicy:"Never",automountServiceAccountToken:false,containers:[{name:"gate",image:$img,imagePullPolicy:"IfNotPresent",command:["sleep","600"],
      volumeMounts:[{name:"out",mountPath:"/out",readOnly:true},{name:"key",mountPath:"/gate",readOnly:true}]}],
    volumes:[{name:"out",secret:{secretName:"kind-gate-flow-out",defaultMode:256}},{name:"key",secret:{secretName:"kind-gate-flow-key",defaultMode:256}}]}}' | k apply -f - > /dev/null
  kn "$gns" wait --for=condition=Ready "pod/$pod" --timeout=90s > /dev/null || { echo "gate-flow: the Gate pod did not start" >&2; return 1; }
  kn "$gns" cp "$GFB/kindgatepay" "$pod:/tmp/kindgatepay" > /dev/null && kn "$gns" exec "$pod" -- chmod 755 /tmp/kindgatepay || { echo "gate-flow: copy kindgatepay into the pod" >&2; return 1; }
  res="$(kn "$gns" exec "$pod" -- /tmp/kindgatepay -out /out -key /gate/gate.key -kid "$kid" -amount 10000)" || { echo "$res"; return 1; }
  echo "$res"
}
gf_pay_cleanup() { kn "$1" delete pod kind-gate-flow-pay --wait=false > /dev/null 2>&1; kn "$1" delete secret kind-gate-flow-out kind-gate-flow-key > /dev/null 2>&1; return 0; }

# ---- the OUT contract: the same names, each file of the same format
gf_format() { # FILE: one word for its format
  local f="$1" v mode
  mode="$(file_mode "$f")"
  if grep -q 'BEGIN CERTIFICATE' "$f"; then echo "pem-cert"
  elif grep -q 'PRIVATE KEY' "$f"; then echo "pem-key/$mode"
  else
    v="$(cat "$f")"
    case "$v" in
      https://*|http://*) echo "url:${v%%://*}" ;;
      *) if [[ "$v" =~ ^0x[0-9a-fA-F]{40}$ ]]; then echo address
         elif [[ "$v" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; then echo uuid
         elif [[ "$v" =~ ^[0-9]+$ ]]; then echo integer
         elif [[ "$v" =~ ^[A-Za-z0-9._-]+$ ]]; then echo "token/$mode"
         else echo other; fi ;;
    esac
  fi
}
gf_contract() { # A B: 0 when both dirs have the same file names (flow_id only in B) and each file the same format
  local a="$1" b="$2" rc=0 f fa fb
  diff <(find "$a" -mindepth 1 -maxdepth 1 -exec basename {} \; | sort) <(find "$b" -mindepth 1 -maxdepth 1 ! -name flow_id -exec basename {} \; | sort) > "$d/names.diff" || { echo "gate-flow: OUT file names differ: $(tr '\n' ' ' < "$d/names.diff")" >&2; rc=1; }
  [ -s "$b/flow_id" ] || { echo "gate-flow: no flow_id in $b" >&2; rc=1; }
  for f in $(cd "$a" && ls); do
    [ -e "$b/$f" ] || continue
    fa="$(gf_format "$a/$f")"; fb="$(gf_format "$b/$f")"
    [ "$fa" = "$fb" ] || { echo "gate-flow: OUT file $f: $fa (gate.sh) vs $fb (flow)" >&2; rc=1; }
  done
  return $rc
}
