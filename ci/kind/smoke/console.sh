#!/usr/bin/env bash
# Case: the console login (ci/kind/console.sh, README "Console login"). By HTTP only, no browser:
#   1. console.sh sets up the client, roles and users; the output files have their modes (dir 0700, users.json 0600)
#   2. a real authorization code flow with PKCE (S256) for console-admin-1: the login form, the credentials, the redirect with `code`, the exchange with
#      `code_verifier`; the access and the ID token carry roles ["console-admin"], org, aud allowra-console and qv-console, and not the core's audience qv-core
#   2b. V6: console-admin proposes a noop change, sees it in GET /console/v1/approvals, a foreign return URL is a 400, a console token is refused on /v2/changes, and there is no approve route
#   3. refused: the exchange without code_verifier, an authorization request without code_challenge, a redirect not in REDIRECTS (another host, and a
#      longer path of a listed one), a password grant, a wrong password; the core refuses the console's access token on /v2 (401, as no token), and takes it on /console/v1/health (200; 401 without a token)
#   4. a second run changes nothing (same users.json, "no change"); new REDIRECTS update only the client; a missing users.json resets the passwords and
#      the new one logs in
#   5. drift is repaired: an org attribute an admin loosened is admin-only again, a stray direct_grant flow override is removed; then no change
#   6. no password in any run's output, in the argv of any command console.sh ran (PATH shims log every argv of curl, jq, kubectl, openssl and the
#      text tools), or in any ConfigMap
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"; set +e
cd "$QV_KIND_ROOT"
rc=0; bad() { echo "FAIL: $*"; rc=1; }
S="$WORK/secrets"; d="$WORK/console-smoke"; rm -rf "$d"; mkdir -p "$d/shim" "$d/old"; chmod 700 "$d"
PFS=()
trap 'for p in "${PFS[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null; done; rm -rf "$d"' EXIT
ORG=tenant-kind-smoke R1=http://localhost:5173/callback R2=https://console.kind.test/auth/cb OUT="$d/out"
ISS=https://keycloak.localhost:8443/realms/quorumvault

# every external command console.sh runs goes through a shim that logs its argv (NUL-separated) and then runs the real one
for c in curl jq kubectl openssl tr head cat cmp mv cp mkdir mktemp chmod rm sed grep awk base64 sort; do
  real="$(command -v "$c")" || continue
  printf '#!/bin/sh\nprintf "%%s\\0" "$0" "$@" >> "%s/argv.log"\nexec "%s" "$@"\n' "$d" "$real" > "$d/shim/$c"; chmod 755 "$d/shim/$c"
done
N=0
run_console() { # REDIRECTS: runs console.sh through the shims, its whole output into $d/run<N>.out
  N=$((N + 1)); PATH="$d/shim:$PATH" ci/kind/console.sh --redirects "$1" --org "$ORG" --out "$OUT" > "$d/run$N.out" 2>&1; local r=$?
  sed 's/^/  | /' "$d/run$N.out"; return $r
}

echo "-- set up"
run_console "$R1,$R2" || { bad "console.sh failed"; exit 1; }
for f in issuer client_id ca.crt users.json; do [ -s "$OUT/$f" ] || bad "output file $f is missing or empty"; done
[ "$(file_mode "$OUT")" = 700 ] || bad "OUT is mode $(file_mode "$OUT"), want 700"
[ "$(file_mode "$OUT/users.json")" = 600 ] || bad "users.json is mode $(file_mode "$OUT/users.json"), want 600"
[ "$(cat "$OUT/issuer")" = "$ISS" ] || bad "issuer is $(cat "$OUT/issuer"), want $ISS"
[ "$(cat "$OUT/client_id")" = allowra-console ] || bad "client_id is $(cat "$OUT/client_id")"
jq -e '[.[] | [.username, .role]] == [["console-admin-1","console-admin"],["console-operator-1","console-operator"],["console-approver-1","console-approver"],["console-viewer-1","console-viewer"]]
  and all(.[]; (.password | length) >= 24 and (.password | test("^[A-Za-z0-9]+$")))' "$OUT/users.json" > /dev/null || bad "users.json is not the four users with 24+ character passwords"
cp "$OUT/users.json" "$d/old/users-1.json"

pf_start "$NS_BIZ" svc/keycloak 8443; PFS+=("$PF_PID"); P_KC="$PF_PORT"
pf_start "$NS_BIZ" svc/qv-business-core 8443; PFS+=("$PF_PID"); P_CORE="$PF_PORT"
. "$(dirname "${BASH_SOURCE[0]}")/console-lib.sh"
echo "-- code flow with PKCE (console-admin-1)"
pwfile console-admin-1
if login console-admin-1 "$R1"; then
  st="$(exchange "$VERIFIER")"
  if [ "$st" = 200 ]; then
    jq -r .access_token "$d/tok.json" | claims > "$d/at.json"; jq -r .id_token "$d/tok.json" | claims > "$d/it.json"
    for t in at it; do
      jq -e --arg org "$ORG" --arg iss "$ISS" '.iss == $iss and .roles == ["console-admin"] and .org == $org and ((.aud | if type=="string" then [.] else . end) | index("allowra-console") != null and index("qv-core") == null)' \
        "$d/$t.json" > /dev/null || bad "$t token claims: $(jq -c '{iss,aud,azp,roles,org}' "$d/$t.json")"
    done
    # qv-console is in the access token and not in the ID token (an ID token is not a bearer for Vault's console API)
    jq -e '(.aud | if type=="string" then [.] else . end) | index("qv-console") != null' "$d/at.json" > /dev/null || bad "the access token has no qv-console audience: $(jq -c .aud "$d/at.json")"
    jq -e '(.aud | if type=="string" then [.] else . end) | index("qv-console") == null' "$d/it.json" > /dev/null || bad "the ID token carries qv-console: $(jq -c .aud "$d/it.json")"
    echo "access token: $(jq -c '{iss,aud,azp,typ,roles,org,preferred_username}' "$d/at.json")"
    echo "id token:     $(jq -c '{iss,aud,azp,typ,roles,org,preferred_username}' "$d/it.json")"
    jq -r '"Authorization: Bearer " + .access_token' "$d/tok.json" > "$d/auth.h"
    # the core's 401 body says why: the console token's audience is not qv-core (internal/auth verify.go "wrong audience")
    core() { curl -sS --cacert "$S/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -o "$d/core.body" -w '%{http_code}' "$@" https://qv-core.qv.svc:8443/v2/reconcile; }
    a="$(core -H @"$d/auth.h")"; ab="$(tr -d '\n' < "$d/core.body")"; n="$(core)"; nb="$(tr -d '\n' < "$d/core.body")"
    [ "$a" = 401 ] && grep -q 'wrong audience' <<< "$ab" && [ "$n" = 401 ] && echo "core: console token $a $ab; no token $n $nb" \
      || bad "the core did not refuse the console token for its audience: $a $ab (no token: $n $nb)"
    # and Vault's console API takes it: /console/v1/health answers 200 (audience qv-console, org = the core's console.org, role console-admin), not without a token
    con() { curl -sS --cacert "$S/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -o "$d/con.body" -w '%{http_code}' "$@" https://qv-core.qv.svc:8443/console/v1/health; }
    c="$(con -H @"$d/auth.h")"; cb="$(tr -d '\n' < "$d/con.body")"; jq -e '.core.up == true and .core.db == "ok"' "$d/con.body" > /dev/null; cj=$?; cn="$(con)"
    [ "$c" = 200 ] && [ "$cj" = 0 ] && [ "$cn" = 401 ] && echo "console API: console token $c, no token $cn" \
      || bad "/console/v1/health: console token $c $cb, no token $cn"
    # a flow: a noop flow made with the console token reaches succeeded in the worker (kind's core and worker run QV_ENV=dev, so noop exists); the same key and body returns the same flow
    fkey="smoke-flow-$(date +%s)-$$" # unique per run: a rerun on the same cluster must create again (201), not find the last run's flow
    fl() { curl -sS --cacert "$S/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -H @"$d/auth.h" "$@"; }
    fl -o "$d/flow.body" -w '%{http_code}' -H "Idempotency-Key: $fkey" -H 'Content-Type: application/json' -d '{"kind":"noop"}' https://qv-core.qv.svc:8443/console/v1/flows > "$d/flow.code"
    fid="$(jq -r '.id // empty' "$d/flow.body")"; fcode="$(cat "$d/flow.code")"
    fl -o "$d/flow2.body" -w '%{http_code}' -H "Idempotency-Key: $fkey" -H 'Content-Type: application/json' -d '{"kind":"noop"}' https://qv-core.qv.svc:8443/console/v1/flows > "$d/flow2.code"
    fst=""; for _ in $(seq 1 60); do
      [ -n "$fid" ] || break
      fst="$(fl https://qv-core.qv.svc:8443/console/v1/flows/"$fid" | jq -r '.status // empty')"; [ "$fst" = succeeded ] && break; sleep 2
    done
    [ "$fcode" = 201 ] && [ -n "$fid" ] && [ "$(cat "$d/flow2.code")" = 200 ] && [ "$(jq -r .id "$d/flow2.body")" = "$fid" ] && [ "$fst" = succeeded ] && echo "console API: noop flow $fid created (201), repeated (200, same id), $fst" \
      || bad "noop flow: create $fcode $(tr -d '\n' < "$d/flow.body"), repeat $(cat "$d/flow2.code"), status '$fst'"
    # change requests (V6): console-admin proposes a noop change (the kind lane is dev), the approvals queue lists it with a link to the approval page and the
    # return URL, a return URL of another origin is refused (400, field return), and the console token is no page token: /v2/changes/{id}/intent refuses its audience.
    # A self-approval needs the page's own token (client qv-approval, aal3 by passkey), which has no login without a browser: the core's refusal is tested in
    # internal/custody (TestSelfApprovalOfAChangeIsRefusedOnTheCore), the page in the browser e2e.
    chg() { curl -sS --cacert "$S/ca-business.crt" --connect-to "qv-core.qv.svc:8443:127.0.0.1:$P_CORE" -o "$d/chg.body" -w '%{http_code}' -H @"$d/auth.h" "$@"; }
    CB=https://qv-core.qv.svc:8443; RET='http://localhost:5173/cb'; RETQ='http%3A%2F%2Flocalhost%3A5173%2Fcb'
    cc="$(chg -H "Idempotency-Key: kind-$(openssl rand -hex 8)" -H 'Content-Type: application/json' -d '{"kind":"noop","payload":{"note":"kind smoke"}}' "$CB/console/v1/changes?return=$RETQ")"
    CHG="$(jq -r '.id // empty' "$d/chg.body")"
    [ "$cc" = 201 ] && [ -n "$CHG" ] && jq -e --arg u "#/changes/$CHG?return=$RETQ" '.kind == "noop" and .status == "pending" and (.approval_url | endswith($u)) and .requested_by != "" and .approvals == []' "$d/chg.body" > /dev/null \
      && echo "change created: $CHG" || bad "create a noop change: $cc $(cat "$d/chg.body")"
    lc="$(chg "$CB/console/v1/approvals?kind=noop&status=pending")"
    [ "$lc" = 200 ] && jq -e --arg id "$CHG" '[.approvals[] | select(.id == $id)] | length == 1' "$d/chg.body" > /dev/null && echo "queue lists it" || bad "the approvals queue does not list the change: $lc $(head -c 300 "$d/chg.body")"
    bc="$(chg "$CB/console/v1/approvals?return=https%3A%2F%2Fconsole.kind.test.evil%2Fx")"
    [ "$bc" = 400 ] && jq -e '.field == "return"' "$d/chg.body" > /dev/null && echo "foreign return URL: 400" || bad "a return URL of another origin was not refused: $bc $(cat "$d/chg.body")"
    pc="$(chg "$CB/v2/changes/$CHG/intent")"; pb="$(tr -d '\n' < "$d/chg.body")"
    [ "$pc" = 401 ] && grep -q 'wrong audience' <<< "$pb" && echo "console token on /v2/changes: $pc" || bad "the core took or mis-refused a console token on /v2/changes/{id}/intent: $pc $pb"
    ac="$(chg -X POST -H 'Content-Type: application/json' -d '{}' "$CB/console/v1/changes/$CHG/approvals")"
    [ "$ac" = 404 ] && echo "no approve route on the console: $ac" || bad "an approve route answers on the console: $ac"
  else bad "code exchange with the verifier: HTTP $st $(jq -c '{error,error_description}' "$d/tok.json" 2>/dev/null)"; fi
else bad "login of console-admin-1 gave no code (form $AUTH_STATUS, login $LOGIN_STATUS)"; fi

echo "-- refusals"
pwfile console-operator-1
if login console-operator-1 "$R1"; then
  st="$(exchange)"
  [ "$st" = 400 ] && ! jq -e .access_token "$d/tok.json" > /dev/null 2>&1 && echo "no code_verifier: $st $(jq -r .error "$d/tok.json")" || bad "an exchange without code_verifier was not refused: $st"
else bad "login of console-operator-1 gave no code (form $AUTH_STATUS, login $LOGIN_STATUS)"; fi
rm -f "$d/jar"
st="$(kc -o /dev/null -D "$d/h" -w '%{http_code}' "$ISS/protocol/openid-connect/auth?client_id=allowra-console&response_type=code&scope=openid&redirect_uri=$(jq -rn --arg u "$R1" '$u|@uri')")"
grep -i '^location:' "$d/h" | grep -q 'error=invalid_request' && echo "no code_challenge: $st, $(grep -io 'error_description=[^&]*' "$d/h" | head -1)" || bad "an authorization request without code_challenge was not refused: $st"
for r in https://evil.kind.test/callback "$R1/more"; do
  st="$(kc -o "$d/form.html" -w '%{http_code}' "$ISS/protocol/openid-connect/auth?client_id=allowra-console&response_type=code&scope=openid&code_challenge=x$(openssl rand -hex 22)&code_challenge_method=S256&redirect_uri=$(jq -rn --arg u "$r" '$u|@uri')")"
  [ "$st" = 400 ] && ! grep -q 'kc-form-login' "$d/form.html" && echo "redirect $r: $st" || bad "redirect $r not in REDIRECTS was not refused: $st"
done
st="$(kc -o "$d/tok.json" -w '%{http_code}' -d grant_type=password -d client_id=allowra-console -d scope=openid --data-urlencode username=console-admin-1 --data-urlencode password@"$d/console-admin-1.pwf" "$ISS/protocol/openid-connect/token")"
[ "${st:0:1}" = 4 ] && ! jq -e .access_token "$d/tok.json" > /dev/null 2>&1 && echo "password grant: $st $(jq -r .error "$d/tok.json")" || bad "a password grant was not refused: $st"
openssl rand -hex 16 | tr -d '\n' > "$d/console-viewer-1.pwf"
if login console-viewer-1 "$R1"; then bad "a wrong password logged in"; else echo "wrong password: no code (login page $LOGIN_STATUS)"; fi

echo "-- a second run changes nothing"
run_console "$R1,$R2" || bad "second run failed"
grep -q 'console: no change' "$d/run$N.out" || bad "the second run changed something"
cmp -s "$OUT/users.json" "$d/old/users-1.json" || bad "users.json changed on the second run"

echo "-- new REDIRECTS update the client only"
R3=https://console2.kind.test/cb
run_console "$R1,$R3" || bad "run with new REDIRECTS failed"
grep 'console: ' "$d/run$N.out" | grep -v 'change(s)' | grep -qv 'client allowra-console updated: redirectUris webOrigins attributes.post.logout.redirect.uris' \
  && bad "new REDIRECTS changed more than the client's redirects: $(grep 'console: ' "$d/run$N.out")"
grep -q 'client allowra-console updated: redirectUris webOrigins' "$d/run$N.out" || bad "new REDIRECTS did not update the client"
cmp -s "$OUT/users.json" "$d/old/users-1.json" || bad "users.json changed with new REDIRECTS"
pwfile console-approver-1
login console-approver-1 "$R3" && echo "login through the new redirect: code" || bad "no login through the new redirect $R3"
st="$(kc -o "$d/form.html" -w '%{http_code}' "$ISS/protocol/openid-connect/auth?client_id=allowra-console&response_type=code&scope=openid&code_challenge=x$(openssl rand -hex 22)&code_challenge_method=S256&redirect_uri=$(jq -rn --arg u "$R2" '$u|@uri')")"
[ "$st" = 400 ] && echo "the dropped redirect: $st" || bad "the dropped redirect $R2 still works: $st"

echo "-- users.json missing: the passwords are reset and written again"
rm -f "$OUT/users.json"
run_console "$R1,$R2" || bad "run without users.json failed"
grep -q 'passwords were reset' "$d/run$N.out" || bad "the run without users.json did not say that it reset the passwords"
jq -e --slurpfile o "$d/old/users-1.json" '[.[].password] as $n | [$o[0][].password] as $p | all(range(4); $n[.] != $p[.])' "$OUT/users.json" > /dev/null || bad "the reset kept an old password"
pwfile console-viewer-1
login console-viewer-1 "$R1" && echo "login with the new password: code" || bad "no login with the new password"
pwfile console-viewer-1 "$d/old/users-1.json"
login console-viewer-1 "$R1" && bad "the old password still logs in"
run_console "$R1,$R2" || bad "last run failed"
grep -q 'console: no change' "$d/run$N.out" || bad "the run after the reset changed something"

echo "-- drift is repaired: a loosened org attribute and a stray flow override"
tr -d '\n' < "$S/kc-admin" > "$d/kc-admin"
kc -o "$d/adm.json" -d grant_type=password -d client_id=admin-cli -d username=admin --data-urlencode password@"$d/kc-admin" https://keycloak.localhost:8443/realms/master/protocol/openid-connect/token
jq -r '"Authorization: Bearer " + .access_token' "$d/adm.json" > "$d/adm.h"; rm -f "$d/adm.json" "$d/kc-admin"
adm() { kc --fail-with-body -H @"$d/adm.h" -H 'Content-Type: application/json' "$@"; }
A=https://keycloak.localhost:8443/admin/realms/quorumvault
CID="$(adm "$A/clients?clientId=allowra-console" | jq -r '.[0].id')"
DG="$(adm "$A/authentication/flows" | jq -r '.[] | select(.alias=="direct grant") | .id')"
adm "$A/users/profile" | jq '(.attributes[] | select(.name=="org") | .permissions) = {view:["admin","user"], edit:["admin","user"]}' > "$d/up.json"
adm -X PUT -d @"$d/up.json" -o /dev/null "$A/users/profile" || bad "loosen the org attribute"
adm "$A/clients/$CID" | jq --arg f "$DG" '.authenticationFlowBindingOverrides.direct_grant = $f' > "$d/cl.json"
adm -X PUT -d @"$d/cl.json" "$A/clients/$CID" || bad "add a direct_grant override"
adm "$A/users/profile" | jq -e '.attributes[] | select(.name=="org") | .permissions.edit | index("user")' > /dev/null || bad "the org attribute was not loosened (test setup)"
adm "$A/clients/$CID" | jq -e '.authenticationFlowBindingOverrides.direct_grant' > /dev/null || bad "no direct_grant override (test setup)"
run_console "$R1,$R2" || bad "run after the drift failed"
grep -q 'org: permissions made admin-only again' "$d/run$N.out" || bad "the run did not repair the org attribute's permissions"
grep -qE 'client allowra-console updated: authenticationFlowBindingOverrides($|[^A-Za-z. ])' "$d/run$N.out" || bad "the run did not reset the flow overrides (alone)"
adm "$A/users/profile" | jq -e '.attributes[] | select(.name=="org") | .permissions == {view:["admin"], edit:["admin"]}' > /dev/null && echo "org attribute: admin-only again" || bad "the org attribute is not admin-only after the run"
adm "$A/clients/$CID" | jq -e '.authenticationFlowBindingOverrides | keys == ["browser"]' > /dev/null && echo "flow overrides: browser only again" || bad "flow overrides after the run: $(adm "$A/clients/$CID" | jq -c .authenticationFlowBindingOverrides)"
run_console "$R1,$R2" || bad "run after the repair failed"
grep -q 'console: no change' "$d/run$N.out" || bad "the run after the repair changed something"
rm -f "$d/adm.h"

echo "-- no password in the output, an argv or a ConfigMap"
jq -r '.[].password' "$OUT/users.json" "$d/old/users-1.json" > "$d/pats"
[ "$(grep -c . "$d/pats")" = 8 ] || bad "expected 8 passwords to look for"
tr '\0' '\n' < "$d/argv.log" > "$d/argv.txt"
[ "$(grep -c 'shim/curl' "$d/argv.txt")" -gt 20 ] || bad "the argv log has too few curl calls: the shims did not run"
for f in "$d"/run*.out "$d/argv.txt"; do grep -qF -f "$d/pats" "$f" && bad "a password is in $(basename "$f")"; done
k get configmap -A -o json | grep -qF -f "$d/pats" && bad "a password is in a ConfigMap"
grep -qF -f "$d/pats" -r "$QV_KIND_ROOT" --exclude-dir=.work --exclude-dir=.git -l 2>/dev/null && bad "a password is in a repository file"
[ $rc = 0 ] && echo "console: ok"
exit $rc
