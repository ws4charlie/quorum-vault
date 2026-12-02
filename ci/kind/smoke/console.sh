#!/usr/bin/env bash
# Case: the console login (ci/kind/console.sh, README "Console login"). By HTTP only, no browser:
#   1. console.sh sets up the client, roles and users; the output files have their modes (dir 0700, users.json 0600)
#   2. a real authorization code flow with PKCE (S256) for console-admin-1: the login form, the credentials, the redirect with `code`, the exchange with
#      `code_verifier`; the access and the ID token carry roles ["console-admin"], org, aud allowra-console and qv-console, and not the core's audience qv-core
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
kc() { curl -sS --cacert "$OUT/ca.crt" --connect-to "keycloak.localhost:8443:127.0.0.1:$P_KC" "$@"; }
claims() { jq -R 'split(".")[1] | gsub("-";"+") | gsub("_";"/") | . + ("=" * ((4 - length % 4) % 4)) | @base64d | fromjson'; }
pwfile() { # USER [users.json]: the user's password into $d/<user>.pwf
  jq -j --arg u "$1" '.[] | select(.username==$u) | .password' "${2:-$OUT/users.json}" > "$d/$1.pwf"
}
# login USER REDIRECT: a fresh browser session (cookie jar) opens the login form with a PKCE challenge, posts the user's credentials ($d/<user>.pwf) and
# takes `code` from the redirect. Sets AUTH_STATUS, LOGIN_STATUS, CODE and VERIFIER; fails when no code came back to REDIRECT
login() {
  local u="$1" r="$2" hdr ch q action loc
  rm -f "$d/jar"; VERIFIER="$(openssl rand -hex 32)"; CODE=""
  ch="$(printf %s "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')"
  q="client_id=allowra-console&response_type=code&scope=openid&state=st1&nonce=n1&redirect_uri=$(jq -rn --arg u "$r" '$u|@uri')&code_challenge=$ch&code_challenge_method=S256"
  AUTH_STATUS="$(kc -c "$d/jar" -o "$d/form.html" -w '%{http_code}' "$ISS/protocol/openid-connect/auth?$q")"
  action="$(grep -o 'action="[^"]*"' "$d/form.html" 2>/dev/null | head -1 | sed 's/^action="//; s/"$//; s/&amp;/\&/g')"
  [ -n "$action" ] || { LOGIN_STATUS=none; return 1; }
  hdr="$(kc -b "$d/jar" -c "$d/jar" -o "$d/login.html" -D - -w '%{http_code}' --data-urlencode "username=$u" --data-urlencode password@"$d/$u.pwf" "$action")"
  LOGIN_STATUS="${hdr##*$'\n'}"
  loc="$(printf '%s\n' "$hdr" | tr -d '\r' | sed -n 's/^[Ll]ocation: //p' | head -1)"
  case "$loc" in "$r?"*) ;; *) return 1;; esac
  CODE="$(printf %s "${loc#*\?}" | tr '&' '\n' | sed -n 's/^code=//p')"
  [ -n "$CODE" ]
}
exchange() { # [VERIFIER]: the code at the token endpoint, the answer into $d/tok.json, prints the HTTP status
  local extra=(); [ -z "${1:-}" ] || extra=(--data-urlencode "code_verifier=$1")
  kc -o "$d/tok.json" -w '%{http_code}' -d grant_type=authorization_code -d client_id=allowra-console --data-urlencode "code=$CODE" \
    --data-urlencode "redirect_uri=$R1" ${extra[@]+"${extra[@]}"} "$ISS/protocol/openid-connect/token"
}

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
