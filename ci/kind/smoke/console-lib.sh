#!/usr/bin/env bash
# The console login by HTTP, shared by the smoke cases that need a console token (console.sh, gate.sh). Source it after setting:
#   d (a 0700 work dir), OUT (the dir console.sh wrote: ca.crt, users.json), ISS (the issuer), P_KC (a port-forward to svc/keycloak 8443), R1 (a redirect of the client)
# It defines kc, claims, pwfile, login and exchange (see each). No password reaches a command line: the files are read by curl and jq.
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
  AUTH_STATUS="$(kc -c "$d/jar" -o "$d/form.html" -w '%{http_code}' "$ISS/protocol/openid-connect/auth?$q" || true)"   # a try that fails ends below, by what is missing (lib.sh trace_failures: no status in $(...))
  action="$(grep -o 'action="[^"]*"' "$d/form.html" 2>/dev/null | head -1 | sed 's/^action="//; s/"$//; s/&amp;/\&/g' || true)"
  [ -n "$action" ] || { LOGIN_STATUS=none; return 1; }
  hdr="$(kc -b "$d/jar" -c "$d/jar" -o "$d/login.html" -D - -w '%{http_code}' --data-urlencode "username=$u" --data-urlencode password@"$d/$u.pwf" "$action" || true)"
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

