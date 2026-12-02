#!/usr/bin/env bash
# Sets up the login of AgentGate's console in this checkout's kind cluster (after `make kind-up`): a public PKCE client, four console roles, the token
# claims and one dev user per role in the lane's Keycloak realm, and writes what the console needs into an output directory (README, "Console login").
# Idempotent: run it again with the same inputs and it changes nothing (same client, same users, same passwords).
#   ci/kind/console.sh --redirects URL[,URL...] --org TENANT_ID --out DIR
#   make kind-console REDIRECTS=URL[,URL...] ORG=TENANT_ID OUT=DIR
#   ci/kind/console.sh --forward     (make kind-console-forward): the browser's way to the issuer, a port-forward 127.0.0.1:8443 -> Keycloak, in the foreground
# Relative paths are read against the caller's directory. QV_KIND_NAME names the cluster.
#
# What it changes, all in the realm `quorumvault` and nothing else:
#   - realm roles console-admin, console-operator, console-approver, console-viewer (no Vault API role: the core knows none of them)
#   - the user profile attribute `org` (only an admin sees or edits it, so a user cannot change their own tenant)
#   - the public client `allowra-console`: standard flow only, PKCE S256 required, redirect URIs exactly --redirects, web origins their origins, no
#     direct access grants, implicit flow, service account or device flow; the password login flow `qv-test-browser` (the realm's default browser flow asks
#     for a username and, at AAL3, a passkey; the dev users have passwords); only the four console roles in its scope; its own mappers: `roles` (realm
#     roles, flat), `org` (the user attribute) and the audience `allowra-console` (access and ID token) and `qv-console` (Vault's /console/v1, access token only), in the access and the ID token. Not the realm's qv-roles or
#     qv-core-audience scopes: its tokens carry no `qv-core` audience, so the core refuses them
#   - users console-admin-1, console-operator-1, console-approver-1, console-viewer-1: each only its role (not the realm's default roles), org = --org, no
#     required action. Passwords: 32 random characters, made on the first run, read back from OUT/users.json on later runs; a user that exists while
#     OUT/users.json does not gets a new password (said so)
# Output: OUT/issuer, OUT/client_id, OUT/ca.crt (the business CA that signs Keycloak's certificate), OUT/users.json (0600). A new OUT is made 0700; an existing one must be 0700 and hold only these files; none inside the repository unless git ignores it.
#
# Passwords never reach a command line, stdout, a log, a ConfigMap or git: they are made into files of the run's 0700 temp dir, go to Keycloak in request
# bodies read from stdin, and to users.json through jq's stdin. console_test.sh fails on a line here that could put one on a command line or the output.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
usage() { echo "usage: console.sh --redirects URL[,URL...] --org TENANT_ID --out DIR   |   console.sh --forward" >&2; exit 2; }
abs() { case "$1" in /*) printf %s "$1";; *) printf %s "$PWD/$1";; esac; }
REDIRECTS="" ORG="" OUT="" FORWARD=""
while [ $# -gt 0 ]; do
  case "$1" in
    --redirects) REDIRECTS="${2:?}"; shift 2;;
    --org) ORG="${2:?}"; shift 2;;
    --out) OUT="$(abs "${2:?}")"; shift 2;;
    --forward) FORWARD=1; shift;;
    *) usage;;
  esac
done
CLIENT=allowra-console REALM=quorumvault
ROLES=(console-admin console-operator console-approver console-viewer)

if [ -n "$FORWARD" ]; then
  . "$here/lib.sh"
  echo "Keycloak on https://keycloak.localhost:8443 (127.0.0.1:8443; browsers and curl resolve *.localhost to loopback, no /etc/hosts entry), cluster $QV_KIND_NAME; Ctrl-C stops it" >&2
  exec kubectl --context "$CTX" -n "$NS_BIZ" port-forward --address 127.0.0.1 svc/keycloak 8443:8443
fi

[ -n "$REDIRECTS" ] && [ -n "$ORG" ] && [ -n "$OUT" ] || usage
[[ "$ORG" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$ ]] || { echo "console.sh: --org must be 1-128 of [A-Za-z0-9._:-], starting with a letter or digit" >&2; exit 2; }
# each redirect: https://, or http:// only for localhost, 127.0.0.1 and [::1]; a lower-case host (Keycloak stores what is given, exactly), a port 1-65535,
# no wildcard, fragment or space; its origin is scheme://host[:port]
IFS=, read -r -a REDIR <<< "$REDIRECTS"
[ ${#REDIR[@]} -gt 0 ] || usage
ORIGINS=()
for u in "${REDIR[@]}"; do
  [[ "$u" =~ ^((https?)://([a-z0-9.-]+|\[::1\])(:([0-9]{1,5}))?)(/[^*#[:space:]]*)?$ ]] || {
    echo "console.sh: redirect '$u' is not an absolute http(s) URL with a lower-case host and no wildcard, fragment or space" >&2; exit 2; }
  o="${BASH_REMATCH[1]}" scheme="${BASH_REMATCH[2]}" host="${BASH_REMATCH[3]}" port="${BASH_REMATCH[5]}"
  [ -z "$port" ] || { [ "$((10#$port))" -ge 1 ] && [ "$((10#$port))" -le 65535 ]; } || { echo "console.sh: redirect '$u': port must be 1-65535" >&2; exit 2; }
  [ "$scheme" = https ] || case "$host" in localhost|127.0.0.1|"[::1]") ;; *) echo "console.sh: redirect '$u': http only for localhost, 127.0.0.1 or [::1]; other hosts need https" >&2; exit 2;; esac
  case " ${ORIGINS[*]:-} " in *" $o "*) ;; *) ORIGINS+=("$o");; esac
done

# OUT: never inside the repository unless git ignores it; an existing OUT is used only if it is 0700 (or tighter) and empty or holds only this tool's
# files (issuer, client_id, ca.crt, users.json). The script chmods only a directory it made.
# the repository: git's answer, or (git cannot read it) this checkout's root, where nothing then counts as ignored: refused, fail closed
repo="$(git -C "$here" rev-parse --show-toplevel 2>/dev/null || (cd "$here/../.." && pwd))"
if [ -n "$repo" ]; then
  p="$OUT" rest=""; while [ ! -d "$p" ]; do rest="/${p##*/}$rest"; p="${p%/*}"; [ -n "$p" ] || p=/; done
  real="$(cd -P "$p" && pwd -P)"; real="${real%/}$rest"; rrepo="$(cd -P "$repo" && pwd -P)"
  if [ "$(uname -s)" = Darwin ]; then cmp_real="$(tr A-Z a-z <<< "$real")" cmp_repo="$(tr A-Z a-z <<< "$rrepo")"; else cmp_real="$real" cmp_repo="$rrepo"; fi
  case "$cmp_real/" in "$cmp_repo"/*)
    rel="${real:${#rrepo}}"; rel="${rel#/}"
    [ -n "$rel" ] && git -C "$rrepo" check-ignore -q "$rel" 2>/dev/null \
      || { echo "console.sh: --out $OUT is inside the repository and not ignored by git: choose a directory outside it (users.json holds passwords)" >&2; exit 2; } ;;
  esac
fi
MADE_OUT=""
if [ -e "$OUT" ]; then
  [ -d "$OUT" ] && [ ! -L "$OUT" ] || { echo "console.sh: --out $OUT exists and is not a directory" >&2; exit 2; }
  perm="$(ls -ld "$OUT" | cut -c5-10)"
  [ "$perm" = ------ ] || { echo "console.sh: --out $OUT is readable by others ($(ls -ld "$OUT" | cut -c1-10)): chmod 700 it first" >&2; exit 2; }
  extra="$(ls -A "$OUT" | grep -vxE 'issuer|client_id|ca\.crt|users\.json' || true)"
  [ -z "$extra" ] || { echo "console.sh: --out $OUT holds files that are not this tool's ($(printf '%s' "$extra" | tr '\n' ' ')): use an empty directory" >&2; exit 2; }
else
  MADE_OUT=1   # made below, once the lane is known to be up
fi

. "$here/lib.sh"
trace_failures
cd "$QV_KIND_ROOT"
S="$WORK/secrets"
[ -s "$S/kc-admin" ] && [ -s "$S/ca-business.crt" ] || { echo "console.sh: no lane secrets in $S: run make kind-up first (cluster $QV_KIND_NAME)" >&2; exit 1; }
[ -z "$MADE_OUT" ] || { ( umask 077; mkdir -p "$OUT" ); chmod 700 "$OUT"; }
T="$(mktemp -d "$WORK/console.XXXXXX")"; chmod 700 "$T"
cleanup() { pf_stop; rm -rf "$T"; }
trap cleanup EXIT
CHANGES=()
changed() { CHANGES+=("$*"); log "console: $*"; }

pf_start "$NS_BIZ" svc/keycloak 8443
# Keycloak's own name (KC_HOSTNAME https://keycloak.localhost:8443, also the issuer): curl dials the forward and keeps that name for TLS and Host
KC=https://keycloak.localhost:8443
tr -d '\n' < "$S/kc-admin" > "$T/kc-admin"
( umask 077; curl -sS --fail-with-body --cacert "$S/ca-business.crt" --connect-to "keycloak.localhost:8443:127.0.0.1:$PF_PORT" "$KC/realms/master/protocol/openid-connect/token" \
  --data-urlencode grant_type=password --data-urlencode client_id=admin-cli --data-urlencode username=admin --data-urlencode password@"$T/kc-admin" \
  | jq -r '"Authorization: Bearer " + .access_token' > "$T/kc-auth" )
# the admin token goes to curl in a header file, never on a command line
kc() { curl -sS --fail-with-body --cacert "$S/ca-business.crt" --connect-to "keycloak.localhost:8443:127.0.0.1:$PF_PORT" -H @"$T/kc-auth" "$@"; }
kcj() { kc -H 'Content-Type: application/json' "$@"; }
R="$KC/admin/realms/$REALM"

# ---- 1. realm roles
for r in "${ROLES[@]}"; do
  kc -o /dev/null "$R/roles/$r" 2>/dev/null && continue
  jq -n --arg r "$r" '{name:$r, description:("AgentGate console (" + $r + "): console login only, no Vault API role")}' | kcj -d @- "$R/roles"
  changed "role $r created"
done

# ---- 2. the user profile attribute org (admin-only: a user never sets their own tenant)
kc "$R/users/profile" > "$T/up.json"
if ! jq -e 'any(.attributes[]; .name=="org")' "$T/up.json" > /dev/null; then
  jq '.attributes += [{name:"org", displayName:"Organization (tenant id)", multivalued:false, permissions:{view:["admin"], edit:["admin"]}, validations:{}, annotations:{}}]' \
    "$T/up.json" | kcj -X PUT -d @- "$R/users/profile" > /dev/null
  changed "user profile attribute org added"
elif ! jq -e '.attributes[] | select(.name=="org") | .permissions == {view:["admin"], edit:["admin"]}' "$T/up.json" > /dev/null; then
  jq '(.attributes[] | select(.name=="org") | .permissions) = {view:["admin"], edit:["admin"]}' "$T/up.json" | kcj -X PUT -d @- "$R/users/profile" > /dev/null
  changed "user profile attribute org: permissions made admin-only again"
fi

# ---- 3. the client
FLOW="$(kc "$R/authentication/flows" | jq -r '.[] | select(.alias=="qv-test-browser") | .id')"
[ -n "$FLOW" ] || { echo "console.sh: the realm has no flow qv-test-browser" >&2; exit 1; }
printf '%s\n' "${REDIR[@]}" | jq -R . | jq -s . > "$T/redirects.json"
printf '%s\n' "${ORIGINS[@]}" | jq -R . | jq -s . > "$T/origins.json"
# the settings this script owns; anything else on the client stays as Keycloak keeps it
jq -n --arg c "$CLIENT" --arg flow "$FLOW" --slurpfile ru "$T/redirects.json" --slurpfile wo "$T/origins.json" '{
  clientId:$c, name:"AgentGate console (kind lane, DEV ONLY)", enabled:true, protocol:"openid-connect", publicClient:true,
  standardFlowEnabled:true, implicitFlowEnabled:false, directAccessGrantsEnabled:false, serviceAccountsEnabled:false, consentRequired:false,
  fullScopeAllowed:false, bearerOnly:false, redirectUris:$ru[0], webOrigins:$wo[0], authenticationFlowBindingOverrides:{browser:$flow},
  attributes:{"pkce.code.challenge.method":"S256", "post.logout.redirect.uris":($ru[0] | join("##")), "oauth2.device.authorization.grant.enabled":"false",
    "oidc.ciba.grant.enabled":"false", "standard.token.exchange.enabled":"false"}}' > "$T/want.json"
CID="$(kc "$R/clients?clientId=$CLIENT" | jq -r '.[0].id // empty')"
if [ -z "$CID" ]; then
  jq '. + {defaultClientScopes:["basic","profile","web-origins"], optionalClientScopes:[]}' "$T/want.json" | kcj -d @- "$R/clients"
  CID="$(kc "$R/clients?clientId=$CLIENT" | jq -r '.[0].id')"
  changed "client $CLIENT created"
else
  kc "$R/clients/$CID" > "$T/have.json"
  # what differs, by field (attributes by key): only those are written back
  diff="$(jq -r --slurpfile w "$T/want.json" '. as $h | $w[0] as $w | ($w | to_entries | map(select(.key!="attributes" and (if (.value|type)=="array" then (($h[.key] // [])|sort) != (.value|sort) else $h[.key] != .value end)) | .key))
    + ($w.attributes | to_entries | map(select($h.attributes[.key] != .value) | "attributes." + .key)) | join(" ")' "$T/have.json")"
  if [ -n "$diff" ]; then
    # exactly the wanted flow overrides: Keycloak keeps an override the update does not name, and removes one sent as ""
    jq --slurpfile w "$T/want.json" '. * $w[0] | .redirectUris = $w[0].redirectUris | .webOrigins = $w[0].webOrigins
      | .authenticationFlowBindingOverrides = (((.authenticationFlowBindingOverrides // {}) | map_values("")) + $w[0].authenticationFlowBindingOverrides)' "$T/have.json" | kcj -X PUT -d @- "$R/clients/$CID"
    changed "client $CLIENT updated: $diff"
  fi
fi
# its default scopes: basic (sub), profile (names), web-origins; no optional scope (in particular not qv-roles or qv-core-audience)
kc "$R/client-scopes" > "$T/scopes.json"
for kind in default optional; do
  if [ "$kind" = default ]; then want='["basic","profile","web-origins"]'; else want='[]'; fi
  kc "$R/clients/$CID/$kind-client-scopes" > "$T/cs.json"
  for n in $(jq -r --argjson w "$want" '$w - [.[].name] | .[]' "$T/cs.json"); do
    kc -X PUT "$R/clients/$CID/$kind-client-scopes/$(jq -r --arg n "$n" '.[] | select(.name==$n) | .id' "$T/scopes.json")"; changed "client $kind scope $n added"
  done
  for n in $(jq -r --argjson w "$want" '[.[].name] - $w | .[]' "$T/cs.json"); do
    kc -X DELETE "$R/clients/$CID/$kind-client-scopes/$(jq -r --arg n "$n" '.[] | select(.name==$n) | .id' "$T/scopes.json")"; changed "client $kind scope $n removed"
  done
done
# its mappers, in the access, ID and userinfo tokens
mapper() { # name type config-json
  jq -n --arg n "$1" --arg t "$2" --argjson c "$3" '{name:$n, protocol:"openid-connect", protocolMapper:$t,
    config:({"access.token.claim":"true","id.token.claim":"true","userinfo.token.claim":"true","introspection.token.claim":"true"} + $c)}'
}
{ mapper roles oidc-usermodel-realm-role-mapper '{"claim.name":"roles","multivalued":"true","jsonType.label":"String"}'
  mapper org oidc-usermodel-attribute-mapper '{"claim.name":"org","user.attribute":"org","multivalued":"false","aggregate.attrs":"false","jsonType.label":"String"}'
  mapper audience oidc-audience-mapper "{\"included.client.audience\":\"$CLIENT\",\"userinfo.token.claim\":\"false\"}"
  # Vault's console API (/console/v1) takes an `aud` that contains qv-console (a custom audience string, not a client id); the core's own qv-core is never added, and it is in the access token only: an ID token is not a bearer for the API (the console authenticator also refuses typ ID)
  mapper audience-vault oidc-audience-mapper '{"included.custom.audience":"qv-console","id.token.claim":"false","userinfo.token.claim":"false"}'
} | jq -s . > "$T/mappers.json"
kc "$R/clients/$CID/protocol-mappers/models" > "$T/have-mappers.json"
for n in roles org audience audience-vault; do
  jq --arg n "$n" '.[] | select(.name==$n)' "$T/mappers.json" > "$T/m.json"
  mid="$(jq -r --arg n "$n" '.[] | select(.name==$n) | .id' "$T/have-mappers.json")"
  if [ -z "$mid" ]; then
    kcj -d @"$T/m.json" "$R/clients/$CID/protocol-mappers/models"; changed "client mapper $n added"
  elif ! jq -e --arg n "$n" --slurpfile m "$T/m.json" '.[] | select(.name==$n) | .protocolMapper == $m[0].protocolMapper and .config == $m[0].config' "$T/have-mappers.json" > /dev/null; then
    jq --arg id "$mid" '. + {id:$id}' "$T/m.json" | kcj -X PUT -d @- "$R/clients/$CID/protocol-mappers/models/$mid"; changed "client mapper $n updated"
  fi
done
# its scope: the four console roles and nothing else (fullScopeAllowed is off), so `roles` never carries a Vault role
kc "$R/clients/$CID/scope-mappings/realm" > "$T/sm.json"
printf '%s\n' "${ROLES[@]}" | jq -R . | jq -s . > "$T/roles.json"
jq --slurpfile w "$T/roles.json" '[.[] | select(.name as $n | $w[0] | index($n) | not) | {id,name}]' "$T/sm.json" > "$T/sm-extra.json"
[ "$(jq length "$T/sm-extra.json")" = 0 ] || { kcj -X DELETE -d @"$T/sm-extra.json" "$R/clients/$CID/scope-mappings/realm"; changed "client scope: $(jq -r 'map(.name) | join(",")' "$T/sm-extra.json") removed"; }
for r in "${ROLES[@]}"; do
  jq -e --arg r "$r" 'any(.[]; .name==$r)' "$T/sm.json" > /dev/null && continue
  kc "$R/roles/$r" | jq -c '[{id,name}]' | kcj -d @- "$R/clients/$CID/scope-mappings/realm"; changed "client scope: role $r added"
done

# ---- 4. the users and their passwords
# OUT/users.json from an earlier run: a password per user, used again (a file that is not that shape is not used)
HAVE_FILE=""
if [ -s "$OUT/users.json" ] && jq -e --slurpfile w "$T/roles.json" 'type=="array" and ([.[].role] | sort) == ($w[0] | sort) and all(.[]; (.username|type)=="string" and (.password|type)=="string" and (.password|length) >= 24)' "$OUT/users.json" > /dev/null 2>&1; then
  HAVE_FILE=1
elif [ -e "$OUT/users.json" ]; then
  echo "console.sh: $OUT/users.json is not a users file of this script; making new passwords" >&2
fi
NEW_PW=""
for r in "${ROLES[@]}"; do
  u="$r-1"; pwf="$T/$u.pwf"
  if [ -n "$HAVE_FILE" ]; then jq -j --arg u "$u" '.[] | select(.username==$u) | .password' "$OUT/users.json" > "$pwf"; else : > "$pwf"; fi
  jq -n --arg u "$u" --arg r "$r" --arg org "$ORG" '{username:$u, enabled:true, emailVerified:true, email:($u + "@console.invalid"), firstName:"Console",
    lastName:$r, attributes:{org:[$org]}, requiredActions:[]}' > "$T/want-user.json"
  id="$(kc "$R/users?exact=true&username=$u" | jq -r '.[0].id // empty')"
  set_pw=""
  if [ -z "$id" ]; then
    kcj -d @"$T/want-user.json" "$R/users"
    id="$(kc "$R/users?exact=true&username=$u" | jq -r '.[0].id')"
    changed "user $u created"; set_pw=1
  else
    kc "$R/users/$id" > "$T/have-user.json"
    if ! jq -e --slurpfile w "$T/want-user.json" '. as $h | $w[0] | all(to_entries[]; if .key=="attributes" then ($h.attributes.org == .value.org) elif (.value|type)=="array" then (($h[.key] // [])|sort) == (.value|sort) else $h[.key] == .value end)' "$T/have-user.json" > /dev/null; then
      jq --slurpfile w "$T/want-user.json" '. + ($w[0] | del(.attributes)) | .attributes = ((.attributes // {}) + $w[0].attributes)' "$T/have-user.json" | kcj -X PUT -d @- "$R/users/$id"
      changed "user $u updated (org, names, enabled or required actions)"
    fi
    [ -s "$pwf" ] || { set_pw=1; NEW_PW=1; changed "user $u: no password in $OUT/users.json, a new one is set"; }
  fi
  if [ -n "$set_pw" ]; then
    # 32 of the ~80 letters and digits in 60 random bytes (cut reads to the end: no SIGPIPE under pipefail)
    [ -s "$pwf" ] || openssl rand -base64 60 | tr -dc 'A-Za-z0-9' | cut -c1-32 | tr -d '\n' > "$pwf"
    [ "$(wc -c < "$pwf")" -ge 24 ] || { echo "console.sh: no password for $u" >&2; exit 1; }
    jq -R '{type:"password", temporary:false, value:.}' < "$pwf" | kcj -X PUT -d @- "$R/users/$id/reset-password"
  fi
  # only its own role: the realm's default roles and any other realm role go
  kc "$R/users/$id/role-mappings/realm" > "$T/ur.json"
  jq -c --arg r "$r" '[.[] | select(.name!=$r) | {id,name}]' "$T/ur.json" > "$T/ur-extra.json"
  [ "$(jq length "$T/ur-extra.json")" = 0 ] || { kcj -X DELETE -d @"$T/ur-extra.json" "$R/users/$id/role-mappings/realm"; changed "user $u: roles $(jq -r 'map(.name) | join(",")' "$T/ur-extra.json") removed"; }
  if ! jq -e --arg r "$r" 'any(.[]; .name==$r)' "$T/ur.json" > /dev/null; then
    kc "$R/roles/$r" | jq -c '[{id,name}]' | kcj -d @- "$R/users/$id/role-mappings/realm"; changed "user $u: role $r added"
  fi
  # its users.json entry: the password goes in through jq's stdin
  jq -R '{password:.}' < "$pwf" > "$T/$u.entry"
  jq --arg u "$u" --arg r "$r" '{username:$u, role:$r} + .' "$T/$u.entry" > "$T/$u.user"
done
[ -z "$NEW_PW" ] || echo "console.sh: $OUT/users.json was missing or incomplete while the users existed: their passwords were reset and a new file written" >&2

# ---- 5. the output
( umask 077
  for r in "${ROLES[@]}"; do cat "$T/$r-1.user"; done | jq -s . > "$T/users.json"
  if ! cmp -s "$T/users.json" "$OUT/users.json"; then mv "$T/users.json" "$OUT/users.json"; changed "wrote $OUT/users.json"; fi )
chmod 600 "$OUT/users.json"
w() { printf '%s\n' "$2" > "$T/out"; cmp -s "$T/out" "$OUT/$1" || { mv "$T/out" "$OUT/$1"; changed "wrote $OUT/$1"; }; }
w issuer "$KC/realms/$REALM"
w client_id "$CLIENT"
cmp -s "$S/ca-business.crt" "$OUT/ca.crt" || { cp "$S/ca-business.crt" "$OUT/ca.crt"; changed "wrote $OUT/ca.crt"; }
if [ ${#CHANGES[@]} -eq 0 ]; then log "console: no change (client $CLIENT, ${#ROLES[@]} users, org $ORG)"; else log "console: ${#CHANGES[@]} change(s); output in $OUT"; fi
