#!/usr/bin/env bash
# Tests the production flow (scripts/openbao-prod.sh) and a child CA roll against a throwaway OpenBao (docker, https, audit stanza, its own temporary directory;
# nothing of the dev OpenBao is touched), and what a roll means for the trust files:
#   - during the overlap a server with an OLD-anchor certificate and a client with a NEW-anchor certificate trust each other, both ways, when both trust the bundle;
#   - a server that trusted only the newest anchor (what a Secret's ca.crt written by cert-manager holds) refuses the old certificate: why servers read the bundle;
#   - after `retire` only the new anchor is left and the old certificate is refused;
#   - the production script refuses http, other zones, a missing QV_PROD_OUT, and creates only its own zone's mount;
#   - every policy file of deploy/openbao/prod/policies parses, and none grants sudo or any write on sys/policies.
#   scripts/pki-roll_test.sh        (needs docker, openssl, curl, jq)
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"; mkdir -p "$T/srv"; chmod 755 "$T/srv"; NAME="qv-bao-roll-$$"; PORT="${QV_ROLL_TEST_PORT:-19400}"; fails=0; SP=""
cleanup() { [ -z "$SP" ] || kill "$SP" 2>/dev/null; docker rm -f "$NAME" >/dev/null 2>&1; rm -rf "$T"; }
trap cleanup EXIT
no() { fails=$((fails + 1)); echo "FAIL: $*"; }
ok() { echo "ok: $*"; }
IMAGE="$(sed -n 's/^ *image: \(ghcr.io\/openbao\/openbao:[^ ]*\)$/\1/p' "$ROOT/docker-compose.yml")"
[ -n "$IMAGE" ] || { echo "no OpenBao image in docker-compose.yml"; exit 1; }

# a throwaway OpenBao: https with its own certificate, an audit stanza (as deploy/openbao/prod/server.hcl), file storage
( umask 077; openssl ecparam -name prime256v1 -genkey -noout -out "$T/srv/tls.key"
  openssl req -x509 -sha256 -new -key "$T/srv/tls.key" -subj "/CN=localhost" -days 2 -out "$T/srv/tls.crt" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" ) 2>/dev/null
chmod 644 "$T/srv/tls.key" "$T/srv/tls.crt" # the container user is not the runner's: the directory and files are readable, the rest of $T (the root key) is not
cat > "$T/srv/bao.hcl" <<E2
storage "file" { path = "/openbao/file" }
listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/t/tls.crt"
  tls_key_file  = "/t/tls.key"
}
audit "file" "main" {
  options { file_path = "/openbao/file/audit.log" }
}
disable_mlock = true
ui = false
E2
docker run -d --name "$NAME" -p "127.0.0.1:$PORT:8200" -v "$T/srv:/t:ro" "$IMAGE" server -config=/t/bao.hcl >/dev/null || { echo "cannot start OpenBao"; exit 1; }
export QV_BAO_CACERT="$T/srv/tls.crt" QV_BAO_PLAN="$ROOT/deploy/openbao/pki-plan.json" QV_BAO_STATE="$T/state" QV_PROD_OUT="$T/out"
ADDR="https://localhost:$PORT"
for _ in $(seq 40); do curl -s --cacert "$T/srv/tls.crt" "$ADDR/v1/sys/health?uninitcode=200&sealedcode=200" >/dev/null 2>&1 && break; sleep 0.5; done
init="$(curl -sS --cacert "$T/srv/tls.crt" -X PUT "$ADDR/v1/sys/init" -d '{"secret_shares":1,"secret_threshold":1}')"
curl -sS --cacert "$T/srv/tls.crt" -X PUT "$ADDR/v1/sys/unseal" -d "{\"key\":\"$(jq -r '.keys[0]' <<<"$init")\"}" >/dev/null
export BAO_TOKEN; BAO_TOKEN="$(jq -r .root_token <<<"$init")"   # a test token: production uses the operator policies
mkdir -p "$T/state"
P="$ROOT/scripts/openbao-prod.sh"
# the ceremony's root: the lib's dev helpers stand in for the offline root here
( . "$ROOT/scripts/lib-openbao.sh"; root_ca ) 

# a failed setup step ends the run at once (later steps would only cascade into confusing failures), with the container's log
die() { echo "FAIL: $*"; docker logs "$NAME" 2>&1 | tail -15; exit 1; }
# ---- refusals ----
for bad in 'http://127.0.0.1:1@evil.example/' 'http://evil.example/' 'http://localhost.evil.example:8200' 'http://127.0.0.1.evil.example'; do
  QV_BAO_ADDR="$bad" QV_BAO_NO_COMPOSE=1 QV_BAO_STATE="$T/guard" "$ROOT/scripts/pki.sh" setup >/dev/null 2>&1 && no "the dev flow accepted $bad" || ok "the dev flow refuses $bad"
done
"$P" business http://localhost:1 roles >/dev/null 2>&1 && no "http address accepted" || ok "http refused"
"$P" other "$ADDR" roles >/dev/null 2>&1 && no "unknown zone accepted" || ok "unknown zone refused"
(unset QV_PROD_OUT; "$P" business "$ADDR" retire >/dev/null 2>&1) && no "retire without QV_PROD_OUT" || ok "no QV_PROD_OUT refused"
"$P" business "$ADDR" csr >/dev/null 2>"$T/err" || die "csr failed (audit stanza present): $(cat "$T/err")"

# ---- ceremony: child CA 1, then 2 (a roll) ----
sign_child() { # sign_child CSR_FILE OUT
  ( . "$ROOT/scripts/lib-openbao.sh"; root_sign "$(cat "$1")" > "$2" )
}
rm -rf "$T/out"
"$P" business "$ADDR" csr > "$T/c1.csr" 2>"$T/err" || die "csr 1: $(cat "$T/err")"
sign_child "$T/c1.csr" "$T/c1.pem"
"$P" business "$ADDR" install "$T/c1.pem" >/dev/null 2>"$T/err" || die "install 1: $(cat "$T/err")"
"$P" business "$ADDR" roles >/dev/null 2>"$T/err" || die "roles: $(cat "$T/err")"
[ "$(curl -sS --cacert "$T/srv/tls.crt" -H "X-Vault-Token: $BAO_TOKEN" "$ADDR/v1/sys/mounts" | jq -r '.data | keys[]' | grep -c '^pki-')" = 1 ] && ok "only the business mount exists on the business instance" || no "another zone's mount was made"
# a pair of leaf certificates under child 1
. "$ROOT/scripts/lib-openbao.sh"
QV_BAO_ADDR="$ADDR"
leaf() { # leaf NAME: server and client certificate for the business core name, files $T/NAME.{crt,key}
  local r; r="$(bao POST pki-business/issue/business-cluster '{"common_name":"core","alt_names":"qv-core","ip_sans":"","uri_sans":"spiffe://quorumvault/business/core","ttl":"1h"}')" || return 1
  jq -r .data.certificate <<<"$r" > "$T/$1.crt"; jq -r .data.private_key <<<"$r" > "$T/$1.key"
}
leaf A || no "issue A"
cp "$T/out/anchor-business.pem" "$T/anchors1.pem"
"$P" business "$ADDR" csr > "$T/c2.csr" 2>"$T/err" || die "csr 2: $(cat "$T/err")"
sign_child "$T/c2.csr" "$T/c2.pem"
"$P" business "$ADDR" install "$T/c2.pem" >/dev/null 2>"$T/err" || die "install 2: $(cat "$T/err")"
leaf B || no "issue B"
BUNDLE="$T/out/anchor-business.pem"
[ "$(grep -c BEGIN "$BUNDLE")" = 2 ] && ok "the trust file holds both anchors during the roll" || no "bundle has $(grep -c BEGIN "$BUNDLE") anchors"
# the newest anchor alone: the first certificate of the bundle
first_cert < "$BUNDLE" > "$T/new-only.pem"

handshake() { # handshake SERVERNAME SERVERTRUST CLIENTNAME CLIENTTRUST -> 0 when the mutual handshake verifies
  local sport=$((PORT + 1 + RANDOM % 500)) out
  openssl s_server -accept "$sport" -cert "$T/$1.crt" -key "$T/$1.key" -CAfile "$2" -Verify 1 -verify_return_error -www >"$T/s.log" 2>&1 & SP=$!
  sleep 1
  out="$(echo | openssl s_client -connect "127.0.0.1:$sport" -cert "$T/$3.crt" -key "$T/$3.key" -CAfile "$4" -verify_return_error 2>&1)"
  kill "$SP" 2>/dev/null; wait "$SP" 2>/dev/null; SP=""
  grep -q "Verify return code: 0" <<<"$out" && ! grep -qi "alert\|error:" <<<"$out"
}
handshake A "$BUNDLE" B "$BUNDLE" && ok "old-anchor server, new-anchor client, both trust the bundle" || no "old server / new client with the bundle"
handshake B "$BUNDLE" A "$BUNDLE" && ok "new-anchor server, old-anchor client, both trust the bundle" || no "new server / old client with the bundle"
handshake A "$T/new-only.pem" B "$T/new-only.pem" && no "a newest-anchor-only trust accepted the old certificate" || ok "newest anchor alone refuses the old certificate: servers must read the bundle"
"$P" business "$ADDR" retire >/dev/null 2>&1 || no "retire"
[ "$(grep -c BEGIN "$BUNDLE")" = 1 ] && ok "retire keeps one anchor" || no "retire left $(grep -c BEGIN "$BUNDLE") anchors"
handshake A "$BUNDLE" B "$BUNDLE" && no "the old certificate is still accepted after retire" || ok "after retire the old certificate is refused"
handshake B "$BUNDLE" B "$BUNDLE" && ok "the new certificates work after retire" || no "new certificates refused after retire"
[ "$(bao LIST pki-business/issuers | jq '.data.keys | length')" = 1 ] && ok "retire removed the old issuer" || no "old issuer still in OpenBao"

# ---- policy files ----
for f in "$ROOT"/deploy/openbao/prod/policies/*.hcl; do
  bao PUT "sys/policies/acl/test-$(basename "$f" .hcl)" "$(jq -n --arg p "$(cat "$f")" '{policy:$p}')" >/dev/null 2>&1 || no "$f does not parse"
  grep -v '^[[:space:]]*#' "$f" | grep -q 'sudo' && no "$f grants sudo"
  grep -v '^[[:space:]]*#' "$f" | grep -E 'sys/policies' | grep -qE 'create|update|delete|sudo' && no "$f writes policies"
done
ok "policy files parse and grant neither sudo nor policy writes"
mkdir -p "$T/pol"; "$P" signing "$ADDR" policies "$T/pol" >/dev/null 2>&1; [ -s "$T/pol/qv-party-b.hcl" ] && ! ls "$T/pol" | grep -q "business" && ok "cluster policies are made for the zone asked" || no "cluster policies"
[ "$fails" = 0 ] && { echo "pki-roll_test: ok"; exit 0; } || { echo "pki-roll_test: $fails failed"; exit 1; }
