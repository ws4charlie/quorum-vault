#!/usr/bin/env bash
# Guard of Keycloak's name in the kind lane (README, "Console login"); needs no cluster, CI runs it before kind-up.
#   - no file of the lane (ci/kind/**, deploy/helm/**/values-kind.yaml, loadtest/kind/**, Makefile) uses the old issuer https://keycloak:8443 (the README's
#     one transition sentence, which starts "**The issuer changed**", may name it)
#   - one name everywhere: KC_HOSTNAME (deps/keycloak.yaml) + /realms/quorumvault is the helm issuer (values-kind.yaml), console.sh's OUT/issuer and the
#     smoke's ISS; the host is in Keycloak's certificate (install.sh), the CoreDNS rewrite (up.sh), kindwd and loadtest/kind
#   usage: ci/kind/issuer_test.sh
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
fails=0
no() { fails=$((fails + 1)); echo "FAIL: $*"; }

old="$(git grep -n -F 'https://keycloak:8443' -- 'ci/kind/**' 'deploy/helm/**/values-kind.yaml' 'loadtest/kind/**' Makefile ':!ci/kind/issuer_test.sh' \
  | grep -v -E '^ci/kind/README\.md:[0-9]+:\*\*The issuer changed\*\*' || true)"
[ -z "$old" ] || no "the old issuer https://keycloak:8443 is still used:"$'\n'"$old"

kc="$(sed -n 's/.*name: KC_HOSTNAME, value: "\([^"]*\)".*/\1/p' ci/kind/deps/keycloak.yaml)"
[[ "$kc" =~ ^https://([a-z0-9.-]+):8443$ ]] || { no "KC_HOSTNAME is '$kc', want https://<host>:8443"; echo "issuer_test: $fails failed"; exit 1; }
host="${BASH_REMATCH[1]}"; iss="$kc/realms/quorumvault"
[ "$host" = keycloak.localhost ] || no "Keycloak's host is $host, want keycloak.localhost (a browser on the Mac resolves it with no /etc/hosts entry)"

helm_iss="$(sed -n 's/^oidc: *{ *issuer: *\([^ ,}]*\).*/\1/p' deploy/helm/qv-business/values-kind.yaml)"
[ "$helm_iss" = "$iss" ] || no "values-kind.yaml oidc.issuer is '$helm_iss', want $iss"
c_kc="$(sed -n 's/^KC=\(.*\)$/\1/p' ci/kind/console.sh)"; c_realm="$(sed -n 's/^CLIENT=[^ ]* REALM=\([^ ]*\)$/\1/p' ci/kind/console.sh)"
grep -qxF 'w issuer "$KC/realms/$REALM"' ci/kind/console.sh || no "console.sh does not write OUT/issuer as \$KC/realms/\$REALM"
[ "$c_kc/realms/$c_realm" = "$iss" ] || no "console.sh's issuer is '$c_kc/realms/$c_realm', want $iss"
s_iss="$(sed -n 's/^ISS=\(.*\)$/\1/p' ci/kind/smoke/console.sh)"
[ "$s_iss" = "$iss" ] || no "smoke/console.sh ISS is '$s_iss', want $iss"

grep -qE "^  keycloak: \[(.*, )?$host(, .*)?\]$" ci/kind/install.sh || no "Keycloak's certificate (install.sh, keycloak:) does not name $host"
grep -qF "rewrite name exact $host keycloak.\$NS_BIZ.svc.cluster.local" ci/kind/up.sh || no "up.sh has no CoreDNS rewrite of $host to the Keycloak Service"
grep -qF "\"$kc\"+path" ci/kind/tools/kindwd/main.go && grep -qF "client(e.kc, \"$host\")" ci/kind/tools/kindwd/main.go || no "kindwd does not dial $kc with TLS name $host"
grep -qF "\"url\": \"$kc\"" loadtest/kind/run.sh && grep -qF "\"tls_server_name\": \"$host\"" loadtest/kind/run.sh || no "loadtest/kind/run.sh does not use $kc with TLS name $host"

[ "$fails" = 0 ] && echo "issuer_test: ok ($iss)" || { echo "issuer_test: $fails failed"; exit 1; }
