#!/usr/bin/env bash
# Guards of kind-console (ci/kind/console.sh) that need no cluster; CI runs it before kind-up, and the smoke case `console` checks the same at run time
# (no password in any output, argv or ConfigMap).
#   - the password rule, by grep (perl): no line of console.sh or smoke/console.sh may put a password on a command line or the output: no xtrace, no
#     command substitution that reads a password file, no `password=` form field with an inline value, no jq --arg/--argjson of a password variable,
#     no `read` into one, no echo/printf/log of one, no jq that selects .password without a redirect, no cat of a password file to the output.
#     It must fail on each deliberately broken copy (one per rule), so the rule cannot pass by matching nothing
#   - the interface: missing inputs, a wildcard, a fragment, a relative or non-http redirect and a bad org are refused before anything touches a cluster
#   usage: ci/kind/console_test.sh [FILE ...]   (default: ci/kind/console.sh ci/kind/smoke/console.sh)
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
fails=0 n=0
ok() { n=$((n + 1)); }
no() { n=$((n + 1)); fails=$((fails + 1)); echo "FAIL: $*"; }

# pw_lint FILE: prints every offending line as FILE:LINE: rule: text; exit 1 when there is one
pw_lint() {
  perl -ne '
    next if /^\s*#/;
    my @r = (
      [qr/\bset\s+-[a-wyz]*x|\bset\s+-o\s+xtrace|\bbash\s+-[a-wyz]*x|BASH_XTRACEFD/, "xtrace prints every expanded command"],
      [qr/\$\(\s*(?:<|(?:cat|head|tail|tr|sed|awk|jq|base64|openssl|cut)\b)[^)]*(?:pwf|users\.json|kc-admin|\.user\b|\.entry\b)|`[^`]*(?:pwf|users\.json|kc-admin)/, "command substitution reads a password file"],
      [qr/password=/, "a password form field with an inline value (use password\@FILE)"],
      [qr/--arg(?:json)?\s+\w+\s+"?\$\{?(?!\w*pwf\b)\w*(?:pw|pass|secret)\w*/i, "a password variable in jq argv"],
      [qr/\bread\b[^;|&]*\s\w*(?:pw|pass)\w*/i, "read into a password variable"],
      [qr/\b(?:echo|printf|log|changed|bad)\b[^#]*\$\{?(?!\w*pwf\b|PWD\b)\w*(?:pw|pass)\w*/i, "a password variable printed"],
      [qr/\bjq\b(?!.*>\s*["\/\$]).*\.password\b/, "jq selects .password without a redirect to a file"],
      [qr/\bcat\b[^|>]*pwf\b(?![^|>]*[|>])/, "a password file to the output"],
    );
    for my $r (@r) { if ($_ =~ $r->[0]) { chomp; print "$ARGV:$.: $r->[1]: $_\n"; $bad = 1; } }
    close ARGV if eof;
    END { exit($bad ? 1 : 0) }
  ' "$@"
}

files=("$@"); [ ${#files[@]} -gt 0 ] || files=(ci/kind/console.sh ci/kind/smoke/console.sh)
if out="$(pw_lint "${files[@]}")"; then ok; else no "the password rule:"; printf '%s\n' "$out"; fi

# each broken copy (one line added after the admin token) must be caught
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
broken=(
  'echo "admin: $(cat "$T/kc-admin")"'
  'curl -sS --data-urlencode "password=$(cat "$pwf")" "$KC"'
  'set -x'
  'jq -n --arg p "$pw" "{p:\$p}"'
  "jq -r '.[0].password' \"\$OUT/users.json\""
  'log "password $pw"'
  'cat "$pwf"'
  'read -r pw < "$pwf"'
)
i=0
for b in "${broken[@]}"; do
  i=$((i + 1))
  B="$b" awk '{print} /^kc\(\) /{print ENVIRON["B"]}' ci/kind/console.sh > "$t/broken-$i.sh"
  grep -qxF -- "$b" "$t/broken-$i.sh" || { no "broken copy $i: the line was not inserted"; continue; }
  if pw_lint "$t/broken-$i.sh" > /dev/null; then no "broken copy $i passed the password rule: $b"; else ok; fi
done

# the interface: refused with exit 2 and the message, before lib.sh (no cluster, no work dir)
refused() { local name="$1" want="$2" out rc; shift 2
  out="$(QV_KIND_NAME=qv-kind-consoletest ci/kind/console.sh "$@" 2>&1)"; rc=$?
  if [ $rc = 2 ] && grep -qF -- "$want" <<< "$out"; then ok; else no "$name: rc $rc: $out"; fi; }
refused "no inputs" "usage:"
refused "no org" "usage:" --redirects http://localhost:5173/cb --out "$t/o"
refused "no out" "usage:" --redirects http://localhost:5173/cb --org t1
refused "wildcard" "without wildcard" --redirects 'http://localhost:5173/*' --org t1 --out "$t/o"
refused "wildcard host" "without wildcard" --redirects 'https://*.example.test/cb' --org t1 --out "$t/o"
refused "fragment" "without wildcard" --redirects 'http://localhost:5173/cb#x' --org t1 --out "$t/o"
refused "relative" "without wildcard" --redirects '/cb' --org t1 --out "$t/o"
refused "not http" "without wildcard" --redirects 'javascript:alert(1)' --org t1 --out "$t/o"
refused "one bad of two" "without wildcard" --redirects 'http://localhost:5173/cb,http://localhost:*/cb' --org t1 --out "$t/o"
refused "org" "--org must be" --redirects http://localhost:5173/cb --org 'a b' --out "$t/o"
refused "unknown flag" "usage:" --redirect http://localhost:5173/cb
[ ! -e "$t/o" ] && [ ! -e ci/kind/.work/qv-kind-consoletest ] && ok || no "a refused run made a directory"
rm -rf ci/kind/.work/qv-kind-consoletest

echo "console_test: $((n - fails))/$n ok"
[ "$fails" = 0 ]
