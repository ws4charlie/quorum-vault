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
refused "wildcard" "is not an absolute" --redirects 'http://localhost:5173/*' --org t1 --out "$t/o"
refused "wildcard host" "is not an absolute" --redirects 'https://*.example.test/cb' --org t1 --out "$t/o"
refused "fragment" "is not an absolute" --redirects 'http://localhost:5173/cb#x' --org t1 --out "$t/o"
refused "relative" "is not an absolute" --redirects '/cb' --org t1 --out "$t/o"
refused "not http" "is not an absolute" --redirects 'javascript:alert(1)' --org t1 --out "$t/o"
refused "one bad of two" "is not an absolute" --redirects 'http://localhost:5173/cb,http://localhost:*/cb' --org t1 --out "$t/o"
refused "http to another host" "http only for localhost" --redirects 'http://console.test/cb' --org t1 --out "$t/o"
refused "http to a name with localhost in it" "http only for localhost" --redirects 'http://localhost.evil.test/cb' --org t1 --out "$t/o"
refused "upper-case host" "lower-case host" --redirects 'https://Console.test/cb' --org t1 --out "$t/o"
refused "port 0" "port must be 1-65535" --redirects 'http://localhost:0/cb' --org t1 --out "$t/o"
refused "port 65536" "port must be 1-65535" --redirects 'https://console.test:65536/cb' --org t1 --out "$t/o"
refused "org" "--org must be" --redirects http://localhost:5173/cb --org 'a b' --out "$t/o"
refused "unknown flag" "usage:" --redirect http://localhost:5173/cb
[ ! -e "$t/o" ] && [ ! -e ci/kind/.work/qv-kind-consoletest ] && ok || no "a refused run made a directory"
# OUT: an existing directory is used only if it is 0700 and holds only this tool's files; never in the repository unless git ignores it
mkdir -p "$t/loose" "$t/foreign" "$t/mine"; chmod 755 "$t/loose"; chmod 700 "$t/foreign" "$t/mine"; : > "$t/foreign/notes.txt"; : > "$t/mine/issuer"; : > "$t/file"
refused "OUT 0755" "chmod 700 it first" --redirects http://localhost:5173/cb --org t1 --out "$t/loose"
[ "$(ls -ld "$t/loose" | cut -c1-10)" = drwxr-xr-x ] && ok || no "a refused OUT was chmodded"
refused "OUT with another file" "not this tool's" --redirects http://localhost:5173/cb --org t1 --out "$t/foreign"
refused "OUT a file" "not a directory" --redirects http://localhost:5173/cb --org t1 --out "$t/file"
refused "OUT in the repository" "inside the repository" --redirects http://localhost:5173/cb --org t1 --out ci/kind/console-out-test
refused "OUT is the repository" "inside the repository" --redirects http://localhost:5173/cb --org t1 --out "$PWD"
[ ! -e ci/kind/console-out-test ] && ok || no "a refused OUT in the repository was made"
# accepted inputs get past the checks to the lane (none is up under this name): "no lane secrets", exit 1, and OUT not made
passes() { local name="$1" out rc; shift
  out="$(QV_KIND_NAME=qv-kind-consoletest ci/kind/console.sh "$@" 2>&1)"; rc=$?
  if [ $rc = 1 ] && grep -qF "no lane secrets" <<< "$out"; then ok; else no "$name: rc $rc: $out"; fi; }
passes "local http and https" --redirects 'http://localhost:5173/cb,http://127.0.0.1:3000/a/b,http://[::1]:8080/cb,https://console.test:443/cb' --org t1 --out "$t/new"
passes "OUT with this tool's files" --redirects http://localhost:5173/cb --org t1 --out "$t/mine"
if git -C ci/kind rev-parse --show-toplevel > /dev/null 2>&1; then
  passes "OUT ignored by git" --redirects http://localhost:5173/cb --org t1 --out ci/kind/.work/qv-kind-consoletest/out
else
  # git cannot read this checkout (a worktree mounted into a container): console.sh fails closed, every OUT inside it is refused
  refused "OUT in the repository, git unreadable" "inside the repository" --redirects http://localhost:5173/cb --org t1 --out ci/kind/.work/qv-kind-consoletest/out
fi
[ ! -e "$t/new" ] && [ ! -e ci/kind/.work/qv-kind-consoletest/out ] && ok || no "a run that stopped before the lane made OUT"
rm -rf ci/kind/.work/qv-kind-consoletest
# the Makefile unexports the three before its first $(shell): make 4.4 expands exported variables into the environment of a parse-time $(shell), so a
# later unexport let `$(shell ...)` in ORG run on the CI runner's make 4.4.1 (KC2 r3) while make 3.81 passed
u="$(grep -n '^unexport REDIRECTS ORG OUT$' Makefile | head -1 | cut -d: -f1)"; f="$(grep -n '\$(shell' Makefile | grep -v '^[0-9]*:[[:space:]]*#' | head -1 | cut -d: -f1)"
[ -n "$u" ] && { [ -z "$f" ] || [ "$u" -lt "$f" ]; } && ok || no "Makefile: 'unexport REDIRECTS ORG OUT' must come before the first \$(shell (line ${u:-none} vs ${f:-none})"
# make kind-console: a quote, $( or backquote in a value is text, never run (by make or the shell); the org is then refused by console.sh
mrc=0; mout="$(make -s kind-console REDIRECTS=http://localhost:5173/cb OUT="$t/m" ORG="x\"\$(shell touch $t/pwned-make)\`touch $t/pwned-sh\`'\$(touch $t/pwned-sh2)" 2>&1)" || mrc=$?
[ ! -e "$t/pwned-make" ] && [ ! -e "$t/pwned-sh" ] && [ ! -e "$t/pwned-sh2" ] && grep -qF -- "--org must be" <<< "$mout" && ok || no "make kind-console ran a value or lost it: rc $mrc: $mout; $(ls "$t" | grep pwned)"

echo "console_test: $((n - fails))/$n ok"
[ "$fails" = 0 ]
