#!/usr/bin/env bash
# Test of ci/tracked-files.sh on fixtures in a scratch git repository: build outputs (found by magic bytes, whatever the name) and large files fail; a PNG,
# text, a Java class and a documented large file pass.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
r="$tmp/r"; git init -q "$r"; : > "$tmp/n"; : > "$tmp/f"
export QV_TRACKED_EXCEPTIONS="$tmp/exc"; : > "$QV_TRACKED_EXCEPTIONS"
# t <ok|fail> <description> <file> <hex bytes> [<total size>]  (the rest is zero bytes)
t() {
  local want="$1" desc="$2" file="$3" hexs="$4" size="${5:-0}" out rc
  mkdir -p "$(dirname "$r/$file")"
  { printf '%b' "$(printf '%s' "$hexs" | sed 's/../\\x&/g')"; } > "$r/$file"
  cur="$(wc -c < "$r/$file" | tr -d ' ')"
  [ "$size" -gt "$cur" ] && head -c $((size - cur)) /dev/zero >> "$r/$file"
  git -C "$r" add -A; out="$(cd "$r" && "$here/tracked-files.sh" 2>&1)"; rc=$?
  echo . >> "$tmp/n"
  if [ "$want" = ok ] && [ "$rc" != 0 ]; then echo . >> "$tmp/f"; echo "FAIL: $desc: failed: $out"; fi
  if [ "$want" = fail ] && [ "$rc" = 0 ]; then echo . >> "$tmp/f"; echo "FAIL: $desc: passed but must fail"; fi
  git -C "$r" rm -q -f --cached "$file" >/dev/null 2>&1; rm -f "$r/$file"
}
t ok   "empty repository content: a text file"         notes.txt 68656c6c6f0a
t ok   "a normal PNG"                                  docs/a.png 89504e470d0a1a0a0000000d49484452 4000
t ok   "a PNG at 400 KB (under the limit)"             docs/big.png 89504e470d0a1a0a 400000
t ok   "a Java class (cafebabe, version 52)"           x/A.class cafebabe00000034 200
t ok   "a three byte file"                             tiny 414243
t fail "a 64-bit Mach-O (arm64) header"                qv-keysets cffaedfe0c000001 4096
t fail "a 64-bit Mach-O under a harmless name"         docs/logo.png cffaedfe0c000001 4096
t fail "a 32-bit Mach-O header"                        a.out feedface00000007 100
t fail "a Mach-O in the other byte order"              b.out cefaedfe 100
t fail "a fat Mach-O (cafebabe, 2 architectures)"      fat cafebabe00000002 100
t fail "an ELF header"                                 bin/tool 7f454c4602010100 100
t fail "an ELF object named .txt"                      notes2.txt 7f454c46 20
t fail "an ar archive (static library)"                lib/libx.a 213c617263683e0a 100
# a PE file: MZ, e_lfanew = 0x40 at offset 0x3c, "PE\0\0" at 0x40
pe="4d5a$(printf '00%.0s' $(seq 1 58))4000000050450000"
t fail "a PE executable"                               win/tool.exe "$pe" 200
t ok   "MZ without a PE signature (not an executable)" odd/mz.txt 4d5a0000 200
t fail "a PEM private key"                            certs/tls.pem 2d2d2d2d2d424547494e2050524956415445204b45592d2d2d2d2d0a
t fail "a PEM EC private key under a harmless name"    docs/notes.txt 2d2d2d2d2d424547494e2045432050524956415445204b45592d2d2d2d2d0a
t ok   "a PEM certificate"                             certs/ca.crt 2d2d2d2d2d424547494e2043455254494649434154452d2d2d2d2d0a
t fail "a hex verdict seed named .key"                 e2e/writeoff-verdict.key 303031313232333334343535363637373838393961616262636364646565666630303131323233333434353536363737383839396161626263636464656566660a
t fail "a file named .seed"                            k/x.seed 303031313232333334343535363637373838393961616262636364646565666630303131323233333434353536363737383839396161626263636464656566660a
t ok   "a hex string in a file not named as a key"     e2e/fixture.txt 303031313232333334343535363637373838393961616262636364646565666630303131323233333434353536363737383839396161626263636464656566660a
t fail "a file over the size limit"                    data/big.bin 00 600000
t ok   "exactly the limit"                             data/limit.bin 00 524288
t fail "over the limit by one byte"                    data/limit1.bin 00 524289
printf 'data/big.bin\tdocumented large file\n' > "$QV_TRACKED_EXCEPTIONS"
t ok   "a large file with a reviewed exception"        data/big.bin 00 600000
t fail "an exception does not cover a Mach-O"          data/big.bin cffaedfe0c000001 600000
printf 'data/gone.bin\tnot tracked any more\n' > "$QV_TRACKED_EXCEPTIONS"
t fail "a stale exception"                             notes.txt 68656c6c6f0a
: > "$QV_TRACKED_EXCEPTIONS"
# range mode: blobs added anywhere in <base>..<head>, even when a later commit removes them (a merge commit would keep them in main's history)
g() { git -C "$r" -c user.name=t -c user.email=t@t -c commit.gpgsign=false "$@"; }
rt() { # rt <ok|fail> <description> <base> <head>
  local out rc; out="$(cd "$r" && "$here/tracked-files.sh" --range "$3..$4" 2>&1)"; rc=$?; echo . >> "$tmp/n"
  if [ "$1" = ok ] && [ "$rc" != 0 ]; then echo . >> "$tmp/f"; echo "FAIL: $2: failed: $out"; fi
  if [ "$1" = fail ] && [ "$rc" = 0 ]; then echo . >> "$tmp/f"; echo "FAIL: $2: passed but must fail"; fi
  if [ "$1" = fail ] && [ "$rc" != 0 ] && ! printf '%s' "$out" | grep -q "added in commit"; then echo . >> "$tmp/f"; echo "FAIL: $2: no commit named: $out"; fi
}
rc_commit() { # rc_commit <message> <file> <hex> <size>: commit a file
  mkdir -p "$(dirname "$r/$2")"; printf '%b' "$(printf '%s' "$3" | sed 's/../\\x&/g')" > "$r/$2"
  [ "$4" -gt "$(wc -c < "$r/$2")" ] && head -c $(($4 - $(wc -c < "$r/$2"))) /dev/zero >> "$r/$2"
  g add -A; g commit -q -m "$1"; }
: > "$QV_TRACKED_EXCEPTIONS"; g checkout -q --orphan hist; g rm -q -rf --cached . >/dev/null 2>&1; rm -rf "$r"/*
rc_commit base base.txt 68656c6c6f0a 0; base="$(g rev-parse HEAD)"
rc_commit "add text" ok.txt 6f6b0a 0; c_ok="$(g rev-parse HEAD)"
rt ok   "range: a clean range" "$base" "$c_ok"
rc_commit "add elf" bin/tool 7f454c4602010100 100; g rm -q bin/tool; g commit -q -m "remove elf"; c_elf="$(g rev-parse HEAD)"
rt fail "range: an ELF added then removed" "$base" "$c_elf"
rc_commit "add macho" qv-keysets cffaedfe0c000001 4096; g rm -q qv-keysets; g commit -q -m "remove macho"; c_macho="$(g rev-parse HEAD)"
rt fail "range: a Mach-O added then removed" "$c_elf" "$c_macho"
rc_commit "add big" data/big.bin 00 600000; g rm -q data/big.bin; g commit -q -m "remove big"; c_big="$(g rev-parse HEAD)"
rt fail "range: a large file added then removed" "$c_macho" "$c_big"
printf 'data/big.bin\tdocumented large file\n' > "$QV_TRACKED_EXCEPTIONS"
rt ok   "range: a large file with an exception" "$c_macho" "$c_big"
: > "$QV_TRACKED_EXCEPTIONS"
rc_commit "add small" s.txt 73 0; c_small="$(g rev-parse HEAD)"
rt ok   "range: a clean range after the bad ones (base past them)" "$c_big" "$c_small"
g checkout -q -b side "$base"; rc_commit "side elf" side.bin 7f454c46 20; g rm -q side.bin; g commit -q -m "side remove"
g checkout -q hist; g merge -q --no-ff -m "merge side" side >/dev/null 2>&1; c_merge="$(g rev-parse HEAD)"
rt fail "range: a bad blob on a merged side branch" "$c_small" "$c_merge"
# the real tree
echo . >> "$tmp/n"; (cd "$here/.." && QV_TRACKED_EXCEPTIONS="$here/tracked-files-exceptions" "$here/tracked-files.sh" > "$tmp/real" 2>&1) || { echo . >> "$tmp/f"; echo "FAIL: this repository does not pass: $(cat "$tmp/real")"; }
total="$(wc -l < "$tmp/n" | tr -d ' ')"; fails="$(wc -l < "$tmp/f" | tr -d ' ')"
echo "tracked-files_test: $((total - fails))/$total checks passed"
[ "$fails" = 0 ]
