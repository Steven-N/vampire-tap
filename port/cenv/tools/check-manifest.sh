#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Verifies port/cenv/MANIFEST.txt consistency against port/cenv/tools/sources.txt,
# .github/workflows/ci.yml, and version invariants. Pass --env to also report
# local toolchain versions against the pinned manifest.
set -eu
C=$(cd "$(dirname "$0")/.." && pwd)
R=$(cd "$C/../.." && pwd)
M="$C/MANIFEST.txt"
S="$C/tools/sources.txt"
CI="$R/.github/workflows/ci.yml"

mget() {
  awk -F'\t' -v k="$1" -v n="$2" '$1 == k && $2 == n { print $3; found=1; exit } END { if (!found) exit 1 }' "$M"
}

[ -f "$M" ] || { echo "check-manifest.sh: missing $M" >&2; exit 1; }

# 1. Well-formed 6-column TSV (excluding comments and blank lines)
bad=$(awk -F'\t' '!/^#/ && NF > 0 && NF != 6 { printf "%d: expected 6 tab-separated columns, got %d\n", NR, NF }' "$M")
if [ -n "$bad" ]; then
  printf 'check-manifest.sh: malformed rows in %s:\n%s\n' "$M" "$bad" >&2
  exit 1
fi

# 2. All 28 archives match tools/sources.txt byte-for-byte
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
awk -F'\t' '$1 == "archive" { print $4 " " $5 " " $6 }' "$M" > "$tmp"
if ! diff -u "$S" "$tmp" >&2; then
  echo "check-manifest.sh: archive rows in MANIFEST.txt differ from tools/sources.txt" >&2
  exit 1
fi
count=$(wc -l < "$tmp" | tr -d ' ')
[ "$count" -eq 28 ] || { echo "check-manifest.sh: expected 28 archives, found $count" >&2; exit 1; }

# 3. VCS version strings match pinned Wireshark / Stratoshark versions and commit
ws_ver=$(mget upstream wireshark)
ss_ver=$(mget config stratoshark_version)
commit=$(mget config vcs_commit)
ws_vcs=$(mget config wireshark_vcs_version)
ss_vcs=$(mget config stratoshark_vcs_version)
[ "$ws_vcs" = "v${ws_ver}-0-g${commit}" ] || {
  echo "check-manifest.sh: wireshark_vcs_version '$ws_vcs' != v${ws_ver}-0-g${commit}" >&2
  exit 1
}
[ "$ss_vcs" = "ssv${ss_ver}-0-g${commit}" ] || {
  echo "check-manifest.sh: stratoshark_vcs_version '$ss_vcs' != ssv${ss_ver}-0-g${commit}" >&2
  exit 1
}

# 4. Blood version matches .github/workflows/ci.yml when checked inside the repo
blood_pin=$(mget tool blood)
if [ -f "$CI" ]; then
  ci_blood=$(sed -n 's/^ *BLOOD_VERSION: *"\([^"]*\)"/\1/p' "$CI" | head -n 1)
  [ "$ci_blood" = "$blood_pin" ] || {
    echo "check-manifest.sh: ci.yml BLOOD_VERSION '$ci_blood' != MANIFEST.txt '$blood_pin'" >&2
    exit 1
  }
fi

if [ "${1:-}" = "--env" ]; then
  for t in blood clang flex bison python3; do
    pin=$(mget tool "$t")
    if command -v "$t" >/dev/null 2>&1; then
      got=$("$t" --version 2>&1 | head -n 1)
    else
      got="missing"
    fi
    printf '%-8s pinned=%-10s local=%s\n' "$t" "$pin" "$got"
  done
fi

echo "manifest ok: wireshark $ws_ver ($ws_vcs), stratoshark $ss_ver ($ss_vcs), $count archives, blood $blood_pin"
