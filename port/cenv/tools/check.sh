#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# check.sh [LIST]: parses every unit of LIST (default units.txt), 10 at a time (JOBS=n).
# Prints the ones that fail; their messages are in tmp/check/.
set -eu
C=$(cd "$(dirname "$0")/.." && pwd); cd "$C" || exit 1
if [ "${1:-}" = -1 ]; then
  n=tmp/check/$(printf '%s' "$2" | tr / %)
  if ./ast.sh -c "$2" > "$n" 2>&1; then
    rm -f "$n"
    printf '%s\n' "$2"
  fi
  exit 0
fi
rm -rf tmp/check; mkdir -p tmp/check
cut -f1 "${1:-units.txt}" | LC_ALL=C sort > tmp/check.list
xargs -P "${JOBS:-10}" -n 1 sh tools/check.sh -1 < tmp/check.list | LC_ALL=C sort > tmp/check.ok
LC_ALL=C comm -23 tmp/check.list tmp/check.ok > tmp/check.fail   # also names the units that never ran
echo "$(wc -l < tmp/check.list | tr -d ' ') units, $(wc -l < tmp/check.fail | tr -d ' ') do not parse"
cat tmp/check.fail
[ ! -s tmp/check.fail ]
