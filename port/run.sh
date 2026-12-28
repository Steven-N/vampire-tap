#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Translates C files: run.sh OUT UNITS. UNITS lists paths as in cenv/units.txt, one on each line.
# Trees are kept nowhere: they are large and clang makes them quickly.
set -eu
if [ $# -lt 2 ]; then
  echo "usage: run.sh OUT UNITS" >&2
  exit 2
fi
out=$1 units=$2
here=$(cd "$(dirname "$0")" && pwd)
CENV=${CENV:-$VT_REF/cenv}
PORT=${PORT:-$VT_REF/port}
VT_RT=${VT_RT:-$here/../src/rt}
[ -f "$units" ] || { echo "run.sh: units list not found: $units" >&2; exit 2; }
[ -f "$CENV/ast.sh" ] || { echo "run.sh: ast.sh not found: $CENV/ast.sh" >&2; exit 2; }
[ -x "$PORT" ] || { echo "run.sh: translator not executable: $PORT" >&2; exit 2; }
mkdir -p "$out"
faildir=$(mktemp -d "$out/.fail.XXXXXX")
export PORT VT_RT CENV out faildir
# to stop this run and nothing else: kill $(cat OUT/.pid)
echo $$ > "$out/.pid"
cat > "$out/.one.sh" <<'X'
set -u
u=${1:-}
[ -n "$u" ] || exit 0
n=$(printf '%s' "$u" | sed 's|^epan/dissectors/||; s|\.[a-z]*$||; s|[^A-Za-z0-9]|_|g')
t=$(mktemp "$out/.tree.XXXXXX") || {
  printf '%s: mktemp failed\n' "$u" >&2
  printf '%s\tmktemp\t1\t%s\n' "$u" "$out/$n.err" > "$faildir/$n.$$"
  exit 1
}
rc=0
sh "$CENV/ast.sh" "$u" > "$t" 2> "$out/$n.err" || rc=$?
if [ "$rc" -ne 0 ]; then
  printf '%s: clang failed (exit %d)\n' "$u" "$rc" >&2
  printf '%s\tclang\t%d\t%s\n' "$u" "$rc" "$out/$n.err" > "$faildir/$n.$$"
  rm -f "$t" "$out/$n.blood" "$out/$n.link" "$out/$n.ro" "$out/$n.rw"
  exit 1
fi
rc=0
"$PORT" unit "$t" "$n" "$u" "$out/$n" 2>> "$out/$n.err" || rc=$?
rm -f "$t"
if [ "$rc" -ne 0 ] || [ ! -s "$out/$n.blood" ] || [ ! -s "$out/$n.link" ]; then
  [ "$rc" -ne 0 ] || rc=1
  printf '%s: port failed (exit %d)\n' "$u" "$rc" >&2
  printf '%s\tport\t%d\t%s\n' "$u" "$rc" "$out/$n.err" > "$faildir/$n.$$"
  rm -f "$out/$n.blood" "$out/$n.link" "$out/$n.ro" "$out/$n.rw"
  exit 1
fi
[ -s "$out/$n.err" ] || rm -f "$out/$n.err"
X
if [ ! -s "$units" ]; then
  rm -rf "$faildir"
  exit 0
fi
xargs -P "${JOBS:-6}" -n 1 sh "$out/.one.sh" < "$units" &
x=$!
trap 'kill "$x" 2>/dev/null || true; rm -rf "$faildir"; exit 143' TERM INT
status=0
wait "$x" || status=$?
failed=0
for f in "$faildir"/*; do
  [ -e "$f" ] || continue
  failed=$((failed + 1))
done
if [ "$failed" -gt 0 ]; then
  printf 'run.sh: %d unit(s) failed:\n' "$failed" >&2
  for f in "$faildir"/*; do
    [ -e "$f" ] || continue
    IFS='	' read -r fu fstage frc ferr < "$f"
    printf '  %s (%s exit %s; log: %s)\n' "$fu" "$fstage" "$frc" "$ferr" >&2
  done
  rm -rf "$faildir"
  exit 1
fi
rm -rf "$faildir"
if [ "$status" -ne 0 ]; then
  printf 'run.sh: xargs failed (exit %d)\n' "$status" >&2
  exit "$status"
fi
