#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Opens windows by their place in the menus, without a screen, and looks for everything tshark prints in the same report
# in what the window's own Copy gives: tests/menus/counters.tsv has a line for each entry (the place, the argument of `tshark -z`,
# the capture).
#
#   sh tests/menus.sh [WORDS]          only the entries with these words
#
# WINDOW and TSHARK say what to run, CORPUS where the captures are. An empty report proves nothing and is not counted as good.
set -u

here=$(cd "$(dirname "$0")" && pwd)
WINDOW=${WINDOW:-$here/../out/vamptap --script}
TSHARK=${TSHARK:-tshark}
CORPUS=${CORPUS:-${VT_REF:-}/corpus/cap}
OUT=${OUT:-$(mktemp -d)}
JOBS=${JOBS:-1}
export WIRESHARK_CONFIG_DIR=$OUT/config TZ=UTC
mkdir -p "$OUT/config"
tab=$(printf '\t')

# Every line of tshark with a number, cut where two spaces are: are all its parts in one row of the window?
cat > "$OUT/look.awk" <<'AWK'
FNR == 1 { file++ }
file == 1 {
  n = split($0, c, /\t|  +/); row = "\t"
  for (i = 1; i <= n; i++) { gsub(/^ +| +$/, "", c[i]); row = row c[i] "\t" }
  if (!(row in seen)) { seen[row] = 1; rows[++many] = row; }
  next
}
/^[=| -]*$/ || /: *$/ || !/[0-9]/ || /\|0 *\| *$/ { next }
{
  gsub(/\|/, "  "); gsub(/^ +| +$/, ""); n = split($0, c, /  +/); if (n < 2) next
  found = 0
  for (r = 1; r <= many && !found; r++) {
    rest = rows[r]; found = 1
    for (i = 1; i <= n; i++) { at = index(rest, "\t" c[i] "\t"); if (!at) { found = 0; break } rest = substr(rest, 1, at) substr(rest, at + length(c[i]) + 2) }
  }
  if (found) good++; else { bad++; if (bad < 4) { gsub(/  +/, " | "); lost = lost " / " $0 } }
}
END { if (bad) print "DIFFERS\t" good + 0 " same, " bad " not:" lost; else if (good) print "same\t" good; else print "EMPTY\tnothing to compare" }
AWK

one() { # NUMBER PLACE REPORT CAPTURE
  o=$OUT/$1
  "$TSHARK" -n -q -r "$CORPUS/$4" -z "$3" 2>/dev/null > "$o.tshark"
  printf '%s\n' "run $2" "win counters" "shot $o.png" "print faults" "click Copy" "click as Plain text" "print copied" > "$o.steps"
  # shellcheck disable=SC2086
  $WINDOW "$o.steps" -n "$CORPUS/$4" 2> "$o.said" > "$o.window"
  printf '%s\t%s\t%s\n' "$2" "$4" "$(awk -f "$OUT/look.awk" "$o.window" "$o.tshark")" > "$o.is"
}

grep -v '^#' "$here/menus/counters.tsv" | grep -F -- "${1:-$tab}" > "$OUT/list"
n=0; while IFS=$tab read -r place report capture; do
  n=$((n + 1)); one "$(printf %03d $n)" "$place" "$report" "$capture" &
  [ $((n % JOBS)) = 0 ] && wait
done < "$OUT/list"
wait
cat "$OUT"/*.is | grep -v "${tab}same$tab"
good=$(cat "$OUT"/*.is | grep -c "${tab}same$tab")
echo "$good of $n the same. The texts are in $OUT."
[ "$good" = "$n" ]
