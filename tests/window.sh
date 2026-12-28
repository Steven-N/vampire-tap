#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Runs the whole program without a screen, and compares what can be read in the main window with what tshark prints:
# the rows on the first and the last page, those behind a filter that was typed, the details and the bytes of a packet.
#
#   sh tests/window.sh CAPTURE...
#
# WINDOW and TSHARK say what to run: `WINDOW="./vamptap --script"`, `TSHARK=tshark`. What differs stays in OUT.
set -u

here=$(cd "$(dirname "$0")" && pwd)
WINDOW=${WINDOW:-$here/../out/vamptap --script}
TSHARK=${TSHARK:-tshark}
OUT=${OUT:-$(mktemp -d)}
export WIRESHARK_CONFIG_DIR=$OUT/config TZ=UTC
all=0
for f in "$@"; do
  o=$OUT/$(basename "$f" | tr -c 'A-Za-z0-9\n' _); said=
  # The window gives cells between tabs, tshark puts spaces and arrows between them.
  cells() { sed "s/ *	 */	/g; s/^ *//; s/ *\$//; s/	[→←]	/	/"; }
  same() {
    if [ -s "$o.$1.window" ] && cmp -s "$o.$1.window" "$o.$1.tshark"; then rm "$o.$1.window" "$o.$1.tshark"; said="$said $1"; else all=1; said="$said $1:DIFFERS"; fi
  }
  # Rows that are still our own, not the library's, begin with `~` and so never compare equal.
  rows() { grep . | sed 's/^[> ]//' | cells; }
  list() { # NAME: the rows in NAME.window are looked for in the whole list of tshark, by their numbers.
    cut -f1 "$o.$1.window" > "$o.numbers"
    awk -F'\t' 'NR == FNR { want[$1] = 1; next } $1 in want' "$o.numbers" - > "$o.$1.tshark"; rm "$o.numbers"
  }
  $TSHARK -2 -r "$f" -T tabs 2>/dev/null | cells > "$o.all"
  count=$(grep -c . "$o.all")
  # The protocol of the packet in the middle is a filter that keeps some and drops some.
  filter=$($TSHARK -r "$f" -T fields -e frame.protocols 2>/dev/null | awk -F: '{ v[NR] = $NF } END { print v[int((NR + 1) / 2)] }')
  { echo "size 1280 820"; echo "print rows"; echo "key End"; echo "print bytes"; echo "print rows"; echo "print details"
    echo "key cmd+/"; echo "type $filter"; echo "key Enter"; echo "print rows"; } > "$o.steps"
  # shellcheck disable=SC2086
  $WINDOW "$o.steps" "$f" 2>/dev/null > "$o.said"
  awk -v o="$o" '
    BEGIN { part = "first" }
    part == "first" && /^0000  / { part = "bytes" }
    part == "bytes" && !/^[0-9a-f]+  / { part = "last" }
    part == "last" && /^Frame [0-9]+: / { part = "details" }
    part == "details" && /^[> ~]?[0-9]+\t/ { part = "filter" }
    { print > (o "." part ".raw") }' "$o.said"
  for p in first last filter; do [ -f "$o.$p.raw" ] && rows < "$o.$p.raw" > "$o.$p.window"; done
  for p in first last; do list $p < "$o.all"; same $p; done
  $TSHARK -2 -r "$f" -Y "$filter" -T tabs 2>/dev/null | cells | list filter; same filter
  # tshark counts the last packet shown by its own filter, and has no colouring rules.
  plain() { grep -v '^ *\[Coloring Rule \|^ *\[Time delta from previous displayed'; }
  plain < "$o.details.raw" > "$o.details.window"
  $TSHARK -2 -r "$f" -V -Y "frame.number == $count" 2>/dev/null | plain | sed '$d' > "$o.details.tshark"; same details
  $TSHARK -2 -r "$f" -x -Y "frame.number == $count" 2>/dev/null | sed '/^Packet (.*:$/d; /^$/,$d; s/^\([0-9a-f]*\)  \(.\{47\}\).*/\1 \2/; s/ *$//' > "$o.bytes.tshark"
  sed 's/   */ /; s/ *$//' "$o.bytes.raw" > "$o.bytes.window"; same bytes
  rm -f "$o".*.raw "$o.all" "$o.steps" "$o.said"
  echo "$(basename "$f"):$said"
done
[ $all = 0 ] || echo "What differs is in $OUT."
exit $all
