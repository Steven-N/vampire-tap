#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Sorting gives the same order on one core as on all, for every column of a window and some more.
#
#   sh tests/desk_sort.sh CAPTURE...
#
# DESK and OUT are as in tests/desk.sh. A capture needs some hundred packets: fewer are not shared out.
set -u

here=$(cd "$(dirname "$0")" && pwd)
DESK=${DESK:-$here/../out/vamptap --desk}
OUT=${OUT:-$(mktemp -d)}
export TZ=UTC
[ $# -gt 0 ] || { echo "usage: sh tests/desk_sort.sh CAPTURE..."; exit 2; }
mkdir -p "$OUT/config"
# From the eighth on: columns that depend on the packets shown before, and columns of the user.
echo 'gui.column.format: "No.","%m","Time","%t","Source","%s","Destination","%d","Protocol","%p","Length","%L","Info","%i","Shown","%Rt","Bytes","%B","Number","%md","Delta","%Gt","Before","%Cus:frame.time_delta_displayed:0:R","Port","%Cus:tcp.srcport or udp.srcport:0:R"' > "$OUT/config/preferences"
columns="0 1 2 3 4 5 6 7 8 9 10 11 12"
wrong=0
for f; do
  b=$OUT/$(basename "$f"); all="lines"
  for n in $columns; do all="$all sort $n down lines sort $n lines"; done
  # Each has its own settings: two programs do not write into one folder.
  for cores in 1 8; do
    cp -R "$OUT/config" "$b.config.$cores"
    WIRESHARK_CONFIG_DIR=$b.config.$cores VAMPTAP_CORES=$cores $DESK "$f" $all filter ip $all 2> "$b.err.$cores" > "$b.$cores" &
  done
  wait
  size=$(wc -l < "$b.1")
  # The shown orders, one for each part that differs: a sort that did nothing would give one.
  count=$(capinfos -Mrc "$f" | awk 'END { print $NF }')
  orders=$(awk -F"\t" -v per="$count" 'NR <= per * 27 { o = o " " $1; if (NR % per == 0) { print o; o = "" } }' "$b.1" | sort -u | wc -l)
  if [ "$orders" -gt 5 ] && cmp -s "$b.1" "$b.8"; then echo "$(basename "$f"): the same, $((orders)) orders, $((size)) lines"
  else wrong=1; echo "$(basename "$f"): DIFFERS or not sorted, see $b.1 and $b.8"; fi
done
[ $wrong = 0 ] && echo "all the same"
exit $wrong
