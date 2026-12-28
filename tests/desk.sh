#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Compares what the desk answers with what tshark prints: the packet list, the list behind a filter, all details, and reports.
#
#   sh tests/desk.sh CAPTURE...
#
# DESK and TSHARK say what to run: `DESK="out/vamptap --desk"`, `TSHARK=tshark`. JOBS captures at a time.
# What differs stays in OUT, two files for each question: `.desk` and `.tshark`.
# (NAME) in the answer means that neither side printed anything: nothing was compared.
set -u

here=$(cd "$(dirname "$0")" && pwd)
DESK=${DESK:-$here/../out/vamptap --desk}
TSHARK=${TSHARK:-tshark}
OUT=${OUT:-$(mktemp -d)}
export DESK TSHARK OUT TZ=UTC
export WIRESHARK_CONFIG_DIR=$OUT/config

# One capture. Its lines are printed together, so that several can run at once.
if [ "${1:-}" = --one ]; then
  f=$2; n=$(basename "$f" | tr -c 'A-Za-z0-9\n' _); o=$OUT/$n
  wrong=0; said=
  # The desk gives cells between tabs, tshark puts spaces and arrows between them.
  cells() { sed "s/ *	 */	/g; s/^ *//; s/ *\$//; s/	[→←]	/	/"; }
  same() { # NAME: compares $o.NAME.desk with $o.NAME.tshark
    if ! [ -s "$o.$1.desk" ] && ! [ -s "$o.$1.tshark" ]; then rm "$o.$1.desk" "$o.$1.tshark"; said="$said ($1)"
    elif cmp -s "$o.$1.desk" "$o.$1.tshark"; then rm "$o.$1.desk" "$o.$1.tshark"; said="$said $1"
    else wrong=$((wrong + 1)); said="$said $1:DIFFERS"; fi
  }
  $DESK "$f" lines | cells > "$o.list.desk"
  # `frame` is true for all packets. Some protocols write more when there is a tree, as there always is for a window's colours.
  $TSHARK -2 -r "$f" -Y frame -T tabs 2>/dev/null | cells > "$o.list.tshark"
  count=$(grep -c . "$o.list.tshark")
  same list

  # The protocol of the packet in the middle is a filter that keeps some and drops some.
  filter=$($TSHARK -r "$f" -T fields -e frame.protocols 2>/dev/null | awk -F: '{ v[NR] = $NF } END { print v[int((NR + 1) / 2)] }')
  if [ -n "$filter" ]; then
    $DESK "$f" filter "$filter" lines | cells > "$o.filter.desk"
    $TSHARK -2 -r "$f" -Y "$filter" -T tabs 2>/dev/null | cells > "$o.filter.tshark"
    same filter
  fi

  # The details of the first 60 packets. Only a window has colouring rules.
  want=; i=1; while [ $i -le 60 ] && [ $i -le "$count" ]; do want="$want tree $i"; i=$((i + 1)); done
  # shellcheck disable=SC2086
  $DESK "$f" $want | grep -v '^ *\[Coloring Rule ' > "$o.details.desk"
  $TSHARK -2 -r "$f" -V -c 60 2>/dev/null > "$o.details.tshark"
  same details
  # Reports. The two print the same numbers in different forms; both are brought into a third one.
  # shellcheck disable=SC2016
  size='function size(n) { if (n >= 1e13) return int(n / 1e12) " TB"; if (n >= 1e10) return int(n / 1e9) " GB"; if (n >= 1e7) return int(n / 1e6) " MB"; if (n >= 1e4) return int(n / 1e3) " kB"; return n " bytes" }'
  squeeze() { tr -s "\t " " " | sed -e "s/^ //" -e "s/ \$//"; }
  for t in eth ip ipv6 tcp udp; do
    $DESK "$f" watch "conv,$t" | awk -F"\t" "$size"'NR > 1 && !/^= / {
      if (NF >= 17) { a = $1 ":" $2; b = $3 ":" $4; i = 4 } else { a = $1; b = $2; i = 2 }
      printf "%s <-> %s %d %s %d %s %d %s %.9f %.4f\n", a, b, $(i + 8), size($(i + 9)), $(i + 6), size($(i + 7)), $(i + 1), size($(i + 2)), $(i + 10), $(i + 11) }' | sort > "$o.conv_$t.desk"
    $TSHARK -n -2 -q -r "$f" -z "conv,$t" 2>/dev/null | grep "<->" | squeeze | sort > "$o.conv_$t.tshark"
    same "conv_$t"
    $DESK "$f" watch "endpoints,$t" | awk -F"\t" "$size"'NR > 1 && !/^= / {
      if (NF == 10) { a = $1 " " $2; i = 2 } else { a = $1; i = 1 }
      print a, $(i + 1), size($(i + 2)), $(i + 5), size($(i + 6)), $(i + 7), size($(i + 8)) }' | sort > "$o.ends_$t.desk"
    $TSHARK -n -2 -q -r "$f" -z "endpoints,$t" 2>/dev/null | grep -v "^===\|^Filter:\|Endpoints\|| Packets |" | squeeze | sort > "$o.ends_$t.tshark"
    same "ends_$t"
  done
  for t in plen ip_hosts http dns; do
    $DESK "$f" watch "$t,tree" | sed 1d | squeeze > "$o.${t}_tree.desk"
    $TSHARK -2 -q -r "$f" -z "$t,tree" 2>/dev/null | awk "/^---/ { on = 1; next } on && NF" | squeeze > "$o.${t}_tree.tshark"
    same "${t}_tree"
  done
  # A protocol directly inside itself: a window counts it with the outer one (find_stat_node in ui/proto_hier_stats.c),
  # tshark on a line of its own, which is left out here.
  $DESK "$f" hidden watch io,phs | awk -F"\t" 'NR > 1 { match($0, /^ */); print RLENGTH / 2, $NF, $3 }' > "$o.phs.desk"
  $TSHARK -2 -q -r "$f" -z io,phs 2>/dev/null | awk '/ frames:/ { match($0, /^ */); n = $2; sub("frames:", "", n); d = RLENGTH / 2; name[d] = $1; if (d > 0 && name[d - 1] == $1) next; print d, $1, n }' > "$o.phs.tshark"
  same phs
  $DESK "$f" watch expert | awk -F"\t" 'NR > 1 && !/^ / { sub(/\\n.*/, "", $2); print $1, $5, $3, $4, $2 }' | squeeze | sort > "$o.expert.desk"
  $TSHARK -2 -q -r "$f" -z expert 2>/dev/null | awk '/^[A-Z][a-z]* \([0-9]+\)/ { s = $1; sub(/s$/, "", s); if (s == "Warn") s = "Warning"; next } /^ +[0-9]/ { print s, $0 }' | squeeze | sort > "$o.expert.tshark"
  same expert
  for t in tcp udp; do
    [ -n "$($TSHARK -r "$f" -Y $t 2>/dev/null | head -1)" ] || continue
    $DESK "$f" watch "follow,$t,ascii,0" > "$o.follow_$t.desk"
    $TSHARK -2 -q -r "$f" -z "follow,$t,ascii,0" 2>/dev/null | grep -v "^===\|^Follow: " | sed 1d > "$o.follow_$t.tshark"
    same "follow_$t"
  done
  echo "$(basename "$f"), $count packets:$said"
  exit $wrong
fi

[ $# -gt 0 ] || { echo "usage: sh tests/desk.sh CAPTURE..."; exit 2; }
mkdir -p "$WIRESHARK_CONFIG_DIR"
# The columns that tshark has; a window has one more.
echo 'gui.column.format: "No.","%m","Time","%t","Source","%s","Destination","%d","Protocol","%p","Length","%L","Info","%i"' > "$WIRESHARK_CONFIG_DIR/preferences"
for f; do printf '%s\0' "$f"; done | xargs -0 -n 1 -P "${JOBS:-4}" sh "$0" --one > "$OUT/said"
sort "$OUT/said"
if grep -q DIFFERS "$OUT/said"; then echo "see $OUT"; exit 1; fi
echo "all the same"
