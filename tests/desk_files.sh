#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Compares the files that the desk writes with those of tshark, editcap and mergecap: save as, export and merge.
#
#   sh tests/desk_files.sh CAPTURE...
#
# DESK, JOBS and OUT are as in tests/desk.sh; TOOLS is the folder of tshark, editcap and mergecap, if they are not in PATH.
# Exports as text begin each summary with the names of the columns, which tshark does not: those lines are left out.
set -u

here=$(cd "$(dirname "$0")" && pwd)
DESK=${DESK:-$here/../out/vamptap --desk}
OUT=${OUT:-$(mktemp -d)}
PATH=${TOOLS:-$here}:$PATH
export DESK PATH OUT TZ=UTC
export WIRESHARK_CONFIG_DIR=$OUT/config

if [ "${1:-}" = --one ]; then
  f=$2; n=$(basename "$f" | tr -c 'A-Za-z0-9\n' _); o=$OUT/$n; wrong=0; said=
  same() { # NAME: compares $o.NAME.desk with $o.NAME.tool
    if ! [ -s "$o.$1.tool" ]; then said="$said ($1)"
    elif cmp -s "$o.$1.desk" "$o.$1.tool"; then rm "$o.$1.desk" "$o.$1.tool"; said="$said $1"
    else wrong=$((wrong + 1)); said="$said $1:DIFFERS"; fi
  }
  # tshark puts an empty line behind the last packet, a window puts it only between two.
  ends() { sed -e "s/ *\$//" | sed -e :a -e "/^\\n*\$/{\$d;N;ba" -e "}"; }
  # The bytes of a file differ in the name of the program that wrote it.
  within() { for e in desk tool; do { capinfos -M "$o.$1.$e" | grep -v "^File name\|^File size\|^SHA\|^Capture appl\|^Packet size limit\|Name = "; tshark -r "$o.$1.$e" -T json -x; } > "$o.x" 2>/dev/null; mv "$o.x" "$o.$1.$e"; done; same "$1"; }
  nl='
'
  put() { echo "range: ${range}${nl}path: $o.$1.desk"; }
  range="captured all"
  all="${nl}summary: 1${nl}headings: 0${nl}details: expanded${nl}bytes: 1${nl}sources: 1"
  pdus="${nl}summary: 0${nl}details: expanded"
  sums="${nl}summary: 1${nl}headings: 1${nl}details: none"
  set -- watch export
  set -- "$@" do export.text "$(put details)$pdus" do export.text "$(put lines)$sums" do export.text "$(put all)$all"
  set -- "$@" do export.psml "$(put psml)" do export.pdml "$(put pdml)" do export.json "$(put json)${nl}values: 1" do export.csv "$(put csv)${nl}utf8: 1"
  set -- "$@" do export.packets "$(put pcapng)${nl}type: pcapng${nl}compression: none"
  count=$(tshark -r "$f" -T fields -e frame.number 2>/dev/null | grep -c .)
  range="captured range 1,$count"
  set -- "$@" do export.packets "$(put some)${nl}type: pcapng${nl}compression: none" do export.psml "$(put some_psml)"
  $DESK "$f" "$@" > "$o.said" 2>&1
  grep '^! ' "$o.said" | grep -v "Disabling color"

  # Only a window has colouring rules.
  tshark -2 -r "$f" -V 2>/dev/null | ends > "$o.details.tool"
  grep -v '^ *\[Coloring Rule ' "$o.details.desk" | ends > "$o.x" && mv "$o.x" "$o.details.desk"; same details
  tshark -2 -r "$f" -T tabs 2>/dev/null | tr -d ' \t→←' > "$o.lines.tool"
  cp "$o.lines.tool" "$o.csv.tool"
  grep -v '^No\.  *Time' "$o.lines.desk" | grep . | tr -d " →←" > "$o.x"; mv "$o.x" "$o.lines.desk"; same lines
  sed -e 1d -e "s/^\"//" -e "s/\"\$//" -e "s/\",\"/ /g" -e "s/\"\"/\"/g" "$o.csv.desk" | tr -d " \t→←" > "$o.x"; mv "$o.x" "$o.csv.desk"; same csv
  for t in psml pdml json; do tshark -2 -r "$f" -T $t 2>/dev/null > "$o.$t.tool"; done
  for t in psml pdml; do for e in desk tool; do grep -v "creator=\|frame.coloring_rule\|You can find pdml2html\|^$" "$o.$t.$e" > "$o.x"; mv "$o.x" "$o.$t.$e"; done; same $t; done
  # Everything at once: the lines without the empty ones.
  tshark -2 -r "$f" -P -V -x 2>/dev/null | grep . | tr -s " " | sed -e "s/^ //" -e "s/ \$//" -e "s/[→←] //g" > "$o.all.tool"
  grep -v "^ *\[Coloring Rule " "$o.all.desk" | grep . | tr -s " " | sed -e "s/^ //" -e "s/ \$//" -e "s/[→←] //g" > "$o.x"; mv "$o.x" "$o.all.desk"; same all
  grep -v '"frame.coloring_rule' "$o.json.desk" > "$o.x"; mv "$o.x" "$o.json.desk"; same json
  tshark -2 -r "$f" -w "$o.pcapng.tool" -F pcapng 2>/dev/null; within pcapng
  tshark -2 -r "$f" -Y "frame.number in {1,$count}" -w "$o.some.tool" -F pcapng 2>/dev/null; within some
  tshark -2 -r "$f" -Y "frame.number in {1,$count}" -T psml 2>/dev/null | grep -v creator= > "$o.some_psml.tool"
  grep -v creator= "$o.some_psml.desk" > "$o.x"; mv "$o.x" "$o.some_psml.desk"; same some_psml

  # Save as pcap, and open what was saved: the list is the same as before.
  $DESK "$f" do open.save-as "path: $o.saved.pcap${nl}type: pcapng${nl}compression: gzip${nl}comments: keep" open "$o.saved.pcap" lines 2>/dev/null > "$o.saved.desk"
  $DESK "$f" lines 2>/dev/null > "$o.saved.tool"; sed "/^open.save-as: /d" "$o.saved.desk" > "$o.x"; mv "$o.x" "$o.saved.desk"; same saved
  $DESK "$f" do open.merge "path: $f${nl}how: append" lines 2>/dev/null | cut -f 3- > "$o.merged.desk"
  mergecap -a -w "$o.merged.pcapng" "$f" "$f" 2>/dev/null; $DESK "$o.merged.pcapng" lines 2>/dev/null | cut -f 3- > "$o.merged.tool"; same merged
  echo "$(basename "$f"):$said"
  exit $wrong
fi

[ $# -gt 0 ] || { echo "usage: sh tests/desk_files.sh CAPTURE..."; exit 2; }
mkdir -p "$WIRESHARK_CONFIG_DIR"
echo 'gui.column.format: "No.","%m","Time","%t","Source","%s","Destination","%d","Protocol","%p","Length","%L","Info","%i"' > "$WIRESHARK_CONFIG_DIR/preferences"
for f; do printf '%s\0' "$f"; done | xargs -0 -n 1 -P "${JOBS:-4}" sh "$0" --one > "$OUT/said"
sort "$OUT/said"
if grep -q DIFFERS "$OUT/said"; then echo "see $OUT"; exit 1; fi
echo "all the same"
