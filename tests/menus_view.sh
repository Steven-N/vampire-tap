#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# View > Time Display Format and View > Name Resolution: runs the entries one after the other in one start of the program,
# without a screen, and compares the rows of the packet list with those of tshark with the same options.
#
#   sh tests/menus_view.sh CAPTURE...
#
# WINDOW and TSHARK say what to run. What differs stays in OUT.
set -u

here=$(cd "$(dirname "$0")" && pwd)
WINDOW=${WINDOW:-$here/../out/vamptap --script}
TSHARK=${TSHARK:-tshark}
OUT=${OUT:-$(mktemp -d)}
export WIRESHARK_CONFIG_DIR=$OUT/config TZ=${TZ:-America/Toronto}
rm -rf "$OUT/config"; mkdir -p "$OUT/config"
tab=$(printf '\t')

# The entry (words of the menu, or `wait` for none), then the options of tshark that mean the same from then on.
formats="Date and Time of Day (1970-01-01 01:02:03.123456)|ad
Year, Day of Year, and Time of Day (1970/001 01:02:03.123456)|adoy
Time of Day (01:02:03.123456)|a
Seconds Since 1970-01-01|e
Seconds Since Capture Start|rc
Seconds Since First Captured Packet|r
Seconds Since Previous Captured Packet|d
Seconds Since Previous Displayed Packet|dd
UTC Date and Time of Day (1970-01-01 01:02:03.123456Z)|ud
UTC Year, Day of Year, and Time of Day (1970/001 01:02:03.123456Z)|udoy
UTC Time of Day (01:02:03.123456Z)|u"
digits="Seconds|0
Tenths of a second|1
Hundredths of a second|2
Milliseconds|3
Tenths of a millisecond|4
Hundredths of a millisecond|5
Microseconds|6
Tenths of a microsecond|7
Hundredths of a microsecond|8
Nanoseconds|9
Automatic (from capture file)|"

all=0
for f in "$@"; do
  o=$OUT/$(basename "$f" | tr -c 'A-Za-z0-9\n' _); : > "$o.steps"; : > "$o.options"
  step() { printf 'run View/%s\nwait 150\nprint rows\nprint page\n' "$1" >> "$o.steps"; shift; echo "$*" >> "$o.options"; }
  T="Time Display Format"
  echo "$formats" | while IFS='|' read -r words is; do step "$T/$words" -n -t "$is"; done
  echo "$digits" | while IFS='|' read -r words n; do step "$T/$words" -n -t "u.$n"; done
  step "$T/Seconds Since First Captured Packet" -n -t r
  echo "$digits" | while IFS='|' read -r words n; do step "$T/$words" -n -t "r.$n"; done
  printf 'run View/%s/Display Seconds With Hours and Minutes\n' "$T" >> "$o.steps"
  echo "$formats" | while IFS='|' read -r words is; do step "$T/$words" -n -u hms -t "$is"; done
  printf 'run View/%s/Display Seconds With Hours and Minutes\nrun View/%s/Seconds Since First Captured Packet\n' "$T" "$T" >> "$o.steps"
  # Each of the three kinds of names alone, all three, and none again.
  step "Name Resolution/Resolve Physical Addresses" -t r -N m
  step "Name Resolution/Resolve Network Addresses" -t r -N mn
  step "Name Resolution/Resolve Physical Addresses" -t r -N n
  step "Name Resolution/Resolve Transport Addresses" -t r -N nt
  step "Name Resolution/Resolve Network Addresses" -t r -N t
  step "Name Resolution/Resolve Transport Addresses" -t r -n
  # shellcheck disable=SC2086
  $WINDOW "$o.steps" -n "$f" 2> "$o.said" > "$o.window"
  cells() { sed "s/ *$tab */$tab/g; s/^[> ]*//; s/ *\$//; s/$tab[→←]$tab/$tab/"; }
  [ -n "$(head -1 "$o.window")" ] || { echo "$(basename "$f"): the window shows no packets"; all=1; continue; }
  # `print page` says nothing but an empty line: the end of one list.
  n=0; good=0; while read -r options; do
    n=$((n + 1)); awk -v n=$n '/^$/ { at++; next } at + 1 == n' "$o.window" | cells > "$o.is"
    lines=$(grep -c . "$o.is")
    # shellcheck disable=SC2086
    $TSHARK -2 -r "$f" $options -T tabs 2>/dev/null | cells | head -"$lines" > "$o.want"
    if [ "$lines" -gt 0 ] && cmp -s "$o.is" "$o.want"; then good=$((good + 1)); else all=1; echo "$(basename "$f"): $options: DIFFERS: $(diff "$o.is" "$o.want" | sed -n '2p;/^>/{p;q;}' | tr '\n' ' ' | cut -c1-260)"; fi
  done < "$o.options"
  echo "$(basename "$f"): $good of $n the same"
done
exit $all
