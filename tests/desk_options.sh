#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Options of the window's command line: the packet list they lead to is that of tshark with the same options.
#
#   sh tests/desk_options.sh CAPTURE...
#
# DESK, TSHARK and OUT are as in tests/desk.sh. `-g`, `-J`, `-j`, `-z` and `--fullscreen` have no counterpart in tshark:
# what the desk tells the window is compared with what is written here.
set -u

here=$(cd "$(dirname "$0")" && pwd)
DESK=${DESK:-$here/../out/vamptap --desk}
TSHARK=${TSHARK:-tshark}
OUT=${OUT:-$(mktemp -d)}
export TZ=UTC WIRESHARK_CONFIG_DIR=$OUT/config
[ $# -gt 0 ] || { echo "usage: sh tests/desk_options.sh CAPTURE..."; exit 2; }
mkdir -p "$WIRESHARK_CONFIG_DIR"
echo 'gui.column.format: "No.","%m","Time","%t","Source","%s","Destination","%d","Protocol","%p","Length","%L","Info","%i"' > "$WIRESHARK_CONFIG_DIR/preferences"
cells() { sed "s/ *	 */	/g; s/^ *//; s/ *\$//; s/	[→←]	/	/"; }
wrong=0; n=0; k=0
# A window keeps the time format of -t for the next start, so each step has its own settings.
fresh() { k=$((k + 1)); mkdir -p "$OUT/c$k"; cp "$OUT/config/preferences" "$OUT/c$k/"; WIRESHARK_CONFIG_DIR=$OUT/c$k; }
as_tshark() { # OPTIONS for file $f
  n=$((n + 1)); fresh
  $DESK -- "$@" "$f" -- lines 2> /dev/null | cells > "$OUT/$n.desk"
  $TSHARK -2 "$@" -r "$f" -T tabs 2> /dev/null | cells > "$OUT/$n.tshark"
  if cmp -s "$OUT/$n.desk" "$OUT/$n.tshark"; then echo "$(basename "$f") $*: the same, $(grep -c . "$OUT/$n.desk") lines"; else wrong=1; echo "$(basename "$f") $*: DIFFERS, see $OUT/$n.*"; fi
}
says() { # WORDS OPTIONS...
  want=$1; shift; fresh
  if $DESK -- "$@" "$f" -- lines 2> /dev/null | grep -qx "$want *"; then echo "$(basename "$f") $*: $want"; else wrong=1; echo "$(basename "$f") $*: does NOT say: $want"; fi
}
for f; do
  last=$($TSHARK -r "$f" -T fields -e frame.protocols 2> /dev/null | tail -1 | tr : "\n" | tail -1)
  for o in "-t a" "-t ud" "-t e -u hms" "-n" "-N mnt" "-d tcp.port==80,data" "-d udp.port==67,data" "--disable-protocol tcp" "--disable-protocol dhcp" \
    "--only-protocols eth,ip,udp" "--enable-heuristic nothing" "--disable-all-protocols" "--disable-all-protocols --enable-protocol eth --enable-protocol ip" "--disable-heuristic rtp_udp" "-t r -u s" "-K /nothing.keytab" "-o ip.defragment:FALSE" "-o gui.column.format:\"No\",\"%m\",\"I\",\"%i\"" "-R frame.number<3" "-R frame.number>2" "-Y frame.number>1"; do
    # shellcheck disable=SC2086
    as_tshark $o
  done
  # With a read filter tshark still counts the time from the first packet in the file, a window from the first it keeps.
  $DESK -- -R "$last" "$f" -- lines 2> /dev/null | cells | cut -f 1,3- > "$OUT/read.desk"
  $TSHARK -2 -R "$last" -r "$f" -T tabs 2> /dev/null | cells | cut -f 1,3- > "$OUT/read.tshark"
  if cmp -s "$OUT/read.desk" "$OUT/read.tshark"; then echo "$(basename "$f") -R $last: the same, $(grep -c . "$OUT/read.desk") lines"; else wrong=1; echo "$(basename "$f") -R $last: DIFFERS, see $OUT/read.*"; fi
  as_tshark -X "read_format:MIME Files Format"
  says "go 1" -g 1
  says "go 1" -J "frame.number == 1"
  # -g comes before -J; -j goes back from the first packet, so round to the last.
  says "go 1" -g 1 -J "frame.number > 0" -j
  says "go $(capinfos -Mrc "$f" | awk 'END { print $NF }')" -j -J "frame.number > 0"
  says "open expert" -z expert
  says "open conv,tcp" -z conv,tcp
  says "full screen" --fullscreen
  # -P comes before the usual folder, which is one of the test here and must stay without them.
  fresh; mkdir -p "$OUT/p$k"
  $DESK -- -P "persconf:$OUT/p$k" "$f" -- lines > /dev/null 2>&1
  if [ -s "$OUT/p$k/recent_common" ] && [ ! -e "$WIRESHARK_CONFIG_DIR/recent_common" ]; then echo "$(basename "$f") -P persconf: the settings are there"; else wrong=1; echo "$(basename "$f") -P persconf: DIFFERS, the settings are not in $OUT/p$k"; fi
done
[ $wrong = 0 ] && echo "all the same"
exit $wrong
