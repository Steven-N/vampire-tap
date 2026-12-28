#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# The display filter on all cores (src/over/many.blood): the packets that it finds must be the ones that it finds on one
# core, and the ones that tshark finds.
#
#   sh tests/many.sh CAPTURE...
#
# DESK and TSHARK say what to run: `DESK="out/vamptap --desk"`, `TSHARK=tshark`. Take captures of more than 2,000 packets: with
# fewer there is only one core at work. FILTERS is a file with a filter on each line.
set -u
here=$(cd "$(dirname "$0")" && pwd)
DESK=${DESK:-$here/../out/vamptap --desk}
TSHARK=${TSHARK:-tshark}
work=$(mktemp -d) || exit 1
trap 'rm -rf "$work"' EXIT
export WIRESHARK_CONFIG_DIR=$work/config TZ=UTC
mkdir "$WIRESHARK_CONFIG_DIR"
if [ -n "${FILTERS:-}" ]; then cp "$FILTERS" "$work/filters"; else cat > "$work/filters" <<'F'
tcp
dns || http
tcp.analysis.flags
frame.time_relative > 5 && udp
frame.time_delta_displayed > 0.01 && tcp
_ws.col.info contains "e"
_ws.col.protocol == "TCP" && _ws.col.rel_time contains "1"
_ws.malformed || _ws.expert.severity == error
tcp.reassembled_in || ip.reassembled_in
frame contains "a" && !(tcp.port == 80)
ip.src == ${ip.dst}
F
fi
failed=0
for file; do
  echo "$(basename "$file"): $(awk 'END { print NR }' "$work/filters") filters"
  while IFS= read -r filter; do
    # `lines` begins with the number of the packet; `clock` writes how long each command took.
    for cores in 1 ''; do
      VAMPTAP_CORES=$cores
      [ -n "$cores" ] && export VAMPTAP_CORES || unset VAMPTAP_CORES
      $DESK "$file" clock filter "$filter" lines < /dev/null > "$work/out$cores" 2> /dev/null
      grep '^took' "$work/out$cores" | sed -n 1p > "$work/took$cores"
      grep -v '^took' "$work/out$cores" | awk '{ print $1 }' > "$work/found$cores"
    done &
    "$TSHARK" -2 -r "$file" -Y "$filter" -T fields -e frame.number 2> /dev/null > "$work/theirs"
    wait
    n=$(($(wc -l < "$work/theirs")))
    said="$n packets, on one core $(cut -d' ' -f2 "$work/took1") us, on all $(cut -d' ' -f2 "$work/took") us"
    if cmp -s "$work/found1" "$work/found" && cmp -s "$work/found" "$work/theirs"; then echo "  same: $filter: $said"
    else echo "  DIFFERENT: $filter: $said, one core $(($(wc -l < "$work/found1"))), all $(($(wc -l < "$work/found")))"; failed=1; fi
  done < "$work/filters"
done
exit $failed
