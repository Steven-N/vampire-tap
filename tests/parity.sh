#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Compares what `vamptap fast` prints with what tshark prints, byte for byte: the packet list, all details,
# and the packets that each filter of tests/filters.txt finds.
#
#   sh tests/parity.sh [CAPTURE...]   compare with the tshark on this machine
#   sh tests/parity.sh --saved        compare with the tshark output kept in tests/data
#   sh tests/parity.sh --save         make that output again
#
# Without captures it takes the ones in tests/data. VAMPTAP and TSHARK say which programs to run.
set -u

here=$(cd "$(dirname "$0")" && pwd)
VAMPTAP=${VAMPTAP:-$here/../out/vamptap}
TSHARK=${TSHARK:-tshark}
TZ=UTC
export TZ

# The protocols that `vamptap fast` knows. tshark gets the same ones, or it would show more.
PROTOCOLS="frame eth ethertype arp ip ipv6 icmp icmpv6 tcp udp dns mdns llmnr vlan ieee8021ad
  ipv6.hopopts ipv6.routing ipv6.fraghdr ipv6.dstopts null loop sll raw"

mode=run
case ${1:-} in
  --saved) mode=saved; shift ;;
  --save) mode=save; shift ;;
esac
[ $# -gt 0 ] || set -- "$here"/data/*.pcap "$here"/data/*.pcapng

work=$(mktemp -d) || exit 1
trap 'rm -rf "$work"' EXIT
# No settings of the user's may change the output.
WIRESHARK_CONFIG_DIR=$work/config
export WIRESHARK_CONFIG_DIR
mkdir "$WIRESHARK_CONFIG_DIR"

on=
for p in $PROTOCOLS; do on="$on --enable-protocol $p"; done

# reference FILE [options]
reference() {
  ref_file=$1
  shift
  # shellcheck disable=SC2086
  "$TSHARK" -2 -n -r "$ref_file" --disable-all-protocols $on "$@" 2>/dev/null
}

# numbers PROGRAM FILE FILTER: the packets a filter finds, on one line, or "refused"
numbers() {
  if [ "$1" = reference ]; then reference "$2" -Y "$3" -T fields -e frame.number > "$work/found"
  else "$VAMPTAP" fast -r "$2" -Y "$3" -T fields -e frame.number > "$work/found" 2>/dev/null; fi
  if [ $? -eq 0 ]; then tr '\n' ' ' < "$work/found"; else echo refused; fi
}

if [ $mode != save ] && [ ! -x "$VAMPTAP" ]; then
  echo "There is no $VAMPTAP. Build it: sh make.sh" >&2
  exit 2
fi
if [ $mode != saved ] && ! command -v "$TSHARK" >/dev/null 2>&1; then
  echo "There is no $TSHARK. Set TSHARK, or use --saved." >&2
  exit 2
fi

failed=0
# same WHAT EXPECTED ACTUAL
same() {
  if cmp -s "$2" "$3"; then
    echo "  $1: the same ($(wc -l < "$2" | tr -d ' ') lines)"
  else
    echo "  $1: DIFFERENT"
    diff "$2" "$3" | head -n 20
    failed=1
  fi
}

for file; do
  name=$(basename "$file")
  kept=$here/data/$name
  echo "$name"

  case $mode in
    saved)
      cp "$kept.list" "$work/list"
      gzip -dc "$kept.details.gz" > "$work/details"
      ;;
    *)
      reference "$file" > "$work/list"
      reference "$file" -V > "$work/details"
      ;;
  esac
  if [ $mode = save ]; then
    cp "$work/list" "$kept.list"
    gzip -9nc "$work/details" > "$kept.details.gz"
  else
    "$VAMPTAP" fast -r "$file" > "$work/my.list" 2>&1
    "$VAMPTAP" fast -r "$file" -V > "$work/my.details" 2>&1
    same list "$work/list" "$work/my.list"
    same details "$work/details" "$work/my.details"
  fi

  [ $mode != saved ] || [ -f "$kept.filters" ] || continue
  good=0
  known=0
  : > "$work/filters"
  while IFS= read -r filter; do
    case $mode in
      saved) want=$(FILTER=$filter awk 'BEGIN { FS = "\t" } $1 == ENVIRON["FILTER"] { print $2; exit }' "$kept.filters") ;;
      *) want=$(numbers reference "$file" "$filter") ;;
    esac
    if [ $mode = save ]; then printf '%s\t%s\n' "$filter" "$want" >> "$work/filters"; continue; fi
    got=$(numbers mine "$file" "$filter")
    if [ "$want" = "$got" ]; then good=$((good + 1))
    elif grep -qxF "$name	$filter" "$here/known-differences.txt"; then known=$((known + 1))
    else
      echo "  filter $filter: DIFFERENT"
      echo "    tshark:  $want" | cut -c1-200
      echo "    vamptap: $got" | cut -c1-200
      failed=1
    fi
  done < "$here/filters.txt"
  if [ $mode = save ]; then cp "$work/filters" "$kept.filters"
  else echo "  filters: $good the same, $known known to differ"; fi
done
exit $failed
