#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Times vamptap and Wireshark's tshark on the same capture: whole runs, in seconds, the best of RUNS (5).
#
#   sh tests/speed.sh CAPTURE
#
# Two comparisons: `vamptap tshark`, which knows every protocol, with tshark; and `vamptap fast`, which knows
# the most common ones, with a tshark that is given only those. VAMPTAP and TSHARK say which programs to run.
set -u

[ $# -eq 1 ] || { echo "Usage: sh tests/speed.sh CAPTURE" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
file=$1
VAMPTAP=${VAMPTAP:-$here/../out/vamptap}
TSHARK=${TSHARK:-tshark}
RUNS=${RUNS:-5}

on=
for p in frame eth ethertype arp ip ipv6 icmp icmpv6 tcp udp dns mdns llmnr vlan ieee8021ad \
  ipv6.hopopts ipv6.routing ipv6.fraghdr ipv6.dstopts null loop sll raw; do on="$on --enable-protocol $p"; done

work=$(mktemp -d) || exit 1
trap 'rm -rf "$work"' EXIT
mkdir "$work/config"
WIRESHARK_CONFIG_DIR=$work/config
export WIRESHARK_CONFIG_DIR

# best COMMAND...: the shortest time of all runs
best() {
  i=0
  while [ $i -lt "$RUNS" ]; do
    { time -p sh -c '"$@" > /dev/null 2>&1' sh "$@"; } 2>&1 | awk '$1 == "real" { print $2 }'
    i=$((i + 1))
  done | sort -n | head -n 1
}

line() { awk -v l="$1" -v a="$2" -v b="$3" 'BEGIN { printf "%-36s %8.2f %8.2f %6.1f x\n", l, a, b, (a > 0 ? b / a : 0) }'; }

# whole LABEL [options]
whole() {
  label=$1
  shift
  line "$label" "$(best "$VAMPTAP" tshark -n -r "$file" "$@")" "$(best "$TSHARK" -n -r "$file" "$@")"
}

# common LABEL [options]
common() {
  label=$1
  shift
  # shellcheck disable=SC2086
  line "$label" "$(best "$VAMPTAP" fast -r "$file" "$@")" "$(best "$TSHARK" -n -r "$file" --disable-all-protocols $on "$@")"
}

cat "$file" > /dev/null
for kind in whole common; do
  case $kind in
    whole) printf '%-36s %8s %8s\n' 'All protocols' vamptap tshark ;;
    common) printf '\n%-36s %8s %8s\n' 'Common protocols (vamptap fast)' vamptap tshark ;;
  esac
  $kind 'packet list'
  for filter in 'tcp.port == 443' 'dns' 'frame contains "google"' 'tcp.analysis.retransmission'; do
    $kind "$filter" -Y "$filter"
  done
  $kind 'all details' -V
done
