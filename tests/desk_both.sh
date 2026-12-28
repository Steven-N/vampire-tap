#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# A window sends its switches right behind the question for its report. Nothing may get lost on the way: for every kind of
# report the last answer has to be the one that comes when the probe waits after each question.
#
#   sh tests/desk_both.sh CAPTURE...
#
# DESK and OUT are as in tests/desk.sh; FILTER is the filter of the main window, JOBS how many run at a time.
set -u

here=$(cd "$(dirname "$0")" && pwd)
export DESK="${DESK:-$here/../out/vamptap --desk}" OUT="${OUT:-$(mktemp -d)}" FILTER="${FILTER:-frame.number > 3}"
export TZ=UTC LC_ALL=C

# What it says, and after that what went wrong.
run() { to=$1; shift; $DESK "$f" filter "$FILTER" "$@" > "$to" 2> "$to.err"; grep "^! " "$to.err" >> "$to"; rm -f "$to.err"; }

if [ "${1:-}" = --one ]; then # FILE REPORT ACTION...
  f=$2 report=$3; shift 3
  d=$OUT/both.$$; mkdir -p "$d/config"; export WIRESHARK_CONFIG_DIR=$d/config
  what="$(basename "$f") $report, $*"
  run "$d/first" watch "$report"
  run "$d/apart" watch "$report" "$@"
  # `do VERB VALUE` are three words, and `both` stands before all but the last command.
  n=$# i=0; set -- "$@" watch "$report"
  while [ $i -lt "$n" ]; do i=$((i + 3)); [ $i -lt "$n" ] && set -- "$@" both; set -- "$@" "$1" "$2" "$3"; shift 3; done
  run "$d/both" both "$@"
  n=$(wc -l < "$d/both")
  if [ "$(tail -n "$n" "$d/apart" | cksum)" != "$(cksum < "$d/both")" ]; then
    echo "$what: WRONG, see $d"; exit 0
  fi
  if cmp -s "$d/first" "$d/apart"; then how="nothing to do"; elif cmp -s "$d/first" "$d/both"; then how="right, but the same as without it"; else how="right"; fi
  rm -rf "$d"
  echo "$what: $how, $((n)) lines"
  exit 0
fi

[ $# -gt 0 ] || { echo "usage: sh tests/desk_both.sh CAPTURE..."; exit 2; }
cat > "$OUT/kinds" << 'KINDS'
conv,tcp|do shown 1
conv,ip|do shown 1|do joined 1
conv,udp|do absolute 1|do names 1|do shown 1
endpoints,tcp|do shown 1
endpoints,ip|do joined 1|do names 1
expert|do apart 1
io,graph,100000|do interval 1000000
io,graph,100000|do average 1|do interval 10000
plot,table|do origin 1
distribution,ip.src|do resolve 1
tcp,graph,rtt,0|do kind stevens|do numbers 1
tcp,graph,tcptrace,0|do stream 1
voip|do shown 1|do absolute 1
rtp,streams|do shown 1|do absolute 1
rtp,analysis|do order all
multicast|do levels 50 20 5000 2500 50000
tcp,dedup,0|do stream 1
mac-3gpp,stat|do set.side 1
rlc-3gpp,stat|do set.from_mac 1
bluetooth|do set.face 1|do set.switch 1
http,stat|do empty 1
smb,srt|do empty 1
rpc,programs|do empty 1
mtp3,msus|do empty 1
objects,http|do preview #0
hosts|do refresh 1
properties|do refresh 1
KINDS
while IFS= read -r line; do for f; do printf '%s\0%s\0' "$f" "$line"; done; done < "$OUT/kinds" |
  xargs -0 -n 2 -P "${JOBS:-3}" sh -c '
    me=$0; f=$1; IFS="|"; set -f; set -- $2; unset IFS; report=$1; shift; n=$#
    while [ $n -gt 0 ]; do a=${1#do }; shift; n=$((n - 1)); set -- "$@" do "${a%% *}" "${a#* }"; done
    sh "$me" --one "$f" "$report" "$@"' "$here/desk_both.sh" | tee "$OUT/log"
if grep -q ": WRONG" "$OUT/log" || ! grep -q ": right," "$OUT/log"; then exit 1; fi
echo "all right"
