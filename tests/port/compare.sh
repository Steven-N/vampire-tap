#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Runs PROGRAM with the arguments that tshark got, and compares what it prints with what tshark
# printed, byte for byte. Exit status 0 only if all is the same.
#
#   sh tests/port/compare.sh [-m MODES] [-j JOBS] [-n LINES] [-l SECONDS] [-k DIR] PROGRAM [SET...]
#
# SET is one of these; several are added together, and without any it is "quick":
#   quick            100 captures with half of the fields that the corpus shows, less than a minute
#   core             1,200 captures with nine tenths of them, some minutes
#   all              everything
#   test, gen, ...   a directory of cap/
#   dns              a protocol: the captures that show the most of its fields
#   test/arp.pcap    one capture
#
#   -m "list V"      only these modes (see lib.sh); "V" is the quickest look at a protocol
#   -n LINES         how many differences to print for each protocol (3), 0 for all
#   -l SECONDS       kill a run that takes longer (60)
#   -k DIR           keep what PROGRAM printed where it differs, as DIR/SET/NAME/MODE
#   -c COUNT         at most COUNT captures for a protocol (40)
#
# References that tshark itself does not repeat are left out, and counted.
set -u
here=$(cd "$(dirname "$0")" && pwd)
. "$here/lib.sh"
tab=$(printf '\t')

# worker WORK PROGRAM KEEP LINE...: each LINE is "capture mode status flags arguments", tabs between
worker() {
  work=$1 program=$2 keep=$3
  shift 3
  me=$work/run.$$
  mkdir "$me" || exit 1
  ulimit -c 0
  ulimit -t "$LIMIT"
  for line; do
    IFS=$tab read -r name mode want packets args <<END
$line
END
    set -f
    real=
    for a in $args; do [ "$a" = "{}" ] && a=cap/$name; real="$real $a"; done
    # shellcheck disable=SC2086
    "$program" $real > "$me/out" 2> "$me/err" < /dev/null &
    pid=$!
    set +f
    echo "$pid $mode:$name" > "$me/pid"
    wait $pid 2> /dev/null
    got=$?
    rm -f "$me/pid"
    if [ "$mode" = pdml ]; then steady pdml < "$me/out" > "$me/a"; mv "$me/a" "$me/out"; fi
    steady_messages < "$me/err" > "$me/messages"
    if [ -f "ref/$name/$mode.err" ]; then sed "s|^tshark: |PROGRAM: |" "ref/$name/$mode.err" > "$me/want"; else : > "$me/want"; fi
    sed "s|^${program##*/}: |PROGRAM: |; s|^tshark: |PROGRAM: |" "$me/messages" > "$me/messages2"
    ending=
    if [ $got -ne "$want" ]; then ending="exit status $got, not $want"
    elif ! cmp -s "$me/want" "$me/messages2"; then
      ending="other messages: $(diff "$me/want" "$me/messages2" | grep '^[<>]' | head -n 2 | tr '\t\n' '  ' | cut -c1-200)"
    fi
    if gzip -dc "ref/$name/$mode.gz" | cmp -s - "$me/out"; then
      printf 'R\t%s\t%s\t%s\t%s\t%s\n' "$name" "$mode" "$packets" "$packets" "$ending"
    else
      [ -z "$keep" ] || { mkdir -p "$keep/$name"; cp "$me/out" "$keep/$name/$mode"; }
      gzip -dc "ref/$name/$mode.gz" |
        LC_ALL=C awk -v mode="$mode" -v name="$name" -v ending="$ending" -v packets="$packets" \
          -v actual="$me/out" -f "$here/differ.awk"
    fi
  # Process numbers can come again while this runs, so nothing may be written over.
  done >> "$work/result.$$"
  rm -rf "$me"
}

if [ "${1:-}" = --worker ]; then shift; cd "$CORPUS" || exit 1; worker "$@"; exit; fi

usage() { sed -n '/^#   sh/,/^set/{/^#/p;}' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
modes= jobs=8 lines=3 keep= count=40
while getopts m:j:n:l:k:c: o; do
  case $o in
    m) modes=$OPTARG ;;
    j) jobs=$OPTARG ;;
    n) lines=$OPTARG ;;
    l) LIMIT=$OPTARG ;;
    k) mkdir -p "$OPTARG" && keep=$(cd "$OPTARG" && pwd) ;;
    c) count=$OPTARG ;;
    *) usage ;;
  esac
done
shift $((OPTIND - 1))
[ $# -gt 0 ] || usage
program=$(command -v "$1") || { echo "There is no program $1." >&2; exit 2; }
case $program in /*) ;; *) program=$(cd "$(dirname "$program")" && pwd)/$(basename "$program") ;; esac
shift
[ $# -gt 0 ] || set -- quick
cd "$CORPUS" || exit 2
[ -s runs.tsv ] || { echo "There are no references in $CORPUS. Make them: sh tests/port/refs.sh all" >&2; exit 2; }

work=$(mktemp -d) || exit 2
trap 'rm -rf "$work"' EXIT
trap 'exit 2' INT TERM
fresh_config "$work"

# The captures, one name in a line.
for set; do
  set=${set#cap/}
  if [ "$set" = all ]; then cut -f1 captures.tsv
  elif [ "$set" = quick ] || [ "$set" = core ]; then cat "$set.txt"
  elif [ -d "cap/$set" ]; then awk -F'\t' -v s="$set/" 'index($1, s) == 1 { print $1 }' captures.tsv
  elif [ -f "cap/$set" ]; then printf '%s\n' "$set"
  else
    # A protocol. The one made for it comes first, then those that show the most of its fields: half of
    # them made ones, half real ones.
    if [ -s where.tsv ]; then
      awk -F'\t' -v p="$set" -v most="$count" '$1 == p { if ($2 == 0) made[++m] = $4; else real[++r] = $4 }
        END { a = m; b = r; if (a > most / 2 && b >= most / 2) a = int(most / 2); if (a + b > most) a = most - b; if (a < 0) { a = 0; b = most }
          for (i = 1; i <= m; i++) if (index(made[i], "/" p ".")) print made[i]
          for (i = 1; i <= a; i++) print made[i]; for (i = 1; i <= b; i++) print real[i] }' where.tsv | awk '!s[$0]++' > "$work/some"
    fi
    [ -s "$work/some" ] ||
    awk -F'\t' -v p="$set" 'index(" " $4 " ", " " p " ") || index($1, "gen/" p ".") == 1 {
        print (index($1, "gen/" p ".") == 1 ? 0 : $3) "\t" $1 }' captures.tsv | sort -n | head -n "$count" | cut -f2 > "$work/some"
    [ -s "$work/some" ] || { echo "$set is no set, no capture, and no protocol in any capture." >&2; exit 2; }
    cat "$work/some"
  fi
done | awk '!seen[$0]++' > "$work/captures"

# The runs to compare. The longest ones go first, so that all finish together.
awk -F'\t' -v modes=" $modes " -v left="$work/left" '
  FNR == NR { want[$1] = 1; next }
  !($1 in want) || (modes != "  " && !index(modes, " " $2 " ")) { next }
  $7 != "-" { print > left; next }
  { print $5 "\t" $1 "\t" $2 "\t" $3 "\t" $4 "\t" $8 }' "$work/captures" runs.tsv | sort -rn | cut -f2- > "$work/jobs"
[ -s "$work/jobs" ] || { echo "Nothing to compare." >&2; exit 2; }

old= new= round=0
# Processor time is limited by ulimit. This ends the programs that wait for ever.
( trap 'exit' TERM
  while sleep 2; do
    for f in "$work"/run.*/pid; do
      [ -f "$f" ] || continue
      read -r pid run < "$f" 2> /dev/null || continue
      case " $old " in *" $pid@$run "*) kill -9 "$pid" 2> /dev/null ;; esac
      new="$new $pid@$run"
    done
    round=$((round + 2))
    if [ $round -ge "$LIMIT" ]; then old=$new new= round=0; fi
  done ) > /dev/null 2>&1 &
watch=$!
trap 'kill $watch 2> /dev/null; rm -rf "$work"' EXIT

started=$(date +%s)

total=$(($(wc -l < "$work/jobs")))
each=$((total / (jobs * 6) + 1))
[ $each -le 25 ] || each=25
parallel "$jobs" "$each" "$work/jobs" sh "$here/compare.sh" --worker "$work" "$program" "$keep"
find "$work" -name 'result.*' -exec cat {} + > "$work/results"
left=0
[ ! -f "$work/left" ] || left=$(($(wc -l < "$work/left")))
LC_ALL=C awk -F'\t' -v lines="$lines" -v left="$left" -v jobs="$total" -v seconds=$(($(date +%s) - started)) \
  -f "$here/report.awk" "$work/results"
