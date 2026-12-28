#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Runs the real tshark on captures of the corpus and keeps what it prints, to compare with later.
#
#   sh tests/port/refs.sh [-f] [-j JOBS] SET|CAPTURE...    SET is a directory of cap/, "all" is all
#   sh tests/port/refs.sh -i                               only makes captures.tsv and runs.tsv again
#
# options.tsv has more options for some captures: name, options.
#
# Captures that already have their output are left out, except with -f. Every run is done twice; the
# flags in runs.tsv say what is not usable: "unsteady" (the two runs differ), "slow" (more than LIMIT
# seconds of processor time), "crash", "big" (more than 300 MB, not kept).
set -u
here=$(cd "$(dirname "$0")" && pwd)
. "$here/lib.sh"
TSHARK=${TSHARK:-tshark}
# Long captures give their first packets only, except in the packet list.
MOST=${MOST:-3000}
export TSHARK MOST

# one run: run_tshark OUT ERR TIMES ARGUMENTS...; its status is in $status
run_tshark() {
  rt_out=$1 rt_err=$2 rt_times=$3
  shift 3
  # The shell's own words about a killed program do not belong to the messages.
  { time -p sh -c '
      out=$1 err=$2; shift 2
      ulimit -t "$LIMIT"; ulimit -c 0
      exec "$@" > "$out" 2> "$err" < /dev/null' sh "$rt_out" "$rt_err" "$TSHARK" "$@"; } 2> "$rt_times"
  status=$?
}

# worker DIRECTORY CAPTURE...: makes the references of the captures
worker() {
  base=$1
  shift
  work=$(mktemp -d "$base/w.XXXXXX") || exit 1
  fresh_config "$work"
  for cap; do
    name=${cap#cap/}
    out=ref/$name
    rm -rf "$out"
    mkdir -p "$out"
    : > "$work/runs"

    options=$(awk -F'\t' -v n="$name" '$1 == n { print $2 " " }' options.tsv 2> /dev/null)
    # What is in it. The number decides how much of it is printed.
    # shellcheck disable=SC2086
    run_tshark "$work/protocols" "$work/err" "$work/time" -n $options-r "$cap" -T fields -e frame.protocols
    packets=$(($(wc -l < "$work/protocols")))
    bytes=$(($(wc -c < "$cap")))
    LC_ALL=C tr ':,' '\n\n' < "$work/protocols" | LC_ALL=C sort | uniq -c | sort -rn |
      awk '$2 != "" { printf "%s%s", s, $2; s = " " }' > "$work/names"
    printf '%s\t%s\t%s\n' "$packets" "$bytes" "$(cat "$work/names")" > "$work/info"

    modes="list V json"
    case " $(cat "$work/names") " in *" tcp "*|*" sctp "*|*" dtls "*|*" quic "*) modes="$modes list2 V2" ;; esac
    # A sample gets the two longest ones: the captures whose name's checksum ends in 0 or 5, and the
    # generated ones, each of which may be the only one with its protocol.
    sum=$(printf %s "$name" | cksum | cut -d' ' -f1)
    case $name in
      gen/* | heur/* | link/* | more/*) modes="$modes pdml" ;;
      *) case $sum in *[05]) modes="$modes pdml" ;; esac ;;
    esac
    case $sum in *[05]) modes="$modes Vx" ;; esac

    for mode in $modes; do
      args=$(mode_args "$mode")
      args="-n $options${args#-n }"
      case $mode in
        list | list2) [ "$packets" -le 50000 ] || args="$args -c 50000" ;;
        *) [ "$packets" -le "$MOST" ] || args="$args -c $MOST" ;;
      esac
      set -f
      real_args=
      for a in $args; do [ "$a" = "{}" ] && a=$cap; real_args="$real_args $a"; done
      # shellcheck disable=SC2086
      run_tshark "$work/1" "$work/err" "$work/time" $real_args
      flags=
      if [ $status -gt 128 ]; then
        case $(awk '$1 == "user" || $1 == "sys" { t += $2 } END { print (t >= '"$LIMIT"' - 1) }' "$work/time") in
          1) flags=slow ;;
          *) flags=crash ;;
        esac
      fi
      first=$status
      # Hundreds of megabytes from one capture would take longer to compare than all others together.
      if [ $(($(wc -c < "$work/1"))) -gt 300000000 ]; then
        printf '%s\t%s\t0\t0\t0\tbig\t%s\n' "$mode" "$first" "$args" >> "$work/runs"
        set +f
        continue
      fi
      # shellcheck disable=SC2086
      run_tshark "$work/2" "$work/err2" "$work/time2" $real_args
      set +f
      steady "$mode" < "$work/1" > "$work/a"
      steady "$mode" < "$work/2" > "$work/b"
      steady_messages < "$work/err" > "$work/err.a"
      steady_messages < "$work/err2" > "$work/err.b"
      { [ $status -eq $first ] && cmp -s "$work/a" "$work/b" && cmp -s "$work/err.a" "$work/err.b"; } ||
        flags=${flags:+$flags,}unsteady
      gzip -6nc "$work/a" > "$out/$mode.gz"
      [ ! -s "$work/err.a" ] || cp "$work/err.a" "$out/$mode.err"
      case $mode in
        list | list2) records=$(($(wc -l < "$work/a"))) ;;
        V | V2 | Vx) records=$(LC_ALL=C grep -c '^Frame [0-9]*: ' "$work/a") ;;
        json) records=$(LC_ALL=C grep -c '^  {' "$work/a") ;;
        pdml) records=$(LC_ALL=C grep -c '^<packet>' "$work/a") ;;
      esac
      times=$(awk '$1 == "real" { r = $2 } $1 == "user" || $1 == "sys" { c += $2 } END { printf "%.2f\t%.2f", r, c }' "$work/time")
      printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$mode" "$first" "$records" "$times" "${flags:--}" "$args" >> "$work/runs"
    done
    cp "$work/runs" "$out/runs.tsv"
    # info.tsv comes last: it says that the capture is done.
    cp "$work/info" "$out/info.tsv"
  done
  rm -rf "$work"
}

index() {
  find ref -name info.tsv | LC_ALL=C sort > .infos
  awk '{ f = $0; n = f; sub(/^ref\//, "", n); sub(/\/info.tsv$/, "", n)
      while ((getline line < f) > 0) print n "\t" line; close(f) }' .infos > captures.new
  awk '{ f = $0; sub(/info.tsv$/, "runs.tsv", f); n = $0; sub(/^ref\//, "", n); sub(/\/info.tsv$/, "", n)
      while ((getline line < f) > 0) print n "\t" line; close(f) }' .infos > runs.new
  mv captures.new captures.tsv
  mv runs.new runs.tsv
  rm -f .infos
  awk -F'\t' '{ n++; p += $2 } END { printf "%d captures, %d packets\n", n, p }' captures.tsv
}

if [ "${1:-}" = --worker ]; then shift; cd "$CORPUS" || exit 1; worker "$@"; exit; fi

force= jobs=6
while :; do
  case ${1:-} in
    -f) force=1; shift ;;
    -j) jobs=$2; shift 2 ;;
    -i) cd "$CORPUS" && index; exit ;;
    -*) echo "Usage: sh tests/port/refs.sh [-f] [-j JOBS] SET|CAPTURE..." >&2; exit 2 ;;
    *) break ;;
  esac
done
[ $# -gt 0 ] || set -- all
cd "$CORPUS" || exit 1
base=$(mktemp -d) || exit 1
trap 'rm -rf "$base"' EXIT
trap 'exit 1' INT TERM
for set; do
  case $set in
    all) find cap -type f ;;
    *) find "cap/${set#cap/}" -type f ;;
  esac
done | LC_ALL=C sort | while IFS= read -r cap; do
  [ -z "$force" ] && [ -f "ref/${cap#cap/}/info.tsv" ] || printf '%s\n' "$cap"
done > "$base/todo"
echo "$(($(wc -l < "$base/todo"))) captures to do"
parallel "$jobs" 4 "$base/todo" nice sh "$here/refs.sh" --worker "$base"
index
