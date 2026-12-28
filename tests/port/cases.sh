#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Everything that is not a packet list or details: statistics, other output forms, filters, decryption,
# reports, and the other programs (capinfos, captype, editcap, mergecap, reordercap, text2pcap, dftest).
#
#   sh tests/port/cases.sh PROGRAM [-j JOBS] [-n LINES] [GROUP|CASE...]    compare
#   sh tests/port/cases.sh list                                            the groups, how many cases
#   sh tests/port/cases.sh show CASE                                       its command and its output
#   sh tests/port/cases.sh make                                            make the list of cases again
#   sh tests/port/cases.sh save [-f] [-j JOBS] [GROUP|CASE...]             run the real programs
#
# PROGRAM is a file that takes tshark's arguments, and "TOOL arguments..." for another tool; or a
# directory with programs of the same names as the real ones. A case matches if the exit status, both
# outputs and all files that it writes are the same. Exit status 0 if all do.
#
# corpus/cases/list.tsv has a case in each line: name, group, tool, settings, arguments. Settings is a
# directory in corpus/cases/config. Each runs in a directory of its own, with links to cap, keys and
# more in it, so that all paths are the same for everyone.
# Folders of the program itself are written {program}, {plugins} and {extcap}. VT_HOME names the first one; without
# it the program is asked (tshark -G folders).
set -u
here=$(cd "$(dirname "$0")" && pwd)
. "$here/lib.sh"
tab=$(printf '\t')

# Some formats have the time at which the file was written in them: these bytes of $r_work/bare become zeros.
timeless() {
  case $1 in
    *.5views) first=40 count=4 ;;
    *.observer) first=81 count=22 ;;
    *.erf) first=$(($(wc -c < "$r_work/bare") - 92)) count=8 ;;
    *) return ;;
  esac
  [ $first -lt 0 ] || dd if=/dev/zero of="$r_work/bare" bs=1 seek=$first count=$count conv=notrunc 2> /dev/null
}

# run WORK LINE FILE: runs a case and writes what came of it to FILE
run() {
  r_work=$1 r_file=$3
  set -f
  IFS=$tab
  # shellcheck disable=SC2086
  set -- $2
  unset IFS
  set +f
  r_tool=$3 r_config=$4
  shift 4
  n=$#
  while [ $n -gt 0 ]; do
    a=$1
    shift
    [ "$a" != "{empty}" ] || a=
    set -- "$@" "$a"
    n=$((n - 1))
  done
  if [ -d "$PROGRAM" ]; then program=$PROGRAM/$r_tool
  else program=$PROGRAM; [ "$r_tool" = tshark ] || set -- "$r_tool" "$@"; fi
  r_form=text
  # Some reports have the directory that they run in.
  # Messages of the statistics of Diameter have the address of a piece of memory in them, and the settings for
  # capturing on another computer the network addresses of this one.
  r_place="s|/private$r_work/in|{here}|g;s|$r_work/in|{here}|g;s|node='[0-9a-fx]*'|node='{address}'|g;s/^\(#extcap[.][a-z]*[.]remotefilter: \).*/\1{addresses}/$FOLDERS"
  case " $* " in *" pdml "* | *" -Tpdml "*) r_form=pdml ;; esac
  # tshark itself has no fixed order for some lines of these.
  case "$*" in "-G fields" | "-G values" | "-G elastic-mapping" | *"z hosts" | *"z hosts,"*) r_form=sorted ;; esac
  rm -rf "$r_work/in"
  mkdir -p "$r_work/in"
  for a in "$CORPUS/cap" "$CORPUS"/cases/files/*; do ln -s "$a" "$r_work/in/"; done
  cp -R "$CORPUS/cases/config/$r_config" "$r_work/in/config"
  (
    cd "$r_work/in" || exit 1
    WIRESHARK_CONFIG_DIR=config HOME=/nowhere
    export WIRESHARK_CONFIG_DIR HOME
    ulimit -t "$LIMIT"
    ulimit -c 0
    exec "$program" "$@" > ../out 2> ../err < /dev/null
  ) 2> /dev/null
  echo "exit status $?" > "$r_work/status"
  {
    cat "$r_work/status"
    echo "--- output"
    steady "$r_form" < "$r_work/out" | sed "$r_place"
    echo "--- messages"
    steady_messages < "$r_work/err" | sed -e "s|^${program##*/}: |$r_tool: |" -e "$r_place"
    (cd "$r_work/in" && find . -type f ! -path './config/*' | LC_ALL=C sort) | while IFS= read -r f; do
      # The first block of a pcapng file names the computer; that is left out.
      "$CORPUS/work/search" bare "$r_work/in/$f" > "$r_work/bare" 2> /dev/null
      timeless "$f"
      echo "--- file $f: $(cksum < "$r_work/bare")"
      head -c 3000 "$r_work/bare" | od -A d -t x1 -v
    done
  } > "$r_file"
}

worker() {
  what=$1 base=$2 PROGRAM=$3
  shift 3
  work=$(mktemp -d "$base/w.XXXXXX") || exit 1
  for line; do
    name=${line%%"$tab"*}
    rest=${line#*"$tab"}
    ref=cases/ref/${rest%%"$tab"*}/$name.gz
    run "$work" "$line" "$work/got"
    if [ "$what" = save ]; then
      # Once more, some seconds later: what has the time of day in it is not the same then.
      mkdir -p "$work/first"
      cp "$work/got" "$work/first/$name"
    elif [ ! -f "$ref" ]; then printf '%s\n' "$name" >> "$base/without.$$"
    elif gzip -dc "$ref" | cmp -s - "$work/got"; then printf '%s\tsame\n' "$line" >> "$base/result.$$"
    else
      gzip -dc "$ref" > "$work/want"
      diff "$work/want" "$work/got" | LC_ALL=C awk '/^[<>]/ { k = substr($0, 1, 1); if (!(k in l)) l[k] = substr($0, 3, 180); if (("<" in l) && (">" in l)) exit }
        END { for (k in l) gsub(/\t/, " ", l[k]); printf "%s\t%s\n", ("<" in l) ? l["<"] : "(nothing)", (">" in l) ? l[">"] : "(nothing)" }' > "$work/first"
      printf '%s\tother\t%s\n' "$line" "$(cat "$work/first")" >> "$base/result.$$"
    fi
  done
  if [ "$what" = save ]; then
    sleep 3
    for line; do
      name=${line%%"$tab"*}
      rest=${line#*"$tab"}
      ref=cases/ref/${rest%%"$tab"*}/$name.gz
      run "$work" "$line" "$work/again"
      mkdir -p "${ref%/*}"
      if cmp -s "$work/first/$name" "$work/again"; then gzip -6nc "$work/again" > "$ref"
      else printf '%s\n' "$name" >> "$base/unsteady.$$"; rm -f "$ref"; fi
    done
  fi
  rm -rf "$work"
}

if [ "${1:-}" = --worker ]; then shift; cd "$CORPUS" || exit 1; worker "$@"; exit; fi
[ $# -gt 0 ] || { sed -n '/^#   sh/p' "$0" | sed 's/^# *//' >&2; exit 2; }
command=$1
shift
force= jobs=8 lines=5
while getopts fj:n: o; do case $o in f) force=1 ;; j) jobs=$OPTARG ;; n) lines=$OPTARG ;; *) exit 2 ;; esac; done
shift $((OPTIND - 1))
case $command in
  make) exec sh "$here/make-cases.sh" ;;
  list) awk -F'\t' '{ n[$2]++ } END { for (g in n) print n[g] "\t" g }' "$CORPUS/cases/list.tsv" | sort -rn; exit ;;
  show)
    awk -F'\t' -v c="$1" '$1 == c { printf "%s", $3; for (i = 5; i <= NF; i++) printf " %s", $i ~ /^[A-Za-z0-9_.,:=\/@%+-]+$/ ? $i : "'\''" $i "'\''"; print "   (settings: " $4 ")"; print $2 > "/dev/stderr" }' "$CORPUS/cases/list.tsv" 2> /tmp/cases.$$
    gzip -dc "$CORPUS/cases/ref/$(cat /tmp/cases.$$)/$1.gz"
    rm -f /tmp/cases.$$
    exit ;;
  save) what=save PROGRAM=$(dirname "$(command -v tshark)") ;;
  *)
    what=compare
    PROGRAM=$(command -v "$command") || PROGRAM=$command
    [ -e "$PROGRAM" ] || { echo "There is no program $command." >&2; exit 2; }
    PROGRAM=$(cd "$(dirname "$PROGRAM")" && pwd)/$(basename "$PROGRAM") ;;
esac
cd "$CORPUS" || exit 2
if [ ! -x work/search ]; then (cd "$here/search" && mkdir -p "$CORPUS/work" && blood build search.main --opt 3 -o "$CORPUS/work/search" > /dev/null) || exit 2; fi
# Where the program is, and its plugins
home=${VT_HOME:-}
if [ -z "$home" ]; then
  if [ -d "$PROGRAM" ]; then asked=$PROGRAM/tshark; else asked=$PROGRAM; fi
  home=$(WIRESHARK_CONFIG_DIR=/nowhere "$asked" -G folders 2> /dev/null < /dev/null | sed -n 's/^Program:[[:space:]]*//p')
fi
FOLDERS=
case $home in
  */Contents/MacOS) FOLDERS=";s|${home%/MacOS}/PlugIns/wireshark|{plugins}|g;s|$home/extcap|{extcap}|g;s|$home|{program}|g" ;;
  /*) FOLDERS=";s|$home/plugins/wireshark|{plugins}|g;s|$home/extcap/wireshark|{extcap}|g;s|$home|{program}|g" ;;
esac
export FOLDERS
base=$(mktemp -d) || exit 2
trap 'rm -rf "$base"' EXIT
trap 'exit 2' INT TERM
printf '%s\n' "$@" > "$base/want"
awk -F'\t' -v all=$# 'FNR == NR { want[$1] = 1; next } !all || ($1 in want) || ($2 in want)' "$base/want" cases/list.tsv > "$base/chosen"
if [ "$what" = save ] && [ -z "$force" ]; then
  awk -F'\t' '{ f = "cases/ref/" $2 "/" $1 ".gz"; if ((getline x < f) < 0) print; else close(f) }' "$base/chosen" > "$base/todo"
else cp "$base/chosen" "$base/todo"; fi
total=$(($(wc -l < "$base/todo")))
[ $total -gt 0 ] || { echo "Nothing to do."; [ "$what" = save ]; exit; }
each=$((total / jobs / 5 + 1))
[ $each -le 20 ] || each=20
started=$(date +%s)
parallel "$jobs" "$each" "$base/todo" sh "$here/cases.sh" --worker "$what" "$base" "$PROGRAM"
took=$(($(date +%s) - started))
if [ "$what" = save ]; then
  cat "$base"/unsteady.* 2> /dev/null | sort > "$base/unsteady"
  echo "$total cases saved in $took seconds, except $(($(wc -l < "$base/unsteady"))) that tshark does not repeat"
  head -n 20 "$base/unsteady"
  cut -f1,2 cases/list.tsv | while read -r name group; do [ -f "cases/ref/$group/$name.gz" ] || printf '%s\n' "$name"; done > cases/unsteady.txt
  exit 0
fi
cat "$base"/result.* > "$base/results" 2> /dev/null
[ ! -f "$base"/without.* ] 2> /dev/null || true
LC_ALL=C awk -F'\t' -v lines="$lines" -v total="$total" -v took="$took" '
  $(NF) == "same" { good[$2]++; all[$2]++; fine++; next }
  { all[$2]++; bad[$2]++; if (lines == 0 || bad[$2] <= lines) {
      c = $3; for (i = 5; i <= NF - 3; i++) c = c " " ($i ~ /^[A-Za-z0-9_.,:=\/@%+-]+$/ ? $i : "\047" $i "\047")
      text[$2] = text[$2] sprintf("  %s: %s\n      real: %s\n      ours: %s\n", $1, c, $(NF - 1), $NF) } }
  END {
    printf "%d of %d cases the same, in %d seconds\n", fine, total, took
    for (g in all) printf "  %-10s %5d of %5d\n", g, good[g], all[g] | "sort"
    close("sort")
    for (g in bad) { printf "\n%s: %d differ\n%s", g, bad[g], text[g]; if (lines && bad[g] > lines) printf "  and %d more\n", bad[g] - lines }
    exit fine != total }' "$base/results"
