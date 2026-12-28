#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Options that no case of cases.sh has: the real program and ours run side by side, each in a folder of its own.
#
#   sh tests/port/options.sh PROGRAMS [FAMILY...]        PROGRAMS: a folder with tshark, capinfos and so on
#
# A line for each comparison: `same` or `DIFFERS`, the rows of docs/LEDGER.md that it shows, the command. Exit status 0 if
# all are the same. The exit status, both outputs and all files that are written count. JOBS at a time (3). VT_KEEP is a
# folder that keeps what differs, ONLY a pattern for the lines to run. Here belongs what needs a pipe, is random, or has the time of day or the process in it.
set -u
here=$(cd "$(dirname "$0")" && pwd)
. "$here/lib.sh"
tab=$(printf '\t')

# What may differ: the folder of the programs, process numbers, times of day, how long something took. Our plugins are not files,
# and the stack is our own: the program says nothing about loading and enlarging them. What the shell says of an abort has a number in it.
plain() {
  LC_ALL=C sed -E -e "s|$1/|{programs}/|g" -e "s|/private$2|{here}|g; s|$2|{here}|g" -e 's/\(([a-z0-9]+):[0-9]+\) [0-9:.]+/(\1:N) TIME/' \
    -e 's/^( \*\* \([a-z0-9]+):[0-9]+/\1:N/' -e 's/[0-9.]+ (µs|ms)/N \1/g' -e 's/_[0-9]{5}_[0-9]{14}/_N_DATE/g' -e 's/[A-Z0-9]{6}\.pcapng/XXXXXX.pcapng/g' -e '/Registered plugin: |Soft stack limit is |Abort trap: 6/d'
}

one() { # PROGRAMS FOLDER COMMAND: runs it there and tells what came of it
  rm -rf "$2"; mkdir -p "$2"
  for a in cap txt keys mmdb; do ln -s "$O_FILES/$a" "$2/$a"; done
  cp -R "$O_FILES/config" "$2/config"
  (cd "$2" && ulimit -c 0 && P=$1 WIRESHARK_CONFIG_DIR=$2/config HOME=/nowhere TZ=UTC sh -c "$3" > ../out 2> ../err < /dev/null; echo "exit status $?" > ../status) 2> /dev/null
  cat "$2/../status"; echo "--- output"; plain "$1" "$2" < "$2/../out"; echo "--- messages"; plain "$1" "$2" < "$2/../err"
  # Of a capture file only the packets count: its first block names the program.
  (cd "$2" && find . -type f ! -path './config/*' | plain "$1" "$2" | sort; for f in $(find . -type f ! -path './config/*' ! -name log | sort); do
    if n=$("$REAL/capinfos" -Mc "$f" 2> /dev/null | sed -n 's/^Number of packets: *//p') && [ -n "$n" ]; then
      echo "$n packets"; "$REAL/capinfos" -MtElsk "$f" 2> /dev/null | grep -v "^File name\|^File size"; "$REAL/tshark" -n -r "$f" -T fields -e frame.time_epoch -e frame.len -e frame.cap_len -e frame.comment -e frame.interface_id 2> /dev/null | cksum
    else plain "$1" "$2" < "$f" | cksum; fi
  done; [ ! -f log ] || plain "$1" "$2" < log)
}

if [ "${1:-}" = --worker ]; then
  shift; w=$(mktemp -d) || exit 1; mkdir -p "$w/real" "$w/ours"
  for line; do
    rows=${line%%"$tab"*}; command=${line#*"$tab"}
    one "$REAL" "$w/real/in" "$command" > "$w/want"; one "$OURS" "$w/ours/in" "$command" > "$w/got"
    if cmp -s "$w/want" "$w/got"; then printf 'same\t%s\t%s\t%s\n' "$rows" "$(($(wc -l < "$w/want")))" "$command"
    else
      printf 'DIFFERS\t%s\t%s\t%s\n' "$rows" "$(($(wc -l < "$w/want")))" "$command"
      if [ -n "${VT_KEEP:-}" ]; then mkdir -p "$VT_KEEP"; k=$VT_KEEP/$(printf '%s' "$command" | cksum | cut -d ' ' -f 1); cp "$w/want" "$k.real"; cp "$w/got" "$k.ours"; fi
      diff "$w/want" "$w/got" | grep '^[<>]' | head -n 6 | cut -c 1-200 | sed 's/^</    real:/; s/^>/    ours:/'
    fi
  done
  rm -rf "$w"; exit 0
fi

[ $# -gt 0 ] || { sed -n '/^#   sh/p' "$0" | sed 's/^# *//' >&2; exit 2; }
OURS=$(cd "$1" && pwd) || exit 2; shift
REAL=$(dirname "$(command -v tshark)")
O_FILES=$(mktemp -d) || exit 2
trap 'rm -rf "$O_FILES"' EXIT
# The commands do not quote the folder, and that of an app may have a space in it.
case $OURS in *" "*) ln -s "${OURS%/Contents/MacOS}" "$O_FILES/app"; OURS=$O_FILES/app/Contents/MacOS ;; esac
export OURS REAL O_FILES
ln -s "$CORPUS/cap" "$O_FILES/cap"; ln -s "$CORPUS/cases/files/keys" "$O_FILES/keys"
ln -s "$VT_REF/cenv/lib/libmaxminddb/t/maxmind-db/test-data" "$O_FILES/mmdb"
mkdir -p "$O_FILES/txt" "$O_FILES/config/profiles/Office"
. "$here/options-list.sh"
make_files "$O_FILES"
families=" $* "
list_all | while IFS=$tab read -r rows command; do
  [ "$families" = "  " ] || { f=${rows%% *}; case $families in *" ${f%-*} "*) ;; *) continue ;; esac; }
  printf '%s\t%s\n' "$rows" "$command"
done | grep -E -- "${ONLY:-}" > "$O_FILES/list"
parallel "${JOBS:-3}" 8 "$O_FILES/list" sh "$0" --worker > "$O_FILES/result"
cat "$O_FILES/result"
echo "$(grep -c '^same' "$O_FILES/result") the same, $(grep -c '^DIFFERS' "$O_FILES/result") not"
! grep -q '^DIFFERS' "$O_FILES/result"
