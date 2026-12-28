#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Makes corpus/dict/: what the search for deep packets (search/) knows about the protocols.
#
#   sh tests/port/dict.sh
#
#   fields.tsv     field, protocol, mask, type, values that have a name (at most 400)
#   files.tsv      protocol or dissector or heuristic dissector, source file
#   words.tsv      source file, "I" and a number or "S" and a text that stands in it
#   rpc.tsv        interfaces of DCE/RPC and programs of Sun RPC: kind, source file, number, version
#   names.tsv      what a session asks for before an answer can be read: see names.awk
#   named.tsv      protocols that never stand in the output as protocols, and why: see named.awk
#   others         tables of tshark -G as they are
set -u
here=$(cd "$(dirname "$0")" && pwd)
. "$here/lib.sh"
TSHARK=${TSHARK:-tshark}
mkdir -p "$CORPUS/dict" && cd "$CORPUS/dict" || exit 1
work=$(mktemp -d) || exit 1
trap 'rm -rf "$work"' EXIT
fresh_config "$work"

"$TSHARK" -G fields > "$work/fields" 2>/dev/null &
"$TSHARK" -G values > "$work/values" 2>/dev/null &
"$TSHARK" -G dissectors > dissectors.tsv 2>/dev/null &
"$TSHARK" -G heuristic-decodes > heuristics.tsv 2>/dev/null &
"$TSHARK" -G decodes > decodes.tsv 2>/dev/null &
"$TSHARK" -G protocols > protocols.tsv 2>/dev/null &
"$TSHARK" -G dissector-tables > tables.tsv 2>/dev/null &
wait

# The values of a field come together, in one or more lines each.
LC_ALL=C awk -F'\t' '
  FILENAME != last { last = FILENAME; part++ }
  part == 1 {
    if ($1 != "V" && $1 != "R") next
    if (many[$2] >= 400) next
    if ($1 == "V" || $3 == $4) { many[$2]++; list[$2] = list[$2] "," $3 }
    else { many[$2] += 2; list[$2] = list[$2] "," $3 "," $4 }
    next
  }
  $1 == "F" && !($3 in seen) { seen[$3] = 1; print $3 "\t" $5 "\t" $7 "\t" $4 "\t" substr(list[$3], 2) }
' "$work/values" "$work/fields" > fields.tsv &

( cd "$VT_REF/src" && LC_ALL=C awk -f "$here/files.awk" epan/dissectors/*.c plugins/epan/*/*.c ) | LC_ALL=C sort -u > files.tsv &

( cd "$VT_REF/src" && LC_ALL=C awk -f "$here/named.awk" epan/dissectors/*.c plugins/epan/*/*.c ) > named.tsv &

( cd "$VT_REF/src/epan/dissectors"
  # The headers first: the numbers of the programs are in them.
  # shellcheck disable=SC2046
  LC_ALL=C awk -f "$here/rpc.awk" $(ls packet-*.h | grep -v template) $(grep -lE "dcerpc_init_uuid|rpc_init_prog" packet-*.c ../../plugins/epan/*/*.c) ) > rpc.tsv &

( cd "$VT_REF/src/epan/dissectors"
  # shellcheck disable=SC2046
  LC_ALL=C awk -f "$here/names.awk" $(grep -l "strcmp(operation, " packet-*.c) packet-mbim.c packet-ceph.c packet-json_3gpp.c packet-ain.c $(find "$VT_REF/cenv/gen" -name packet-ncp2222.c | head -1) ) > names.tsv &

# Four at a time, each with a file of its own, or their lines would mix.
( cd "$VT_REF/src" && ls epan/dissectors/*.c plugins/epan/*/*.c > "$work/files"
  parallel 4 250 "$work/files" sh -c 'awk=$1 out=$2; shift 2; LC_ALL=C awk -f "$awk" "$@" >> "$out.$$"' sh "$here/words.awk" "$work/words"
  cat "$work"/words.* ) > words.tsv &
wait
wc -l *.tsv
