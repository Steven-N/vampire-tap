#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Which cases of tests/port/cases.sh show a row of docs/LEDGER.md: those that use its option or report.
#
#   sh tests/port/rows.sh [FAMILY...]        X-TSH, X-Z, X-INF, X-DFT, X-TYPE, X-RAW, X-RAND, X-MMDB
#
# A line for each row: Id, how many cases, how many of them show something, names of three, the option. A case of a
# report (-z) shows something if the real program says something else for a capture without packets.
# VT_ROWS is a folder that keeps what was found out for the next time.
set -u
here=$(cd "$(dirname "$0")" && pwd)
CORPUS=${CORPUS:-$VT_REF/corpus}
keep=${VT_ROWS:-$(mktemp -d)}
mkdir -p "$keep/empty"
export LC_ALL=C

# What each case prints: name, how many bytes, and the text of short ones, a line feed as a byte 1. All in one pass: each begins
# with its exit status, and they come in the order of the list.
if [ ! -s "$keep/outputs" ] || [ "$CORPUS/cases/list.tsv" -nt "$keep/outputs" ]; then
  awk -F"\t" -v d="$CORPUS/cases/ref/" '{ f = d $2 "/" $1 ".gz"; if ((getline x < f) >= 0) { close(f); print $1 "\t" f } }' "$CORPUS/cases/list.tsv" > "$keep/files"
  cut -f 2 "$keep/files" | xargs gzip -dc | tr "\t" " " | awk -v files="$keep/files" '
    function out() { if (name != "") printf "%s\t%d\t%s\n", name, size, (size < 6000 ? text : "long") }
    last == 2 { last = 0; if ($0 == "--- output") { out(); getline l < files; split(l, p, "\t"); name = p[1]; size = 0; text = ""; on = 1; next } }
    /^exit status [0-9]+$/ { last = 2; next }
    /^--- messages$/ { on = 0 }
    on { size += length($0) + 1; if (size < 6000) text = text $0 "\1" }
    END { out() }' > "$keep/outputs"
fi

# The reports of a capture without packets.
[ -s "$keep/none.pcap" ] || editcap -r "$CORPUS/cap/test/arp.pcap" "$keep/none.pcap" 999999 2> /dev/null
sed -n 's/^| X-Z-[0-9]* | `-z \([^`]*\)`.*/\1/p' "$here/../../docs/LEDGER.md" > "$keep/reports"
while read -r z; do
  [ -f "$keep/empty/$z" ] || WIRESHARK_CONFIG_DIR=/nowhere tshark -n -q -r "$keep/none.pcap" -z "$z" 2> /dev/null < /dev/null | tr "\t\n" " \1" > "$keep/empty/$z"
done < "$keep/reports"
(cd "$keep/empty" && for z in *; do printf '%s\t%s\n' "$z" "$(cat "$z")"; done) > "$keep/nothing"

awk -F'\t' -v want=" $* " '
  # Options of one letter without a value, which can stand together: -nq.
  BEGIN { flags["tshark"] = "2nVPxlqQgpILDhv"; flags["capinfos"] = "tEIFHkpcsdluaeoSyizxnDLTMRrBmbNqQCAKPhv"; flags["dftest"] = "VdDflsmtr0hv"; flags["rawshark"] = "hlmnpsv" }
  FILENAME ~ /outputs$/ { size[$1] = $2; sum[$1] = $3; next }
  FILENAME ~ /nothing$/ { none[$1] = $2; next }
  FILENAME ~ /list.tsv$/ {
    if (!($1 in sum)) next
    n++; name[n] = $1; tool[n] = $3; a = "\t"
    for (i = 5; i <= NF; i++) { if ($i == "--") break; a = a $i "\t" }
    line[n] = a; next
  }
  # The rows of the ledger
  {
    split($0, cell, / [|] /); id = substr(cell[1], 3); family = id; sub(/-[0-9]+$/, "", family)
    if (family !~ /^X-(TSH|Z|INF|DFT|TYPE|RAW|RAND|MMDB|ALL)$/) next
    if (want != "  " && index(want, " " family " ") == 0) next
    t = family == "X-INF" ? "capinfos" : family == "X-DFT" ? "dftest" : family == "X-TYPE" ? "captype" : family == "X-RAW" ? "rawshark" : family == "X-RAND" ? "randpkt" : family == "X-MMDB" ? "mmdbresolve" : family == "X-ALL" ? "" : "tshark"
    words = cell[2]; gsub(/\\[|]/, "|", words); k = 0; rest = words
    while (match(rest, /`[^`]*`/)) {
      m = split(substr(rest, RSTART + 1, RLENGTH - 2), part, /, /)
      for (j = 1; j <= m; j++) if (part[j] ~ /^-/) form[++k] = part[j]; else if (k > 0 && part[j] !~ /[ <]/) { v = form[k]; sub(/ .*/, "", v); form[++k] = v " " part[j] }
      rest = substr(rest, RSTART + RLENGTH)
    }
    found = 0; shown = 0; names = ""
    for (c = 1; c <= n; c++) {
      if (t != "" && tool[c] != t) continue
      hit = family == "X-TYPE"
      for (j = 1; j <= k && !hit; j++) hit = uses(line[c], form[j], tool[c])
      if (!hit) continue
      found++
      z = substr(form[1], 4)
      some = family == "X-Z" ? (sum[name[c]] != none[z]) : size[name[c]] > 0
      if (some) { shown++; if (shown <= 3) names = names (names == "" ? "" : ", ") name[c] }
    }
    printf "%s\t%d\t%d\t%s\t%s\n", id, found, shown, names, words
  }
  function uses(l, f, t,    o, v, p, letter) {
    p = match(f, /[ =<\[(]/); o = p ? substr(f, 1, p - 1) : f; v = p ? substr(f, p + 1) : ""
    if (v ~ /[<A-Z(\[|]/ && v !~ /^[a-z0-9_-]+$/) v = ""            # what is to be filled in
    if (v != "") return index(l, "\t" o "\t" v "\t") || index(l, "\t" o "\t" v ",") || index(l, "\t" o v "\t") || index(l, "\t" o "=" v)|| index(l, "\t" o "\t" v "=")
    if (index(l, "\t" o "\t") || (o ~ /^--/ && index(l, "\t" o "="))) return 1
    if (o ~ /^-[A-Za-z0-9]$/) {
      letter = substr(o, 2)
      if (index(flags[t], letter)) return l ~ ("\t-[" flags[t] "]*" letter "[" flags[t] "]*\t")
      return l ~ ("\t-" letter "[^\t]+\t")
    }
    return 0
  }' "$keep/outputs" "$keep/nothing" "$CORPUS/cases/list.tsv" "$here/../../docs/LEDGER.md"
