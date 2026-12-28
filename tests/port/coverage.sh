#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Says for each protocol whether the corpus checks it, with how many packets, and how many of its
# fields these show.
#
#   sh tests/port/coverage.sh                  all protocols, those with most fields not shown first
#   sh tests/port/coverage.sh PROTOCOL...      these, with the names of the fields that no packet shows
#   sh tests/port/coverage.sh -n               the protocols that no packet reaches, and why
#   sh tests/port/coverage.sh -t               only the totals
#   sh tests/port/coverage.sh [-j JOBS] -u     counts again: after refs.sh has done new captures
#
# corpus/coverage.tsv has the numbers: protocol, its name, fields registered, fields shown, packets,
# captures, captures made for it. A protocol is checked if a capture with reference output has it.
# Fields that need a second look: text without a field ("_ws.expert" and such) counts as its protocol's.
set -u
here=$(cd "$(dirname "$0")" && pwd)
. "$here/lib.sh"
search=$CORPUS/work/search
tab=$(printf '\t')
cd "$CORPUS" || exit 1

if [ "${1:-}" = --worker ]; then
  shift
  fresh=$(mktemp -d) || exit 1
  fresh_config "$fresh"
  # The same number of packets as in the references.
  nice "$search" fields dict ref "${MOST:-3000}" "$@"
  rm -rf "$fresh"
  exit
fi

update() {
  work=$(mktemp -d) || exit 1
  trap 'rm -rf "$work"' EXIT
  trap 'exit 1' INT TERM
  cut -f1 captures.tsv | while IFS= read -r name; do [ -f "ref/$name/fields" ] || printf 'cap/%s\n' "$name"; done > "$work/todo"
  echo "$(($(wc -l < "$work/todo"))) captures to count" >&2
  parallel "$jobs" 20 "$work/todo" sh "$here/coverage.sh" --worker > /dev/null
  cut -f1 captures.tsv | while IFS= read -r name; do [ ! -f "ref/$name/fields" ] || printf 'ref/%s/fields\n' "$name"; done > "$work/files"
  LC_ALL=C awk -F'\t' -v OFS='\t' -v files="$work/files" -v where="$work/where" '
    FILENAME ~ /protocols.tsv$/ { name[$3] = $1; order[++n] = $3; next }
    { proto[$1] = $2; all[$2]++ }
    END {
      while ((getline f < files) > 0) {
        c = f; sub(/^ref\//, "", c); sub(/\/fields$/, "", c)
        made = c ~ /^(gen|heur|link|more)\//
        split("", shown); split("", most)
        while ((getline line < f) > 0) {
          split(line, w, "\t")
          # The options of TCP and such are protocols that are shown as fields.
          if (w[1] == "P" || (w[2] in name && !(w[2] in proto))) { packets[w[2]] += w[3]; captures[w[2]]++; if (made) own[w[2]]++; if (!(w[2] in shown)) shown[w[2]] = 0 }
          else { fields[w[2]] += w[3]; if (w[2] in proto) { p = proto[w[2]]; shown[p]++; if (w[3] + 0 > most[p] + 0) most[p] = w[3] } }
        }
        close(f)
        for (p in shown) print p, made ? 0 : 1, shown[p], c > where
        for (p in most) { byfield[p] += most[p]; incap[p]++; if (made) inown[p]++ }
      }
      for (x in fields) if (x in proto) seen[proto[x]]++
      # Some dissectors show their fields without a line for the protocol.
      for (p in byfield) if (!(p in packets)) { packets[p] = byfield[p]; captures[p] = incap[p]; own[p] = inown[p] }
      for (i = 1; i <= n; i++) { p = order[i]; print p, name[p], all[p] + 0, seen[p] + 0, packets[p] + 0, captures[p] + 0, own[p] + 0 }
      for (x in proto) if (!(x in fields)) print x, proto[x] | "sort > fields-missing.new"
    }' dict/protocols.tsv dict/fields.tsv > coverage.new
  # For compare.sh: the captures that show the most of each protocol, at most 30 made ones and 40 others
  LC_ALL=C sort -t"$tab" -k1,1 -k2,2n -k3,3rn -k4,4 "$work/where" | awk -F"$tab" '$1 $2 != last { last = $1 $2; n = 0 } ++n <= ($2 ? 40 : 30)' > where.new
  mv where.new where.tsv
  mv coverage.new coverage.tsv
  mv fields-missing.new fields-missing.tsv
  # The sets "quick" and "core" of compare.sh
  LC_ALL=C awk -f "$here/choose.awk" runs.tsv where.tsv > chosen.tsv
  head -n 100 chosen.tsv | cut -f1 | LC_ALL=C sort > quick.txt
  head -n 1200 chosen.tsv | cut -f1 | LC_ALL=C sort > core.txt
}

totals() {
  awk -F'\t' '{ n++; a += $3; s += $4; if ($5) c++; if ($5 && $3 && $4 == $3) full++; if ($5 && $4 * 2 >= $3) half++ }
    END { printf "%d of %d protocols are in a checked capture, %d of %d fields are shown\n%d protocols show all their fields, %d at least half of them\n", c, n, s, a, full, half }' coverage.tsv
}

jobs=6 what=
while getopts j:unt o; do
  case $o in j) jobs=$OPTARG ;; u) what=update ;; n) what=none ;; t) what=totals ;; *) exit 2 ;; esac
done
shift $((OPTIND - 1))
[ "$what" != update ] || update
[ -s coverage.tsv ] || { echo "There is no coverage.tsv yet: sh tests/port/coverage.sh -u" >&2; exit 2; }
case $what in
  update | totals) totals ;;
  none)
    # The reasons: written down in unreached.tsv, or found in the sources
    awk -F'\t' '
      FILENAME ~ /unreached/ { if (NF > 1) { name[++n] = "^(" $1 ")$"; reason[n] = $2 } next }
      FILENAME ~ /named/ { why[$1] = $2; next }
      $5 { next }
      { w = why[$1]; for (i = 1; i <= n; i++) if ($1 ~ name[i]) { w = reason[i]; break }
        printf "%-24s %5d fields  %s: %s\n", $1, $3, $2, (w == "") ? "can be shown, but no packet that does it has been made" : w }' "$here/unreached.tsv" dict/named.tsv coverage.tsv ;;
  *)
    if [ $# -gt 0 ]; then
      for p; do
        awk -F'\t' -v p="$p" '$1 == p { found = 1; printf "%s (%s): %s, %d of %d fields, %d packets in %d captures, %d of them made for it\n", $1, $2, $5 ? "checked" : "NOT checked", $4, $3, $5, $6, $7 }
          END { if (!found) print "There is no protocol " p }' coverage.tsv
        awk -F'\t' -v p="$p" '$2 == p { print "  not shown: " $1 }' fields-missing.tsv
      done
    else
      printf '%-26s %-8s %9s %9s %9s %8s\n' protocol checked packets fields "shown of" captures
      awk -F'\t' '{ print ($3 - $4) "\t" $0 }' coverage.tsv | sort -t"$(printf '\t')" -k1,1rn -k2,2 |
        awk -F'\t' '{ printf "%-26s %-8s %9d %9d %9d %8d\n", $2, $6 ? "yes" : "no", $6, $5, $4, $7 }'
      totals
    fi ;;
esac
