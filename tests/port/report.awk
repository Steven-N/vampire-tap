# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Sums up what compare.sh found. Its lines are described in differ.awk; protocols.tsv has the names of
# tshark's protocols. Exit status 1 if something differs.

# The filter name of a protocol, for the heading that -V prints and for the column of the packet list
function abbreviation(text,   t, n) {
  if (text ~ /^column:/) {
    t = substr(text, 8)
    return (t in short) ? short[t] : (tolower(t) in lower) ? lower[tolower(t)] : t
  }
  if (text !~ /^text:/) return text
  t = substr(text, 6)
  sub(/^\[/, "", t)
  if (t in found) return found[t]
  for (n = length(t); n > 0; n--) if (substr(t, 1, n) in long) return found[t] = long[substr(t, 1, n)]
  n = t
  sub(/[,:(].*/, "", n)
  return found[t] = n
}

BEGIN {
  short["802.11"] = "wlan"
  while ((getline line < "protocols.tsv") > 0) {
    split(line, w, "\t")
    if (!(w[1] in long)) long[w[1]] = w[3]
    if (!(w[2] in short)) short[w[2]] = w[3]
    if (!(tolower(w[3]) in lower)) lower[tolower(w[3])] = w[3]
  }
}

$1 == "R" {
  runs++; mode_runs[$3]++; mode_packets[$3] += $5; mode_same[$3] += $4
  if (!($2 in packets)) { captures++; packets[$2] = $5; good[$2] = $4 }
  if ($5 > packets[$2]) { good[$2] += $5 - packets[$2]; packets[$2] = $5 }
  if ($5 - $4 > packets[$2] - good[$2]) good[$2] = packets[$2] - ($5 - $4)
  if ($4 == $5 && $6 == "") { waiting[$2, $3] = 1; mode_good[$3]++; next }
  bad[$2] = 1
  if ($6 == "") next
  if ($6 ~ /^exit status/) { ends[$6]++; if (!($6 in example)) example[$6] = $2 " " $3; next }
  others++
  if (others <= 5) other[others] = $2 ", " $3 ": " $6
}

$1 == "D" {
  # All packets the same, but something around them is not
  if (($2, $3) in waiting) { delete waiting[$2, $3]; mode_good[$3]--; bad[$2] = 1 }
  p = abbreviation($5)
  g = $6
  gsub(/[0-9]+/, "#", g)
  if (!((p, $2) in hit)) { hit[p, $2] = 1; protocol[p]++ }
  k = p SUBSEP g
  if (!((k, $2) in hit)) { hit[k, $2] = 1; cause[k]++ }
  # The clearest example: details before the packet list, a small packet number before a large one.
  score = ($3 == "V" ? 0 : $3 == "V2" ? 1 : $3 ~ /^list/ ? 3 : 2) * 1000000 + $4
  if (!(k in best) || score < best[k]) {
    best[k] = score
    say[k] = sprintf("%s: %s, %s, packet %s\n        tshark: %s\n        ours:   %s", $6, $2, $3, $4, $8, $9)
  }
}

END {
  for (c in packets) { all += packets[c]; fine += good[c]; if (!(c in bad)) whole++ }
  printf "captures: %d of %d the same\npackets:  %d of %d the same (in all modes compared)\n", whole, captures, fine, all
  n = split("list list2 V V2 Vx json pdml", order, " ")
  for (i = 1; i <= n; i++) { m = order[i]; if (m in mode_runs)
    printf "  %-6s %6d of %6d runs, %8d of %8d packets\n", m, mode_good[m], mode_runs[m], mode_same[m], mode_packets[m] }
  printf "%d runs in %d seconds", jobs, seconds
  if (left > 0) printf ", %d left out because tshark does not repeat its own output there", left
  printf "\n"
  if (runs != jobs) { printf "%d runs gave no result\n", jobs - runs; broken = 1 }
  for (e in ends) printf "%s: %d runs, first %s\n", e, ends[e], example[e]
  for (i = 1; i <= others && i <= 5; i++) print other[i]
  if (others > 5) printf "and %d other runs with other messages\n", others - 5
  if (whole == captures && !broken) exit 0

  for (p in protocol) names[++np] = p
  if (np) print "\nDifferences by protocol, those in the most captures first. Only the first one in a packet counts:"
  for (i = 2; i <= np; i++) { p = names[i]; for (j = i - 1; j > 0 && protocol[names[j]] < protocol[p]; j--) names[j + 1] = names[j]; names[j + 1] = p }
  for (k in cause) { split(k, w, SUBSEP); list[w[1], ++size[w[1]]] = k }
  for (i = 1; i <= np; i++) {
    p = names[i]
    printf "\n%s: %d captures\n", p, protocol[p]
    m = size[p]
    for (shown = 0; shown < m && (lines == 0 || shown < lines); shown++) {
      top = ""
      for (j = 1; j <= m; j++) { k = list[p, j]; if (!(k in done) && (top == "" || cause[k] > cause[top])) top = k }
      done[top] = 1
      printf "    %d x %s\n", cause[top], say[top]
    }
    if (shown < m) printf "    and %d other fields\n", m - shown
  }
  exit 1
}
