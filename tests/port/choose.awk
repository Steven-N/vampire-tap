# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Chooses captures that together show nearly all fields in little time: always (nearly) the one that shows
# most new ones for each second that tshark needs for it. Prints capture, seconds, new fields, best first.
# coverage.sh -u makes core.txt and quick.txt of it.
#
#   awk -f choose.awk runs.tsv where.tsv

BEGIN { FS = OFS = "\t" }
FILENAME ~ /runs/ { cost[$1] += $6; if ($7 != "-") bad[$1] = 1; next }
# The captures that show the most of each protocol are enough to choose from.
{ if ($1 != last) { last = $1; n = 0; split("", kinds) } if (++kinds[$2] <= 4 && !($4 in bad) && !($4 in seen)) { seen[$4] = 1; who[++many] = $4 } }
END {
  for (i = 1; i <= many; i++) {
    f = "ref/" who[i] "/fields"; s = ""; m = 0
    while ((getline line < f) > 0) {
      split(line, w, "\t"); if (w[2] == "") continue
      k = w[1] "\t" w[2]; if (!(k in id)) id[k] = ++ids
      # A protocol counts as much as five fields.
      worth[id[k]] = w[1] == "P" ? 5 : 1
      s = s " " id[k]; m += worth[id[k]]
    }
    close(f)
    list[i] = s; price[i] = cost[who[i]] + 0.1; bound[i] = m / price[i]; if (bound[i] > best) best = bound[i]
  }
  # The limit goes down step by step; `bound` says what a capture gave when it was last looked at, and it
  # never gives more later.
  for (limit = best; limit >= 2; limit *= 0.8)
    for (i = 1; i <= many; i++) {
      if (bound[i] < limit) continue
      m = split(list[i], w, " "); gain = 0; s = ""
      for (k = 1; k <= m; k++) if (!(w[k] in done)) { gain += worth[w[k]]; s = s " " w[k] }
      list[i] = s; bound[i] = gain / price[i]
      if (bound[i] < limit) continue
      for (k = 1; k <= m; k++) done[w[k]] = 1
      bound[i] = 0; print who[i], price[i], gain
    }
}
