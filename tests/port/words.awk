# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Finds the numbers and texts in C files: message types, magic numbers, key words. For dict.sh.

# What a header of the same name has belongs to the file: packet-mq.h to packet-mq.c.
BEGIN {
  for (i = 1; i < ARGC; i++) { a[++n] = ARGV[i]; h = ARGV[i]; sub(/c$/, "h", h); if ((getline line < h) > 0) a[++n] = h; close(h) }
  for (i = 1; i <= n; i++) ARGV[i] = a[i]
  ARGC = n + 1
}
FNR == 1 { last = f; f = FILENAME; sub(/^.*\//, "", f); sub(/h$/, "c", f); if (f != last) { split("", had); ni = ns = nm = 0 } }
/^[ \t]*(\*|\/\*|\/\/)/ { next }
# These say that the protocol uses BER or PER: see search/src/mutate.blood.
/^#include "packet-[bp]er.h"/ { split($0, w, "\""); print f "\tS\t" w[2]; next }

# Magic numbers written as arrays of bytes, over one line or more
/(uint8_t|unsigned char|char|uint8)[ \t]+[A-Za-z_0-9]+\[[^]]*\][ \t]*=[ \t]*\{/ { array = ""; inside = 1 }
inside {
  s = $0; gsub(/\/\*[^*]*\*\//, "", s); array = array " " s
  if (s ~ /\}/ || length(array) > 900) { inside = 0; magic(array) }
}

/case |==|#define|\{ *(0x)?[0-9]/ {
  s = $0
  sub(/\/\*.*/, "", s)
  while (match(s, /(^|[^A-Za-z0-9_.])(0[xX][0-9a-fA-F]+|[0-9]+)/)) {
    v = substr(s, RSTART, RLENGTH)
    s = substr(s, RSTART + RLENGTH)
    gsub(/[^0-9a-fA-FxX]/, "", v)
    v = tolower(v)
    if (length(v) <= 18 && ni < 600 && !(("I" v) in had)) { had["I" v] = 1; ni++; print f "\tI\t" v }
  }
}

/"/ {
  if ($0 ~ /hf_|HFILL|FT_|proto_tree_add|expert|prefs|col_|report|ws_|DISSECTOR|&ei_|#include/) next
  n = split($0, w, "\"")
  for (i = 2; i < n; i += 2)
    if (length(w[i]) >= 2 && length(w[i]) <= 40 && w[i] !~ /%/ && ns < 500 && !(("S" w[i]) in had)) {
      had["S" w[i]] = 1
      ns++
      print f "\tS\t" w[i]
    }
}

function magic(s,   n, w, i, o) {
  sub(/^[^{]*\{/, "", s); if (!sub(/\}.*/, "", s)) return
  gsub(/\047,\047/, "0x2c", s); gsub(/[ \t]/, "", s); sub(/,$/, "", s)
  n = split(s, w, ","); if (n < 2 || n > 40 || nm >= 200) return
  o = ""
  for (i = 1; i <= n; i++) {
    if (w[i] ~ /^\047[^\\]\047$/) o = o substr(w[i], 2, 1)
    else if (w[i] ~ /^0[xX][0-9a-fA-F][0-9a-fA-F]?$/) o = o "\\x" substr("0" tolower(substr(w[i], 3)), length(w[i]) - 2, 2)
    else if (w[i] ~ /^[0-9]+$/ && w[i] < 256) o = o "\\x" sprintf("%02x", w[i])
    else return
  }
  if (!(("S" o) in had)) { had["S" o] = 1; nm++; print f "\tS\t" o }
}
