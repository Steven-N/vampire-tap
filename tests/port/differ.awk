# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Finds where two outputs of tshark differ, packet by packet. The expected one comes on standard
# input, the other one is the file "actual". Prints, with tabs between:
#   R, name, mode, packets the same, packets, how the program ended
# and for each cause, which is the first difference in a packet:
#   D, name, mode, packet, protocol, field, packets with this cause, expected line, actual line

# Does this line start a packet?
function starts(line) {
  if (mode == "json") return line == "  {"
  if (mode == "pdml") return line == "<packet>"
  if (mode == "list" || mode == "list2") return 1
  return line ~ /^Frame [0-9]+: /
}

# block(0) reads the next packet of the expected output into E, block(1) of the actual one into A.
# Lines before the first packet are a block of their own. Gives the number of lines, 0 at the end.
function block(which,   n, line, more) {
  n = 0
  if (which in ahead) { line = ahead[which]; delete ahead[which] }
  else {
    more = which ? (getline line < actual) : (getline line < "-")
    if (more <= 0) return 0
  }
  while (1) {
    n++
    if (which) A[n] = line; else E[n] = line
    more = which ? (getline line < actual) : (getline line < "-")
    if (more <= 0) return n
    if (starts(line)) { ahead[which] = line; return n }
  }
}

function number(line,   w) {
  if (mode ~ /^list/) { split(line, w, " "); return w[1] + 0 }
  if (mode ~ /^V/ && line ~ /^Frame [0-9]+: /) { split(line, w, "[ :]"); return w[2] + 0 }
  return 0
}

function clean(s) { gsub(/\t/, " ", s); sub(/^ +/, "", s); return substr(s, 1, 160) }

# The protocol and the field of line i of the expected packet.
function place(i, n,   j, s, w) {
  proto = ""; field = ""
  if (i > n) i = n
  if (mode ~ /^list/) {
    s = E[i]
    if (match(s, /(\xe2\x86\x92|->) +[^ ]+ +[^ ]+/)) split(substr(s, RSTART, RLENGTH), w, " ")
    else split(s, w, " ")
    proto = "column:" w[3]
    field = "packet list"
  } else if (mode == "json") {
    for (j = i; j > 0; j--) if (E[j] ~ /^        "[^"]*": /) { split(E[j], w, "\""); proto = w[2]; break }
    for (j = i; j > 0; j--) if (E[j] ~ /^ *"[^"]*": /) { s = E[j]; sub(/^ *"/, "", s); sub(/": .*/, "", s); field = s; break }
  } else if (mode == "pdml") {
    for (j = i; j > 0; j--) if (E[j] ~ /^  <proto /) { split(E[j], w, "\""); proto = w[2]; break }
    if (match(E[i], /name="[^"]*"/)) field = substr(E[i], RSTART + 6, RLENGTH - 7)
    if (field == "" && match(E[i], /show="[^"]*"/)) field = substr(E[i], RSTART + 6, RLENGTH - 7)
  } else if (E[i] ~ /^[0-9a-f][0-9a-f][0-9a-f][0-9a-f]  / || E[i] ~ /^[^ ].* \([0-9]+ bytes?\):$/) {
    proto = field = "bytes"
  } else {
    for (j = i; j > 0; j--) if (E[j] ~ /^[^ ]/) { proto = "text:" E[j]; break }
    s = E[i]
    sub(/^ +/, "", s)
    sub(/^[01. ]+ = /, "", s)
    sub(/: .*/, "", s)
    field = s
  }
  if (proto == "") proto = "(output around the packets)"
}

function found(what, i, n,   k, w) {
  if (mode == "json" && i <= n && E[i] == "  }," && A[i] == "  }") return
  place(i, n)
  k = clean(proto) "\t" clean(field)
  w = k
  gsub(/[0-9]+/, "#", w)
  if (!(w in count)) {
    if (causes >= 60) return
    label[++causes] = w
    packet[w] = what == "more" ? number(A[1]) : at
    full[w] = k
    says[w] = ((what == "more" || i > n) ? "(nothing)" : clean(E[i])) "\t" ((what == "missing" || i > na) ? "(nothing)" : clean(A[i]))
  }
  count[w]++
}

# What a missing protocol changes in the frame's own lines. The protocol is worth more than these.
function vague(line) {
  return line ~ /^ *\[Protocols in frame: / || line ~ /"frame\.protocols"/
}

BEGIN {
  FS = "\001"
  same = 0; at = 0; have = -1
  while ((ne = block(0)) > 0) {
    if (starts(E[1])) { at = number(E[1]); if (!at) at = ++ordinal }
    if (have != 1) { na = block(1); have = na > 0 ? 1 : 0 }
    if (!have) { found("missing", 1, ne); continue }
    # A packet that is missing on one side must not make all others differ.
    here = number(E[1]); there = number(A[1])
    if (here && there && there > here) { found("missing", 1, ne); continue }
    while (here && there && there < here) {
      found("more", 1, ne)
      na = block(1)
      if (na == 0) break
      there = number(A[1])
    }
    have = 0
    if (na == 0) { found("missing", 1, ne); continue }
    noted = 0
    for (i = 1; i <= ne && i <= na; i++) if (E[i] != A[i]) {
      if (!vague(E[i])) break
      if (!noted) noted = i
    }
    if (i > ne && i > na) {
      if (!noted) { if (starts(E[1])) same++; continue }
      i = noted
    }
    found("other", i, ne)
  }
  while ((na = block(1)) > 0) { at = "end"; found("more", 1, 0) }
  if (!causes && ending == "") ending = "other line ends"
  printf "R\t%s\t%s\t%d\t%d\t%s\n", name, mode, same, packets, ending
  for (i = 1; i <= causes; i++) { w = label[i]
    printf "D\t%s\t%s\t%s\t%s\t%d\t%s\n", name, mode, packet[w], full[w], count[w], says[w] }
}
