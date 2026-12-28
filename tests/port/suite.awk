# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Takes the calls of tshark and its companions out of Wireshark's own test suite (test/suite_*.py), and
# prints them as cases for cases.sh: name, group, program, settings, arguments, with tabs between.
# Calls whose arguments are only known when the test runs are left out.

function error_at() { bad = 1 }

# Reads a string that starts at p of s: the text comes in str, p goes behind it.
function string(   raw, q, c, triple) {
  str = ""; raw = 0
  while ((c = substr(s, p, 1)) ~ /[rRbBfFuU]/) { if (c ~ /[rR]/) raw = 1; if (c ~ /[fF]/) error_at(); p++ }
  q = substr(s, p, 1)
  triple = substr(s, p, 3) == q q q
  p += triple ? 3 : 1
  while (p <= length(s)) {
    c = substr(s, p, 1)
    if (triple ? substr(s, p, 3) == q q q : c == q) { p += triple ? 3 : 1; return }
    if (c == "\\" && !raw) {
      p++
      c = substr(s, p, 1)
      if (c == "n") c = "\n"; else if (c == "t") c = "\t"; else if (c == "r") c = "\r"
      else if (c == "x") { c = sprintf("%c", hex(substr(s, p + 1, 2))); p += 2 }
      else if (c == "\n") c = ""
      else if (c !~ /[\\'"]/) c = "\\" c
    }
    str = str c
    p++
  }
  error_at()
}
function hex(h,   i, v) { h = tolower(h); for (i = 1; i <= length(h); i++) v = v * 16 + index("0123456789abcdef", substr(h, i, 1)) - 1; return v }

function space(   c) {
  while (p <= length(s)) {
    c = substr(s, p, 1)
    if (c == "#") { while (p <= length(s) && substr(s, p, 1) != "\n") p++ }
    else if (c !~ /[ \t\n]/) return
    else p++
  }
}
function starts(t) { return substr(s, p, length(t)) == t }
function quote_here() { return substr(s, p, 3) ~ /^[rRbBfFuU]?[rRbBfFuU]?['"]/ }

# One argument, in arg
function argument(   before) {
  arg = ""
  if (starts("capture_file(") || starts("os.path.join(dirs.key_dir")) {
    before = starts("capture_file(") ? "cap/test/" : "keys/"
    p += length(before == "keys/" ? "os.path.join(dirs.key_dir" : "capture_file(")
    space()
    if (starts(",")) p++
    space()
    if (!quote_here()) { error_at(); return }
    string()
    space()
    if (!starts(")")) { error_at(); return }
    p++
    arg = before str
  } else if (quote_here()) {
    while (quote_here()) { string(); arg = arg str; space() }
  } else error_at()
  space()
  if (!bad && !starts(",") && !starts(")") && !starts("]")) error_at()
  if (arg ~ /[\n\t]/) error_at()
}

function call(tool,   line, n, rest, env, i) {
  bad = 0; n = 0; line = ""
  while (!bad && p <= length(s)) {
    space()
    if (starts(")") || starts("]")) break
    argument()
    if (bad) return
    line = line "\t" (arg == "" ? "{empty}" : arg)
    n++
    if (starts(",")) p++
  }
  if (line ~ /\t-[wia]\t/ || line ~ /\t-w/ || line ~ /--(extcap|capture)/ || n == 0) return
  rest = substr(s, p, 300)
  env = "-"
  if (match(rest, /env *= *[A-Za-z0-9_]+/)) env = substr(rest, RSTART, RLENGTH)
  env = env ~ /user_tk/ ? "user_tk" : env ~ /test_env/ ? "keys" : "-"
  if (line ~ /\tcap\// || line ~ /\t-G/ || tool != "tshark") print name "-" (++number[name]), group, tool, env line
}

function text(   n, name_at, i, m) {
  p = 1
  while (match(substr(s, p), /def test_[A-Za-z0-9_]+|[(\[][ \n]*cmd_(tshark|capinfos|captype|text2pcap|editcap|mergecap|reordercap|dftest) *,/)) {
    found = substr(s, p + RSTART - 1, RLENGTH)
    p += RSTART + RLENGTH - 1
    if (found ~ /^def /) { name = file "-" substr(found, 10); continue }
    match(found, /cmd_[a-z0-9]+/)
    call(substr(found, RSTART + 4, RLENGTH - 4))
  }
}

# Filters: the last "dfilter = ..." goes with the check that follows it.
function filters(   found, f, kind, id) {
  p = 1
  while (match(substr(s, p), /def test_[A-Za-z0-9_]+|trace_file *= *|dfilter *= *|checkDFilter[A-Za-z]+\(/)) {
    found = substr(s, p + RSTART - 1, RLENGTH)
    p += RSTART + RLENGTH - 1
    bad = 0
    if (found ~ /^def /) { name = file "-" substr(found, 10); f = ""; continue }
    if (found ~ /^trace/) { if (quote_here()) { string(); if (!bad) trace = str }; continue }
    if (found ~ /^dfilter/) { if (quote_here()) { argument_text(); f = bad ? "" : str } else f = ""; continue }
    if (quote_here()) { argument_text(); f = bad ? "" : str }
    else if (!starts("dfilter")) continue
    if (f == "" || f ~ /[\n\t]/) continue
    id = name "-" (++number[name])
    print id "d", "dftest", "dftest", "macros", "--", f
    if (found ~ /ReadFilter/) print id, group, "tshark", "macros", "-n", "-r", "cap/test/" trace, "-2", "-R", f, "-T", "fields", "-e", "frame.number"
    else print id, group, "tshark", "macros", "-n", "-r", "cap/test/" trace, "-Y", f, "-T", "fields", "-e", "frame.number"
  }
}
function argument_text(   all) { all = ""; while (quote_here()) { string(); all = all str; space() } str = all; if (starts("%") || starts(".") || starts("*") || starts("+")) error_at() }

function done() {
  if (path == "") return
  file = path
  sub(/^.*\//, "", file); sub(/^(suite|group)_/, "", file); sub(/\.py$/, "", file)
  if (path ~ /suite_dfilter/) { group = "filter"; file = "f-" file; filters() } else { group = "suite"; text() }
}

BEGIN { OFS = "\t" }
FNR == 1 { done(); path = FILENAME; s = ""; trace = "" }
{ s = s $0 "\n" }
END { done() }
