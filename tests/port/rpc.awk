# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Finds the DCE/RPC interfaces and the Sun RPC programs in Wireshark's dissectors:
#
#   awk -f rpc.awk packet-*.h packet-*.c          "dcerpc", file, UUID, version  or  "rpc", file, program, version

function hexed(s) { s = tolower(s); gsub(/0x|[ \t]/, "", s); return s }
function wide(s, n) { s = hexed(s); while (length(s) < n) s = "0" s; return substr(s, length(s) - n + 1) }
function number(s,   k, v) {
  gsub(/[ \t()]/, "", s)
  if (s in value) return value[s]
  sub(/[uUlL]+$/, "", s)
  if (s !~ /^0x/) return s ~ /^[0-9]+$/ ? s + 0 : -1
  v = 0; s = tolower(substr(s, 3))
  for (k = 1; k <= length(s); k++) v = v * 16 + index("0123456789abcdef", substr(s, k, 1)) - 1
  return v
}
function finish(   t, s, w, m, name, k, v, n, list, one) {
  if (text == "") return
  t = text
  while (match(t, /\/\*[^*]*\*+([^\/*][^*]*\*+)*\//)) t = substr(t, 1, RSTART - 1) " " substr(t, RSTART + RLENGTH)
  s = t
  while (match(s, /e_guid_t[ \t]+[A-Za-z0-9_]+[ \t]*=[ \t]*\{[^{}]*\{[^{}]*\}/)) {
    m = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
    sub(/^e_guid_t[ \t]+/, "", m); name = m; sub(/[ \t=].*/, "", name)
    sub(/^[^{]*\{/, "", m); gsub(/[{}]/, " ", m); n = split(m, w, ",")
    if (n < 11) continue
    v = wide(w[1], 8) wide(w[2], 4) wide(w[3], 4)
    for (k = 4; k <= 11; k++) v = v wide(w[k], 2)
    guid[name] = v
  }
  s = t
  while (match(s, /uint16_t[ \t]+ver_[A-Za-z0-9_]+[ \t]*=[ \t]*[0-9a-fA-Fx]+/)) {
    m = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
    sub(/^uint16_t[ \t]+/, "", m); name = m; sub(/[ \t=].*/, "", name); sub(/.*=[ \t]*/, "", m); value[name] = number(m)
  }
  s = t
  while (match(s, /dcerpc_init_uuid[ \t]*\([^;]*;/)) {
    m = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
    split(m, w, ","); gsub(/[& \t]/, "", w[3])
    if (w[3] in guid && !((w[3], w[4]) in did)) { did[w[3], w[4]] = 1; v = number(w[4]); if (v < 0) v = 0; print "dcerpc", file, guid[w[3]], v }
  }
  s = t
  while (match(s, /rpc_prog_vers_info[ \t]+[A-Za-z0-9_]+\[\][ \t]*=[ \t]*\{[^;]*;/)) {
    m = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
    sub(/^rpc_prog_vers_info[ \t]+/, "", m); name = m; sub(/\[.*/, "", name); sub(/^[^{]*\{/, "", m)
    versions[name] = ""
    while (match(m, /\{[ \t]*[A-Za-z0-9_]+[ \t]*,/)) { k = substr(m, RSTART + 1, RLENGTH - 2); m = substr(m, RSTART + RLENGTH); v = number(k); if (v >= 0) versions[name] = versions[name] " " v }
  }
  s = t
  while (match(s, /rpc_init_prog[ \t]*\([^;]*;/)) {
    m = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
    split(m, w, ","); v = number(w[2]); name = w[5]; gsub(/[ \t();]/, "", name)
    list = (name in versions) ? versions[name] : "1 2 3 4"; n = split(list, one, " ")
    for (k = 1; k <= n; k++) if (v > 0) print "rpc", file, v, one[k]
  }
}
BEGIN { OFS = "\t" }
FNR == 1 { finish(); text = ""; open = 0; file = FILENAME; sub(/.*\//, "", file) }
/^[ \t]*#[ \t]*define[ \t]+[A-Za-z0-9_]+[ \t]+(0x[0-9a-fA-F]+|[0-9]+)/ { d = $0; sub(/^[ \t]*#[ \t]*define[ \t]+/, "", d); split(d, q, /[ \t]+/); value[q[1]] = number(q[2]) }
# Only these statements are kept, each up to its semicolon.
!open && /e_guid_t[ \t]+[A-Za-z0-9_]+[ \t]*=|uint16_t[ \t]+ver_|dcerpc_init_uuid|rpc_prog_vers_info|rpc_init_prog/ { open = 1 }
open { sub(/\/\/.*/, ""); text = text " " $0; if (/;/) open = 0 }
END { finish() }
