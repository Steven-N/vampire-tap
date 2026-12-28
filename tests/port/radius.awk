# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Makes payloads for RADIUS from its dictionaries: packets with every attribute. Gives lines of hex, each a payload
# with its length in front, as answers.awk does. Give the files dictionary.* of resources/protocols/radius.

function hex(v, bytes) { return sprintf("%0" (2 * bytes) "x", v) }
function value(type, tagged) {
  sub(/\[.*/, "", type); type = tolower(type)
  if (type ~ /^(integer|date|signed|uint32|ipaddr|combo-ip)$/) return tagged ? "01000001" : type ~ /ip/ ? "0a000001" : "00000001"
  if (type == "integer64") return "0000000000000001"
  if (type ~ /^(short|uint16)$/) return "0001"
  if (type == "byte") return "01"
  if (type == "ether") return "020000000001"
  if (type == "ifid") return "0200000000000001"
  if (type == "ipv6addr") return "20010db8000000000000000000000001"
  if (type == "ipv6prefix") return "004020010db800000000"
  if (type == "ipv4prefix") return "00180a000100"
  if (type == "abinary") return "010100000a0000010a0000022020060000000000000000000000000000000000"
  return (tagged ? "01" : "") "616263"
}
function flush() { if (body != "") { all = "01" hex(++n % 256, 1) hex(20 + length(body) / 2, 2) "000102030405060708090a0b0c0d0e0f" body; print hex(length(all) / 2, 4) all }; body = "" }
function add(s) { if (length(body) + length(s) > 2600) flush(); body = body s }
function attribute(code, v,   w, k, m) {
  m = split(code, w, ".")
  for (k = 1; k <= m; k++) if (w[k] > (k == 1 && vendor != "" ? 256 ^ wide : 256) - 1) return ""
  for (k = m; k > 1; k--) v = vendor == "" && m > 1 && k == 2 && w[1] > 240 ? hex(w[k], 1) v : hex(w[k], 1) hex(2 + length(v) / 2, 1) v
  if (vendor == "") return hex(w[1], 1) hex(2 + length(v) / 2, 1) v
  if (extended) return hex(240 + extended, 1) hex(8 + length(v) / 2, 1) "1a" hex(number[vendor], 4) hex(w[1], 1) v
  v = hex(w[1], wide) (long ? hex(wide + long + more + length(v) / 2, long) : "") (more ? "00" : "") v
  return "1a" hex(6 + length(v) / 2, 1) hex(number[vendor], 4) v
}
{ sub(/#.*/, ""); $1 = $1 }
$1 == "VENDOR" { number[$2] = $3 + 0; form[$2] = $4 }
$1 == "BEGIN-VENDOR" {
  vendor = $2; wide = long = 1; more = 0
  extended = $3 ~ /Extended-Vendor-Specific-/ ? substr($3, length($3), 1) + 0 : 0
  if (form[$2] ~ /format=/) { split(substr(form[$2], 8), f, ","); wide = f[1]; long = f[2]; more = f[3] == "c" }
}
$1 == "END-VENDOR" { vendor = "" }
$1 == "ATTRIBUTE" && $3 ~ /^0x/ { v = 0; for (k = 3; k <= length($3); k++) v = 16 * v + index("0123456789abcdef", tolower(substr($3, k, 1))) - 1; $3 = v }
$1 == "ATTRIBUTE" && NF >= 4 && $3 ~ /^[0-9.]+$/ { code[$2] = $3; if ($4 !~ /^(tlv|extended|long-extended|evs|vsa)/) { s = attribute(outer != "" ? outer "." $3 : $3, value($4, /has_tag/)); if (length(s) < 512) add(s) } }
$1 == "BEGIN-TLV" { outer = outer == "" ? code[$2] : outer "." code[$2] }
$1 == "END-TLV" { if (!sub(/[.][^.]*$/, "", outer)) outer = "" }
END { flush() }
