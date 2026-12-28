# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Makes payloads with every attribute of RADIUS and Diameter out of Wireshark's dictionaries, as hex
# digits with their length in front (4 bytes), which is how the search reads payloads:
#
#   awk -f seeds.awk -v what=radius dictionary*
#   awk -f seeds.awk -v what=diameter *.xml *.xml        (twice: the vendors first)
#   awk -f seeds.awk -v what=W /dev/null                W is dcerpc, rpc, tcap, ansi_tcap, afs, fix or ipmi
#   awk -f seeds.awk -v what=netflow sminmpec.h packet-netflow.c
#   awk -F'\t' -f seeds.awk -v what=oids -v group=G decodes.tsv        the identifiers of the dissector G

function hex(v, bytes) { return sprintf("%0" (2 * bytes) "x", v) }
function zeros(n,   s) { s = ""; while (n-- > 0) s = s "00"; return s }
function flush_packet(   s) {
  if (body == "") return
  s = what == "radius" ? "0101" hex(length(body) / 2 + 20, 2) "000102030405060708090a0b0c0d0e0f" body : \
    "01" hex(length(body) / 2 + 20, 3) "80000110" "01000000" "00000001" "00000001" body
  print hex(length(s) / 2, 4) s
  body = ""
}
# Short packets, because one bad attribute hides those behind it
function add(s) { if (length(body) + length(s) > 800) flush_packet(); body = body s }
function number_of(s,   k, v) {
  if (s !~ /^0x/) return s + 0
  v = 0; s = tolower(substr(s, 3))
  for (k = 1; k <= length(s); k++) v = v * 16 + index("0123456789abcdef", substr(s, k, 1)) - 1
  return v
}

# ---- RADIUS
function radius_value(type, flags,   tag) {
  tag = flags ~ /has_tag/
  if (type ~ /^(integer|signed|uint32|date)/) return tag ? "01000001" : "00000001"
  if (type == "string" || type == "String") return (tag ? "01" : "") "61622d31"
  if (type ~ /^(ipaddr|combo-ip)/) return "0a000001"
  if (type == "byte") return "01"
  if (type == "short" || type == "uint16") return "0001"
  if (type == "ipv6addr") return "20010db8000000000000000000000001"
  if (type == "ipv6prefix") return "004020010db800000000"
  if (type == "ipv4prefix") return "00180a000100"
  if (type == "ifid" || type == "integer64") return "0000000000000001"
  if (type == "ether") return "020000000001"
  if (type == "abinary") return "0101010000000000" zeros(24)
  return (tag ? "01" : "") "01020304"
}
function wrap_radius(path, value, vendor,   n, w, k, s, t, l) {
  n = split(path, w, ".")
  s = value
  for (k = n; k > 1; k--) s = hex(number_of(w[k]), 1) hex(length(s) / 2 + 2, 1) s
  if (vendor == "") {
    # 241 and so on have a second number in the first byte
    return hex(number_of(w[1]), 1) hex(length(s) / 2 + 2, 1) s
  }
  t = tbytes[vendor]; l = lbytes[vendor]
  s = hex(number_of(w[1]), t) (l ? hex(length(s) / 2 + t + l + more[vendor], l) : "") (more[vendor] ? "00" : "") s
  return "1a" hex(length(s) / 2 + 6, 1) hex(code[vendor], 4) s
}
what == "radius" && FNR == 1 { vendor = ""; depth = 0 }
what == "radius" { sub(/#.*/, "") }
what == "radius" && $1 == "VENDOR" {
  code[$2] = number_of($3); tbytes[$2] = 1; lbytes[$2] = 1; more[$2] = 0
  if ($4 ~ /^format=/) { split(substr($4, 8), f, ","); tbytes[$2] = f[1]; lbytes[$2] = f[2]; more[$2] = f[3] == "c" }
  next
}
what == "radius" && $1 == "BEGIN-VENDOR" { vendor = $2; next }
what == "radius" && $1 == "END-VENDOR" { vendor = ""; next }
what == "radius" && $1 == "BEGIN-TLV" { inside[++depth] = at[vendor, $2]; next }
what == "radius" && $1 == "END-TLV" { if (depth) depth--; next }
what == "radius" && $1 == "ATTRIBUTE" {
  path = depth ? inside[depth] "." $3 : $3
  at[vendor, $2] = path
  type = $4; sub(/\[.*/, "", type)
  if (type ~ /^(tlv|vsa|extended|long-extended|evs)$/) next
  if (vendor != "" && !(vendor in code)) next
  add(wrap_radius(path, radius_value(type, $5 " " $6), vendor))
  next
}

# ---- Diameter
function attribute(s, name,   k) {
  if (!match(s, name "=\"[^\"]*\"")) return ""
  k = substr(s, RSTART, RLENGTH); sub(/^[^"]*"/, "", k); sub(/"$/, "", k); return k
}
function put_avp(   v, n, own) {
  if (avp == "") return
  if (type ~ /^(Unsigned32|Integer32|Enumerated|VendorId|AppId)$/) v = "00000001"
  else if (type ~ /64$/) v = type ~ /Float/ ? "3ff0000000000000" : "0000000000000001"
  else if (type == "Float32") v = "3f800000"
  else if (type == "Time") v = "e8000000"
  else if (type ~ /Address$/) v = "00010a000001"
  else if (type == "grouped") v = "0000010c4000000c000007d1"
  else if (type == "DiameterURI") v = "6161613a2f2f612e62"
  else v = "612e6263"
  own = avp_vendor != "" && avp_vendor != "None" && (avp_vendor in code) && code[avp_vendor] ? hex(code[avp_vendor], 4) : ""
  n = 8 + length(own) / 2 + length(v) / 2
  add(hex(avp, 4) (own != "" ? "c0" : "40") hex(n, 3) own v zeros((4 - n % 4) % 4))
  avp = ""
}
what == "diameter" && FNR == 1 { put_avp(); if (FILENAME in been) second = 1; been[FILENAME] = 1; note = 0 }
what == "diameter" {
  line = $0
  # Comments may have old entries in them.
  if (note) { if (!sub(/^.*-->/, "", line)) next; note = 0 }
  gsub(/<!--[^>]*-->/, "", line)
  if (sub(/<!--.*/, "", line)) note = 1
  if (line ~ /<vendor /) { code[attribute(line, "vendor-id")] = attribute(line, "code") + 0 }
  if (!second) next
  if (line ~ /<avp /) { put_avp(); avp = attribute(line, "code") + 0; avp_vendor = attribute(line, "vendor-id"); type = "" }
  if (line ~ /<type /) type = attribute(line, "type-name")
  if (line ~ /<grouped/) type = "grouped"
}
# ---- Calls and answers of DCE/RPC and Sun RPC (see targets.awk for what comes before them): for each
# number of an operation a few patterns that are read as pointers, counts and values
function pattern(p, k, big,   v) {
  if (p == 0) return 0
  if (p == 1) return k % 4 == 0 ? 131072 + 4 * k : k % 4 == 2 ? 0 : 1
  if (p == 2) return 1
  if (p == 3) return int(rand() * 4)
  return rand() < 0.4 ? 131072 + 4 * k : int(rand() * 3)
}
function calls(   op, p, k, s, v) {
  srand(1)
  for (op = 0; op < (what == "rpc" ? 48 : 64); op++) for (p = 0; p < 7; p++) {
    s = ""
    for (k = 0; k < 40; k++) { v = what == "rpc" && pattern(p, k) > 1000 ? 4 : pattern(p, k); s = s (what == "rpc" ? hex(v, 4) : little(v)) }
    if (what == "rpc") { call = hex(op, 4) zeros(16) s; reply = hex(op + 1, 1) "0000000100000000" zeros(8) "00000000" s }
    else { call = hex(op, 1) "00" s; reply = little(op + 1) zeros(8) s }
    print hex(length(call) / 2, 4) call; print hex(length(reply) / 2, 4) reply
  }
}
function little(v) { return hex(v % 256, 1) hex(int(v / 256) % 256, 1) hex(int(v / 65536) % 256, 1) "00" }
# ---- BER: what stands behind an object identifier or an operation
function ber(tag, body,   n) { n = length(body) / 2; return tag (n < 128 ? hex(n, 1) : n < 256 ? "81" hex(n, 1) : "82" hex(n, 2)) body }
function argument(p,   k, s) {
  s = ""
  if (p == 0) { for (k = 0; k < 16; k++) s = s hex(128 + k, 1) "0101"; return ber("30", s) }
  if (p == 1) return "300f" "020101" "0a0101" "040101" "0101ff" "0c0141"
  if (p == 2) { for (k = 0; k < 8; k++) s = s ber(hex(160 + k, 1), "800101810101"); return ber("30", s) }
  if (p == 3) return "3105" "0403414243"
  if (p == 4) return "300d300b06035504030c0461626364"
  if (p == 5) return "0a0101"
  if (p == 6) return "03020055"
  return "1604" "61622e63"
}
what == "oids" && $1 == "ber.oid" && $3 == group {
  n++
  for (p = 0; p < 8; p++) { s = argument(p); s = hex(n, 2) "a082" hex(length(s) / 2, 2) s; print hex(length(s) / 2, 4) s }
}
function operations(   op, p, s) {
  for (op = 0; op < 128; op++) for (p = 0; p < 5; p++) {
    s = argument(p)
    if (what == "ansi_tcap") {
      s = "f2" substr(s, 3); if (!op) continue
      print hex(length(s) / 2 + 4, 4) "d10209" hex(op, 1) s
      s = hex(op, 1) ber("e8", ber("ea", "cf0101" s)); print hex(length(s) / 2, 4) s
    } else print hex(length(s) / 2 + 3, 4) "0201" hex(op, 1) s
  }
}
function afs_calls(   k, p, v, s, t, base) {
  srand(1)
  for (base = 0; base < 8; base++) for (k = 0; k < 60; k++) for (p = 0; p < 2; p++) {
    s = ""; for (v = 0; v < 40; v++) s = s hex(p ? int(rand() * 4) : 1, 4)
    t = hex(substr("130204500501001100080100", 3 * base + 1, 3) + k, 4) s; print hex(length(t) / 2, 4) t
    if (!base) { t = hex(k + 1, 4) "00000001000000010104000000000001" s; print hex(length(t) / 2, 4) t }
  }
}
# ---- Every tag of FIX, every element of NetFlow, the commands of IPMI
function hexof(s,   k, o) { if (!ASCII) for (k = 32; k < 127; k++) ASCII = ASCII sprintf("%c", k); o = ""; for (k = 1; k <= length(s); k++) o = o hex(index(ASCII, substr(s, k, 1)) + 31, 1); return o }
function fix_tags(   t, k, s, n) {
  for (t = 1; t < 2000; t += 30) {
    s = hexof("35=D") "01"
    for (k = t; k < t + 30; k++) if (k != 8 && k != 9 && k != 10 && k != 35) s = s hexof(k "=" (k % 2 ? "1" : "Y")) "01"
    n = length(s) / 2; s = hexof("8=FIX.4.4") "01" hexof("9=" n) "01" s hexof("10=000") "01"
    print hex(length(s) / 2, 4) s
  }
}
what == "netflow" && /#define[ \t]+VENDOR_[A-Z_0-9]+[ \t]+[0-9]+/ { code[$2] = $3 + 0 }
what == "netflow" && /\(VENDOR_[A-Z_]+ << 16\) \| +[0-9]+/ {
  s = $0; sub(/.*\(VENDOR_/, "VENDOR_", s); v = s; sub(/ .*/, "", v); sub(/.*\| */, "", s); s += 0
  if (v in code) elements[++ne] = s " " code[v]
}
function flow(from, size,   k, w, t, d, n, s) {
  t = d = ""; n = 0
  for (k = from; k < from + 12 && k <= ne; k++) {
    split(elements[k], w, " "); n++
    t = t hex(w[1] + (w[2] ? 32768 : 0), 2) (size ? hex(size, 2) : "ffff") (w[2] ? hex(w[2], 4) : "")
    d = d (size == 0 ? "03616263" : size == 1 ? "01" : substr("0a0000010000000100000000000000010000000000000001", 1, 2 * size))
  }
  t = hex(256 + from % 1000, 2) hex(n, 2) t; t = "0002" hex(length(t) / 2 + 4, 2) t
  d = hex(256 + from % 1000, 2) hex(length(d) / 2 + 4, 2) d
  s = "000a" hex(16 + (length(t) + length(d)) / 2, 2) "695d9780" "00000001" "00000001" t d
  print hex(length(s) / 2, 4) s
}
function flows(   k, j, w) {
  for (k = ne; k >= 1; k--) elements[k + 520] = elements[k]
  ne += 520; for (k = 1; k <= 520; k++) elements[k] = k " 0"
  split("4 1 2 8 16 6 0", w, " ")
  for (j = 1; j <= 7; j++) for (k = 1; k <= ne; k += 12) flow(k, w[j])
}
function ipmi(   f, c, s) {
  for (f = 0; f < 48; f++) { if (f > 13 && f < 44) continue; for (c = 0; c < 128; c++) {
    s = hex(4 * f, 1) hex(c, 1) (f % 2 ? "00" : "") "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
    print hex(length(s) / 2, 4) s; s = substr(s, 1, 12); print hex(length(s) / 2, 4) s } }
}
END {
  if (what == "tcap" || what == "ansi_tcap") operations()
  if (what == "afs") afs_calls()
  if (what == "fix") fix_tags()
  if (what == "ipmi") ipmi()
  if (what == "netflow") flows()
  if (what == "rpc" || what == "dcerpc") calls()
  if (what == "diameter") put_avp()
  flush_packet()
}
