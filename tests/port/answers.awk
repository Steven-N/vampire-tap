# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Payloads to start with for the sessions of carriers.awk, as hex digits with their length in front (4 bytes):
#
#   awk -F'\t' -f answers.awk -v what=W names.tsv       W is zdp, scsi, usbms, cdr, iso8583, json, path, ain, ceph, mbim, ncp, or giop with -v file=SOURCE
#   awk -f answers.awk -v what=W /dev/null            whole files: elf, blf, rtpdump; erf and rsp
#   awk -f answers.awk -v what=xml NAME.dtd             documents with every element and attribute

function hex(v, bytes) { return sprintf("%0" (2 * bytes) "x", v) }
function again(h, n,   s) { s = ""; while (n-- > 0) s = s h; return s }
function put(s) { print hex(length(s) / 2, 4) s }
BEGIN { for (k = 1; k < 256; k++) code[sprintf("%c", k)] = k }
function hexof(s,   k, o) { o = ""; for (k = 1; k <= length(s); k++) o = o hex(code[substr(s, k, 1)], 1); return o }

what == "json" && $1 == "json" { put(hexof("{\"" $3 "\":\"0102030405060708090a0b0c0d0e0f1011121314151617\"}")); put(hexof("{\"" $3 "\":[\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB\"]}")) }
what == "path" && $1 == "path" { s = "{\"supportedFeatures\":\"ffffffffffffffff\",\"suppFeat\":\"5\"}"; put(hexof("POST " $3 " HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nContent-Length: " length(s) "\r\n\r\n" s)) }
what == "ncp" && $1 == "ncp" { n++; h = hex(n % 256, 1) hex(1 + int(n / 256), 1) "0000"; put(h again("00", 180)); put(h again("01000000", 60)) }
# The operation asked for with everything one argument can hold, and answers for a transaction by its place
what == "ain" && $1 == "ain" {
  n++
  for (e = 0; e < 3; e++) {
    a = ""; for (k = 0; k < 40; k++) a = a (k < 31 ? hex((e == 1 ? 160 : 128) + k, 1) : "9f" hex(k, 1)) (e == 1 ? "03800101" : e ? "0400010203" : "0101")
    if (e == 1) { a = ""; for (k = 0; k < 30; k++) a = a hex(160 + k, 1) "03800101" }
    a = "3081" hex(length(a) / 2, 1) a
    put("d102" hex($3, 2) a); put(hex(n, 1) a)
  }
}
what == "ceph" && $1 == "ceph" { h = substr($3, 3, 2) substr($3, 1, 2); for (k = 1; k < 9; k += 2) { put(h hex(k, 1) again("00", 300)); put(h hex(k, 1) again("01000000", 60)); put(h hex(k, 1) again("01", 200)) } }
what == "giop" && $1 == "giop" && $2 == file {
  n++; split($3, x, "@"); if (!(x[2] in key)) key[x[2]] = ++m
  o = hexof(x[1]) "00"; len = length(o) / 2; while (length(o) % 8) o = o "00"
  r[1] = again("00", 200); r[2] = again("00000001", 60); r[3] = again("0000000441424300", 30); r[4] = again("0000000100000004414243000000000000000001", 12)
  for (k = 1; k <= 4; k++) { put(hex(key[x[2]], 1) hex(len, 4) o "00000000" r[k]); put(hex(n, 1) r[k]) }
}

# Documents
what == "xml" { text = text " " $0 }
function open_tag(e,   n, w, k, s) { s = "<" e; n = split(attributes[e], w, " "); for (k = 1; k <= n; k++) s = s " " w[k] "=\"1\""; return s ">" }
function document(e, path,   n, w, k, s) {
  s = open_tag(e); n = split(children[e], w, " ")
  if (n == 0) s = s "1"
  for (k = 1; k <= n; k++) if (index(path, " " w[k] " ") == 0) s = s document(w[k], path w[k] " ")
  return s "</" e ">"
}
function write_out(e, before, after, path,   s, n, w, k) {
  s = depth(path) < 7 ? document(e, path) : open_tag(e) "1</" e ">"
  if (length(before s after) < 3500 || depth(path) > 6) { put(hexof(before s after)); return }
  n = split(children[e], w, " ")
  for (k = 1; k <= n; k++) if (index(path, " " w[k] " ") == 0) write_out(w[k], before open_tag(e), "</" e ">" after, path w[k] " ")
}
function depth(path,   w) { return split(path, w, " ") }
function read_dtd(   s, n, w, k, name, body, entity, j, a) {
  s = text
  gsub(/[ \t\r\n]+/, " ", s)
  while (match(s, /<!--/)) { k = index(substr(s, RSTART), "-->"); if (!k) break; s = substr(s, 1, RSTART - 1) substr(s, RSTART + k + 2) }
  while (match(s, /<![A-Z]+ [^>]*>/)) {
    k = substr(s, RSTART + 2, RLENGTH - 3); s = substr(s, RSTART + RLENGTH)
    for (name in entity) while ((j = index(k, "%" name ";"))) k = substr(k, 1, j - 1) entity[name] substr(k, j + length(name) + 2)
    n = split(k, w, " ")
    if (w[1] == "ENTITY" && w[2] == "%") { body = k; sub(/^[^"\047]*["\047]/, "", body); sub(/["\047][^"\047]*$/, "", body); entity[w[3]] = body }
    else if (w[1] == "ELEMENT") {
      if (root == "") root = w[2]
      name = w[2]; body = k; sub(/^ELEMENT +[^ ]+/, "", body); gsub(/#PCDATA|EMPTY|ANY|[()|,*+?]/, " ", body)
      n = split(body, w, " "); body = " "; for (j = 1; j <= n; j++) if (index(body, " " w[j] " ") == 0) body = body w[j] " "
      children[name] = body
    } else if (w[1] == "ATTLIST") {
      name = w[2]; body = k; sub(/^ATTLIST +[^ ]+ */, "", body); gsub(/\([^)]*\)/, "CDATA", body); gsub(/"[^"]*"|\047[^\047]*\047/, "#IMPLIED", body); gsub(/#FIXED +/, "", body)
      n = split(body, a, " "); for (j = 1; j <= n; j += 3) attributes[name] = attributes[name] " " a[j]
    }
  }
}
# ---- Whole files. le: a number with its low byte first
function le(v, bytes,   s) { s = ""; while (bytes-- > 0) { s = s hex(v % 256, 1); v = int(v / 256) } return s }
function elf(wide,   n, name, type, body, k, w, at, names, start, s, heads, data, sym, dyn, frame) {
  w = wide ? 8 : 4; n = split(".text .shstrtab .strtab .symtab .dynamic .dynstr .eh_frame .eh_frame_hdr .note", name, " ")
  split("1 3 3 2 6 3 1 1 7", type, " ")
  names = "00"; for (k = 1; k <= n; k++) { start[k] = length(names) / 2; names = names hexof(name[k]) "00" }
  for (k = 0; k < 8; k++) sym = sym le(k, 4) (wide ? hex(16 * (k % 3) + k, 1) hex(k % 4, 1) le(k == 7 ? 65521 : k, 2) le(4096 + k, 8) le(16, 8) : le(4096 + k, 4) le(16, 4) hex(16 * (k % 3) + k, 1) hex(k % 4, 1) le(k == 7 ? 65521 : k, 2))
  split("1 2 3 4 5 12 14 16 21 24 30 1879047925 1610612750 0", dyn, " "); for (k = 1; k <= 14; k++) s = s le(dyn[k], w) le(4096 + k, w)
  frame = le(20, 4) le(0, 4) "01" "7a5200" "01" "78" "10" "01" "1b" "0c070890010000" le(20, 4) le(28, 4) le(4096, 4) le(32, 4) "00" "00410e108602430d" le(0, 4)
  body[1] = again("90", 16); body[2] = names; body[3] = "006d61696e00666f6f00"; body[4] = sym; body[5] = s; body[6] = "006c6962632e736f2e3600"
  body[7] = frame; body[8] = "011b033b" le(16, 4) le(2, 4) le(4096, 4) le(64, 4) le(4112, 4) le(96, 4); body[9] = le(4, 4) le(4, 4) le(1, 4) "474e5500" "01020304"
  at = (wide ? 64 : 52) + 2 * (wide ? 56 : 32); data = ""; heads = again("00", wide ? 64 : 40)
  for (k = 1; k <= n; k++) {
    heads = heads le(start[k], 4) le(type[k], 4) le(k == 1 ? 6 : 2, w) le(4096 + at, w) le(at, w) le(length(body[k]) / 2, w) le(k == 4 ? 3 : 0, 4) le(0, 4) le(1, w) le(k == 4 ? (wide ? 24 : 16) : k == 5 ? 2 * w : 0, w)
    data = data body[k]; at += length(body[k]) / 2
  }
  s = "7f454c46" (wide ? "02" : "01") "01010000" again("00", 7) le(2, 2) le(wide ? 62 : 3, 2) le(1, 4) le(4096, w) le(wide ? 64 : 52, w) le(at, w) le(0, 4) le(wide ? 64 : 52, 2) le(wide ? 56 : 32, 2) le(2, 2) le(wide ? 64 : 40, 2) le(n + 1, 2) le(2, 2)
  for (k = 1; k < 3; k++) s = s le(k, 4) (wide ? le(5, 4) : "") le(200, w) le(4096, w) le(4096, w) le(16, w) le(16, w) (wide ? "" : le(5, 4)) le(1, w)
  return s data heads
}
function blf_object(kind, form, body) { return "4c4f424a" le(form ? 32 : 16, 2) le(form ? form : 1, 2) le((form ? 32 : 16) + length(body) / 2, 4) le(kind, 4) (form ? le(2, 4) le(1, 2) le(1, 2) le(1000000, 8) : "") body }
function files(   k, s, e) {
  if (what == "elf") { put(elf(0)); put(elf(1)) }
  if (what == "blf") for (k = 0; k < 140; k++) for (e = 0; e < 3; e++) {
    s = e == 0 ? again("00", 240) : e == 1 ? again("01000000", 60) : again("02000200", 40)
    s = k == 10 ? le(0, 2) again("00", 6) le(152, 4) again("00", 4) blf_object(e == 2 ? 92 : 65 + e, 1, again("01000800", 30)) : s
    put("4c4f4747" le(144, 4) le(4080200, 4) "02060b00" le(400, 8) le(800, 8) le(1, 4) le(0, 4) "ea0701000500020003000400050006000a" "ea070100050002000300040005000600" again("00", 71) blf_object(k, k == 10 ? 0 : 1 + e % 2, s))
  }
  if (what == "rtpdump") for (e = 0; e < 3; e++) put(hexof("#!rtpplay1.0 " (e ? "10.0.0.1/5004" : "224.2.0.1/3456") "\n") "657a1f8000000000" "0a000001" "138c0000" "0018" "0010" "00000001" "80600001000000010000000201020304" "0014" "0000" "00000014" "80c80002000000010000000200000003")
}
# Every tag of every section that ERF's metadata have, and one record of each other type
function erf_record(type, body,   n) { n = length(body) / 2; return "00000000" "00b95569" hex(type, 1) "04" hex(16 + n, 2) "0000" hex(n, 2) body }
function erf(   section, k, e, n, w, s, m) {
  n = split("1 88 128 189 193 238 256 265 321 324 384 423", w, " ")
  for (section = 65280; section < 65297; section++) {
    s = hex(section, 2) "0004" "00010000"; m = 0
    for (e = 1; e < n; e += 2) for (k = w[e]; k <= w[e + 1]; k++) {
      s = s hex(k, 2) "0010" (k % 2 ? "00000001000000020000000300000004" : "0a000001c0a80001000000000000000a")
      if (++m % 60 == 0) { put(erf_record(27, s)); s = hex(section, 2) "0004" "00010000" }
    }
    put(erf_record(27, s))
  }
  for (k = 0; k < 256; k++) { put(erf_record(k, again("00", 64))); put(erf_record(k, again("8001020304050607", 8))) }
}
# Messages of remote SIM provisioning: each function with plain and with nested members, alone and in the common request
function rsp(   k, e, s, a, m) {
  for (k = 32; k < 105; k++) for (e = 0; e < 6; e++) {
    a = ""; for (m = 0; m < 24; m++) a = a hex((e % 3 == 1 ? 160 : 128) + m, 1) (e % 3 == 1 ? "03800101" : e % 3 ? "0400010203" : "0101")
    s = "bf" hex(k, 1) (length(a) < 256 ? "" : "81") hex(length(a) / 2, 1) a
    if (e > 2) s = "a2" (length(s) < 256 ? "" : "81") hex(length(s) / 2, 1) s
    put(s)
  }
}
# The commands that a headset's dissector knows, asked, set and answered
what == "at" && /^ *\{ "[^"]+", *"/ {
  split($0, w, "\""); c = w[2]; if (c !~ /^[+A-Z]/) next
  put(hexof("AT" c "=1,2,3\r")); put(hexof("AT" c "?\r")); put(hexof("AT" c "=?\r")); put(hexof("AT" c "\r")); put(hexof("AT" c "=\"1\",\"abc\",145,0,1,\"x\"\r"))
  put(hexof("\r\n" c ": 1,2,3,4,5,6\r\n")); put(hexof("\r\n" c ": \"abc\",0,1,\"x\",129\r\n")); put(hexof("\r\n" c "\r\n")); put(hexof("\r\n" c ": (0-5),(1,2),(\"abc\",(0,1))\r\n"))
}
END {
  if (what == "erf") erf()
  if (what == "rsp") rsp()
  files()
  records()
  shapes()
  if (what == "zdp") for (k = 0; k < 256; k++) { v = int(k / 2); if (v >= 64) continue; h = hex(v, 1) (k % 2 ? "80" : "00"); put(h "01" again("00", 60)); put(h "0100" again("01", 60)) }
  if (what == "scsi") for (k = 0; k < 256; k++) { put(hex(k, 1) again("00", 31)); put(hex(k, 1) again("00", 250)); put(hex(k, 1) again("0002", 120)); put(hex(k, 1) again("01", 47)) }
  if (what == "mbim") for (k = 1; k <= 24; k++) { h = hex(k, 1) hex(k, 1); put(h again("00", 400)); put(h again("01000000", 100)); h = hex(k, 1); put(h "00" again("00", 400)); put(h "01" again("00", 400)); put(h "0002000000" again("20000000", 60)); put(h "01" again("20000000", 60)) }
  # Card messages with all fields, and with one: digits as text or packed, the bit map as text or not
  if (what == "iso8583") for (k = 0; k <= 128; k++) for (e = 0; e < 4; e++) {
    m = ""; for (v = 0; v < 16; v++) { b = 0; for (i = 0; i < 8; i++) b = b * 2 + (k == 0 || 8 * v + i + 1 == k || (k > 64 && v + i == 0)); m = m hex(b, 1) }
    if (k && k <= 64) m = substr(m, 1, 16)
    m = "0000" (e % 2 ? "30323030" : "0200") (e > 1 ? hexof(m) : m); put(m again(e % 2 ? "3031" : "01", k ? 60 : 500))
  }
  if (what == "cdr") { for (k = 16; k < 31; k++) put(hex(160 + k, 1) "0c800101810101a203800101"); for (k = 31; k < 110; k++) put("bf" hex(k, 1) "0c800101810101a203800101") }
  # A command, its data, and how it went
  if (what == "usbms") for (k = 0; k < 256; k++) { h = "01020304"; put("55534243" h "00010000" "80" "00" "10" hex(k, 1) again("00", 6) "ff" again("00", 8)); put(again(k % 2 ? "00" : "0001", 128)); put("55534253" h "00000000" "00") }
  if (what == "xml") { read_dtd(); if (root != "") write_out(root, "<?xml version=\"1.0\"?>", "", " " root " "); if (root != "") for (e in children) if (e != root) write_out(e, "<" root ">", "</" root ">", " " root " " e " ") }
}
# One record of each kind that X2 and X3 of lawful interception have, and attributes of Bluetooth's services
function records(   k, e, s, m, tag) {
  if (what == "xiri") for (k = 1; k <= 190; k++) for (e = 0; e < 2; e++) {
    s = ""
    for (m = 1; m <= 24; m++) s = s (e == 0 ? hex(128 + m, 1) "0101" : hex(160 + m, 1) "0381" "0101")
    tag = k < 31 ? hex(160 + k, 1) : k < 128 ? "bf" hex(k, 1) : "bf81" hex(k - 128, 1)
    put(tag (length(s) < 256 ? hex(length(s) / 2, 1) : "81" hex(length(s) / 2, 1)) s)
  }
  if (what == "rdm_etc") for (k = 33024; k < 61456; k++) if (k < 33120 || k > 36863 && k % 4096 < 16) for (e = 0; e < 3; e++) put(hex(k, 2) again(e == 0 ? "00" : e == 1 ? "01" : "0002", e == 2 ? 12 : 4) "0000")
  if (what == "sdp") for (k = 4096; k < 5200; k++) if (k < 4099 || k >= 4353 && k < 4417 || k >= 4608 && k < 4614 || k >= 4867 && k < 4870 || k >= 5120 && k < 5123) {
    s = "0900013503" "19" hex(k, 2) "0900043510" "3506190100" "09" "0019" "3506190019" "090103"
    for (m = 512; m < 528; m++) s = s "09" hex(m, 2) "090001"
    put(s "00"); s = "0900013503" "19" hex(k, 2)
    for (m = 768; m < 800; m++) s = s "09" hex(m, 2) (m % 2 ? "0801" : "090001")
    put(s "00")
  }
}
# Shapes of BER: what operations of X.500 and its like can start with. The first byte is the operation.
function tlv(tag, body,   n) { n = length(body) / 2; return tag (n < 128 ? hex(n, 1) : n < 256 ? "81" hex(n, 1) : "82" hex(n, 2)) body }
# what stands under a tag: 0 a number, 1 a set, 2 a sequence, 3 a name, 4 a text
function under(kind) {
  return kind == 0 ? "020101" : kind == 1 ? tlv("31", "8001018101018201018301018401018501018601018701018801018901018a01018b0101") \
    : kind == 2 ? tlv("30", "0201010a010101010104016112016104030001020c0161") : kind == 3 ? tlv("30", tlv("31", tlv("30", "0603550403" "130161"))) : kind == 4 ? "130161" \
    : kind == 5 ? "0603550403" : kind == 6 ? tlv("31", tlv("30", "0603550403" "130161")) : tlv("30", tlv("30", "0603550403" tlv("31", "130161")))
}
function shapes(   o, e, k, s, body, outer) {
  if (what != "ber") return
  split("30 31 a0 a1 a2 a3 a4 a5 a6 a7 a8 a9", outer, " ")
  for (o = 1; o <= 12; o++) for (e = 0; e < 8; e++) {
    s = ""; for (k = 0; k < 28; k++) s = s tlv(hex(160 + k, 1), under(e)); body = s
    put("01" tlv(outer[o], s)); put("02" tlv(outer[o], s)); put("03" tlv(outer[o], s))
    put(hex(4 + e, 1) tlv(outer[o], tlv("31", s) s)); put("01" tlv(outer[o], tlv("30", s) s))
    s = ""; for (k = 0; k < 28; k++) s = s hex(128 + k, 1) "0101"
    put(hex(100 + o % 3, 1) tlv(outer[int((o + 2) / 3)], s)); put(hex(100 + o % 3, 1) tlv(outer[int((o + 2) / 3)], tlv("30", s) s))
    if (e < 4) { put(hex(e, 1) tlv(outer[o], s)); put(hex(e, 1) tlv(outer[o], tlv("31", s) tlv("a0", tlv("31", s)))) }
  }
}
