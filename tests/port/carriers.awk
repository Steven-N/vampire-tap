# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# What stands around a payload that needs more than its dissector's name: packets before it that open a
# session, and headers in front. Read together with targets.awk. Each function gives
#
#   LEAD,LEAD...;FRONT;FRONT...
#
# in hex digits. The leads go first in a capture. A payload goes behind one of the fronts. In these stand
# {B+3} for its length plus 3, {F} for its first byte and more: see search/src/frame.blood.

BEGIN { FS = OFS = "\t"; for (k = 32; k < 127; k++) ASCII = ASCII sprintf("%c", k) }
function low(h) { return tolower(substr(h, 3, 2) substr(h, 1, 2)) }
# One packet of the attribute protocol: way 0 is what we send, 1 what comes
function att(way, pdu,   n) { n = length(pdu) / 2; return "0000000" way "024020" hexle(n + 4) hexle(n) "0400" pdu }
# The same for a characteristic with a long name (as in the output of tshark: 8-4-4-4-12 digits)
function gatt128(u,   r) {
  gsub(/-/, "", u); u = tolower(u); r = ""; while (u != "") { r = substr(u, 1, 2) r; u = substr(u, 3) }
  return att(1, "05020100" r) "," att(0, "0a0100") ";00000000024020{h+7}{h+3}0400120100;00000001024020{h+7}{h+3}04001b0100;00000001024020{h+7}{h+3}04001d0100;00000001024020{h+5}{h+1}04000b"
}
# Matter over Bluetooth: a service with its three characteristics, which are looked up first
function matter(   s) {
  s = att(0, "100100ffff0028") "," att(1, "110601000a00f6ff")
  s = s "," att(0, "0801000a000328") "," att(1, "0915" "0200080300" "119d9f429c4f9f9559453d26f52eee18" "0400200500" "129d9f429c4f9f9559453d26f52eee18" "0600020700" "048f21838a747db8f245728738026364") "," att(0, "0a0700")
  return s ";00000000024020{h+7}{h+3}0400120300;00000001024020{h+7}{h+3}04001d0500;00000001024020{h+5}{h+1}04000b"
}
# A Bluetooth characteristic: the first two packets say that handle 1 is of this type, and read it. Then
# come a write, a notification, an answer to the read, and a search by value.
function gatt(u) {
  return "000000010240200a000600040005010100" u ",000000000240200700030004000a0100" \
    ";00000000024020{h+7}{h+3}0400120100;00000001024020{h+7}{h+3}04001b0100" \
    ";00000001024020{h+5}{h+1}04000b;00000000024020{h+11}{h+7}0400060100ffff" u
}
function hex(v, bytes) { return sprintf("%0" (2 * bytes) "x", v) }
function hexle(v,   s) { return hex(v % 256, 1) hex(int(v / 256), 1) }
function hexof(s,   k, o) { o = ""; for (k = 1; k <= length(s); k++) o = o hex(index(ASCII, substr(s, k, 1)) + 31, 1); return o }
# The front of an exported PDU: a table and a number in it, addresses and ports of one conversation
function exported(table, number, kind, sport, dport, back) {
  return "000e" hex(length(table), 2) hexof(table) "00140004" (back ? "0a000001" : "0a010001") "00150004" (back ? "0a010001" : "0a000001") \
    "00180004" hex(kind, 4) "00190004" hex(back ? dport : sport, 4) "001a0004" hex(back ? sport : dport, 4) "00200004" hex(number, 4) "00000000"
}
# An extension of X11: the start of a session, the question for the extension, which gets number 130, and one
# request of each kind, so that answers find theirs. Then come requests, answers, and anything from both sides.
function x11(name,   up, down, s, k, all, n) {
  up = exported("tcp.port", 6000, 2, 40000, 6000, 0); down = exported("tcp.port", 6000, 2, 40000, 6000, 1)
  n = length(name); s = hexof(name); while (length(s) % 8) s = s "00"
  s = up "6c000b000000000000000000," down "01000b0000000800" "000000000000200000ffff1f000000000000ffff000000002020082000000000," \
    up "6200" hexle(2 + length(s) / 8) hexle(n) "0000" s "," down "0100010000000000018240800000000000000000000000000000000000000000"
  for (k = 0; k < 200; k++) { if (k % 20 == 0) s = s "," up; s = s "82" hex(k, 1) "0100" }
  return s ";" up "82;" down "01;" down ";" up
}
function named(name, kind, sport, dport, back,   s) {
  s = exported(name, 0, kind, sport, dport, back)
  return "000c" substr(s, 5, length(s) - 4 - 24) "00000000"
}
# A DCE/RPC interface: a bind, and a request for each of the first 64 operations. Then come requests, and
# responses, in which the number of the call comes first.
function swapped(u) { return substr(u, 7, 2) substr(u, 5, 2) substr(u, 3, 2) substr(u, 1, 2) substr(u, 11, 2) substr(u, 9, 2) substr(u, 15, 2) substr(u, 13, 2) substr(u, 17) }
function dcerpc(uuid, version,   up, down, s, k) {
  up = named("dcerpc.tcp", 2, 40000, 135, 0); down = named("dcerpc.tcp", 2, 40000, 135, 1)
  s = up "05000b03100000004800000000000000" "b810b8100000000001000000" "00000100" swapped(uuid) hexle(version % 65536) hexle(int(version / 65536)) "045d888aeb1cc9119fe808002b10486002000000"
  for (k = 0; k < 64; k++) s = s "," up "050000031000000020000000" hex(k + 1, 1) "000000" "080000000000" hexle(k) "0000000000000000"
  return s ";" up "0500000310000000{h+22}0000{N}0100" "000000000000;" down "0500020310000000{h+12}0000"
}
# A Sun RPC program: a call for each of the first 48 procedures. Then calls, and replies, which start with
# the last byte of the number of the call.
function sunrpc(program, version,   up, down, s, k) {
  up = named("rpc", 3, 40000, 111, 0); down = named("rpc", 3, 40000, 111, 1); s = ""
  for (k = 0; k < 48; k++) s = s (k ? "," : "") up hex(k + 1, 4) "0000000000000002" hex(program, 4) hex(version, 4) hex(k, 4) "00000000000000000000000000000000" "0000000000000000"
  return s ";" up "{N}f0010000000000000002" hex(program, 4) hex(version, 4) ";" down "000000"
}

function ber(tag, body,   n) { n = length(body) / 2; return tag (n < 128 ? hex(n, 1) : n < 256 ? "81" hex(n, 1) : "82" hex(n, 2)) body }
function oid(s,   w, n, k, v, o, x) {
  n = split(s, w, "."); w[2] += 40 * w[1]; o = ""
  for (k = 2; k <= n; k++) { v = w[k] + 0; x = hex(v % 128, 1); v = int(v / 128); while (v) { x = hex(128 + v % 128, 1) x; v = int(v / 128) } o = o x }
  return ber("06", o)
}
# Everything that an object identifier chooses: a session whose presentation contexts, from 1 on, have the
# identifiers in `list`. Then data, which starts with the number of a context.
function presented(list, n,   up, k, s, all, names) {
  up = named("ses", 2, 40000, 102, 0); split(list, names, " "); all = s = ""
  for (k = 1; k <= n; k++) {
    s = s ber("30", "0202" hex(k, 2) oid(names[k]) "300406025101")
    if (k % 30 == 0 || k == n) {
      s = ber("31", "a003800101" ber("a2", ber("a4", s)))
      s = "0506130100160102" "14020002" "c1ff" hex(length(s) / 2, 2) s
      all = all (all == "" ? "" : ",") up "0dff" hex(length(s) / 2, 2) s; s = ""
    }
  }
  return all ";" up "010001006182{H+6}3082{H+2}0202"
}
# TCAP by its number in SCCP: an invoke, a result, an error. The payload starts with the operation.
function tcap(ssn,   up) {
  up = exported("sccp.ssn", ssn, 1, 2905, 2905, 0)
  return ";" up "6282{H+17}4804{N}00016c82{H+7}a182{H+3}020101;" up "6482{H+21}4904{N}00016c82{H+11}a282{H+7}0201013082{H};" up "6482{H+17}4904{N}00016c82{H+7}a382{H+3}020101"
}
# The same for ANSI TCAP. A result does not name its operation, so each of the first 120 is called first.
function ansi_tcap(ssn,   up, k, s) {
  up = exported("sccp.ssn", ssn, 1, 2905, 2905, 0); s = ""
  for (k = 1; k <= 120; k++) s = s (k > 1 ? "," : "") up "e213c704000000" hex(k, 1) "e80be909cf0101d10209" hex(k, 1) "f200"
  return s ";" up "e282{H+17}c704{N}0001e882{H+7}e982{H+3}cf0101;" up "e482{H+5}c704000000"
}
# A supplementary service in Q.931: ETSI's and QSIG's form of an invoke, a result and an error
function facility(   up, k, s, f) {
  up = named("q931", 2, 40000, 1720, 0); s = ""
  f = "9faa06800100820100"
  return ";" up "080101621c{B+6}91a1{B+3}020101;" up "080101621c{B+8}91a2{B+5}02010130{B};" up "080101621c{B+6}91a3{B+3}020101;" \
    up "080101621c{B+14}" f "a1{B+3}020101;" up "080101621c{B+16}" f "a2{B+5}02010130{B};" up "080101621c{B+14}" f "a3{B+3}020101"
}
# A Bluetooth L2CAP channel of a service: how it is opened, then data both ways
function l2cap(psm) {
  return "000000000240200c000800010002010400" hexle(psm) "4000,0000000102402010000c0001000301080041004000" "00000000" \
    ";00000000024020{h+4}{h}4100;00000001024020{h+4}{h}4000"
}
# AFS over RX: a call for each of `n` operations. Then calls, and answers, which start with the call's number.
function afs(port, first, n,   up, down, k, s) {
  up = named("rx", 3, 7001, port, 0); down = named("rx", 3, 7001, port, 1); s = ""
  if (port == 7001) { up = named("rx", 3, 7000, port, 0); down = named("rx", 3, 7000, port, 1) }
  for (k = 0; k < n; k++) s = s (k ? "," : "") up "0000000100000004" hex(k + 1, 4) "00000001000000010105000000000001" hex(first + k, 4) zeros(48)
  return s ";" up "00000001000000040100{N}00000001000000010105000000000001;" down "0000000100000004"
}
function zeros(n,   s) { s = ""; while (n-- > 0) s = s "00"; return s }

function number_of(s,   k, v) {
  if (s !~ /^0x/) return s + 0
  v = 0; s = tolower(substr(s, 3))
  for (k = 1; k <= length(s); k++) v = v * 16 + index("0123456789abcdef", substr(s, k, 1)) - 1
  return v
}

# ---- ZigBee: an IEEE 802.15.4 frame with the network and application headers. `profile` 0104 is home automation.
function zigbee(cluster, profile, endpoint) { return "4188{B}341201000200" "0800" "01000200" "0a" "{B}" "00" endpoint hexle(cluster) hexle(profile) endpoint "{B}" }
# A cluster: any message, one for the cluster to the server, and one to the client
function zcl(cluster,   s) { s = zigbee(cluster, 260, "01"); return ";" s ";" s "0101;" s "0901" }

# ---- CAN: the payload starts with the identifier, whose highest bit says that it is a long one. Then CAN FD.
function can() { return ";{F+4}{B}000000;{F+4}{B}040000" }

# ---- USB as Linux writes it. `type` is 53 for a request and 43 for an answer, `kind` 1 interrupt, 2 control, 3 bulk
function urb(type, kind, end, id, setup, data, len) { return id type kind end "010100" (setup ? "00" : "2d") data "0000000000000000" "00000000" "00000000" len len }
# A device with one interface of this class, and one request of each kind in `asked` (setup packets), so that
# answers find theirs by the number of the URB, which is the payload's first byte.
function usb(class, asked, answered,   s, n, k, q, config) {
  config = "0902{h+39}010100" "80fa" "0904000003" class "00" "0705810340000a" "07058202000200" "07050302000200"
  s = config; sub(/\{h\+39\}/, "2700", s)
  s = urb("53", "02", "80", "0100000000000000", 1, "3c", "00000000") "8006000200000001," urb("43", "02", "80", "0100000000000000", 0, "00", "27000000") "0000000000000000" s
  n = split(asked, q, " ")
  for (k = 1; k <= n; k++) s = s "," urb("53", "02", "80", hex(k + 1, 1) "00000000000000", 1, "3c", "00000000") q[k] (!answered ? "" : "," urb("43", "02", "80", hex(k + 1, 1) "00000000000000", 0, "00", "00000000") "0000000000000000")
  return s ";" urb("53", "02", "00", "{N}000100000000", 1, "00", "{i-8}") ";" urb("43", "02", "80", "{F}00000000000000", 0, "00", "{i}") "0000000000000000" \
    ";" urb("53", "03", "03", "{N}000100000000", 0, "00", "{i}") "0000000000000000;" urb("43", "03", "82", "{N}000100000000", 0, "00", "{i}") "0000000000000000" \
    ";" urb("43", "01", "81", "{N}000100000000", 0, "00", "{i}") "0000000000000000;" urb("43", "02", "80", "0100000000000000", 0, "00", "{i+39}") "0000000000000000" config
}
# Setup packets: each of these request types (hex), with each request, and `values` in the high byte of wValue
function asking(types, requests, values, index_,   a, b, c, i, j, k, x, y, z, s) {
  x = split(types, a, " "); y = split(requests, b, " "); z = split(values, c, " "); s = ""
  for (i = 1; i <= x; i++) for (j = 1; j <= y; j++) for (k = 1; k <= z; k++) s = s " " a[i] b[j] "00" c[k] index_ "ff00"
  return s
}

# ---- SCSI over iSCSI: the device says what it is, then come 200 commands. The payload is a command, or the
# first byte of one and its data, or the same with sense data.
function scsi(device,   up, down, k, s) {
  up = named("iscsi", 2, 40000, 3260, 0); down = named("iscsi", 2, 40000, 3260, 1)
  s = up "01c1000000000000" zeros(8) "ffff0001" "00000024" "0000000100000001" "12000000240000000000000000000000," \
    down "2581000000000024" zeros(8) "ffff0001" "ffffffff" "000000010000000200000020" zeros(12) device "0005021f000000" "4d414b452020202050524f445543542020202020202020203030303100000000"
  for (k = 0; k < 256; k++) s = s "," up "01c1000000000000" zeros(8) "000000" hex(k, 1) "000000ff" "0000000200000002" hex(k, 1) "00000000000000ff000000000000"
  return s ";" up "01c10000{I-16}" zeros(8) "0001{N}" "000000ff" "0000000300000003;" \
    down "25800000{I}" zeros(8) "000000{F}" "ffffffff" "000000020000000300000020" zeros(12) ";" down "21800002{I+2}" zeros(8) "000000{F}" "00000000" "000000020000000300000020" zeros(12) "{H}"
}

# ---- Fibre Channel: extended link services, name and other services, and what switches say to each other
function fc(control, type, back, exchange) { return control (back ? "010300" : "010200") "00" (back ? "010200" : "010300") type (back ? "990000" : "290000") "01000000" exchange "ffff00000000" }
function fibre(kind,   s, k, n, w) {
  s = ""
  if (kind == "els") {
    for (k = 1; k < 128; k++) s = s (k > 1 ? "," : "") fc("22", "01", 0, hex(k, 2)) hex(k, 1) zeros(43)
    return s ";" fc("22", "01", 0, "01{B}") ";" fc("23", "01", 1, "00{F}")
  }
  if (kind == "swils") {
    for (k = 1; k < 128; k++) s = s (k > 1 ? "," : "") fc("02", "22", 0, hex(k, 2)) hex(k, 1) zeros(43)
    return s ";" fc("02", "22", 0, "01{B}") ";" fc("03", "22", 1, "00{F}")
  }
  n = split(kind == "fc02" ? "100 112 113 114 117 118 11a 11b 11f 121 131 132 135 136 139 171 172 173 1a1 212 213 214 217 218 21a 21b 21f 221 231 235 236 239 300" : \
    kind == "fa01" ? "100 101 111 112 113 114 115 116 117 118 121 122 124 126 128 191 192 193 1a1 1a2 1b1 215 280 291 292 293 380 391 393" : \
    "100 111 112 113 114 115 116 200 201 202 203 204 205 300 301 302", w, " ")
  for (k = 1; k <= n; k++) s = s (k > 1 ? "," : "") fc("02", "20", 0, hex(k, 2)) "01000000" kind "0000" sprintf("%04x", number_of("0x" w[k])) "0100" zeros(64)
  return s ";" fc("02", "20", 0, "01{B}") "01000000" kind "0000;" fc("03", "20", 1, "00{F}") "01000000" kind "0000"
}

# ---- Generic netlink: which number a family has, then its messages. Netlink of family `n`.
function netlink(n) { return "00000338" zeros(10) hex(n, 2) }
function family(name,   n, s) {
  n = length(name) + 1; s = hexof(name) "00"; while (length(s) % 8) s = s "00"
  return netlink(16) "{i+" (32 + length(s) / 2) "}" "10000000" "0100000000000000" "01020000" "06000100" "1c000000" hexle(n + 4) "0200" s ";" netlink(16) "{i+16}" "1c000500" "0100000000000000"
}

# ---- Thread's mesh link: a UDP message in IPv6 in an IEEE 802.15.4 frame, without security
function mesh() { return ";4188{B}34120100020041" "60000000{H+9}11ff" "fe80000000000000000000fffe000002" "fe80000000000000000000fffe000001" "4d4c4d4c{H+9}0000" "ff" }

# ---- Telnet, when the terminal has said that it is this one. Then data from both sides.
function terminal(name) { return named("telnet", 2, 40000, 23, 0) "fffa1800" hexof(name) "fff0;" named("telnet", 2, 40000, 23, 1) ";" named("telnet", 2, 40000, 23, 0) }

# ---- Alcatel's telephones: one message in UDP, from the system and from the telephone
function telephone() { return ";" named("uaudp", 3, 32640, 32000, 1) "07{N}{N}{h};" named("uaudp", 3, 32640, 32000, 0) "07{N}{N}{h}" }

# ---- CORBA: each interface in `list` (OPERATION@INTERFACE...) gets an object key, in an answer that tells where
# the object is now. Then a request for each operation. Then come requests, whose payload starts with the number
# of the interface, and answers, which start with the number of a request.
function text_of(s,   o) { o = hexof(s) "00"; o = hex(length(o) / 2, 4) o; while (length(o) % 8) o = o "00"; return o }
function corba(list,   up, down, w, x, n, k, s, q, key, m) {
  up = named("giop", 2, 40000, 2809, 0); down = named("giop", 2, 40000, 2809, 1); n = split(list, w, " "); s = ""; m = 0
  for (k = 1; k <= n; k++) {
    split(w[k], x, "@")
    if (!(x[2] in key)) {
      key[x[2]] = ++m
      q = "00000000" hex(4096 + m, 4) "01000000" "00000004" "00000000" text_of("locate") "00000000"
      s = s (s == "" ? "" : ",") up "47494f5001000000" hex(length(q) / 2, 4) q
      q = "00000000" hex(4096 + m, 4) "00000003" text_of("IDL:" x[2] ":1.0") "00000001" "00000000" "00000014" "00010000" "00000002" "6100" "0050" "00000004" hex(m, 4)
      s = s "," down "47494f5001000001" hex(length(q) / 2, 4) q
    }
    q = "00000000" hex(k, 4) "01000000" "00000004" hex(key[x[2]], 4) text_of(x[1]) "00000000" zeros(40)
    s = s "," up "47494f5001000000" hex(length(q) / 2, 4) q
  }
  return s ";" up "47494f5001000000{I+20}00000000" "0001{N}" "01000000" "00000004" "000000{F};" down "47494f5001000001{I+12}00000000" "000000{F}" "00000000"
}

# ---- Mobile broadband modems: a query for each of the first 24 commands of a service. Then commands, answers
# (their payload starts with the number of the query), and notices.
function modem(service,   up, down, k, s) {
  up = named("mbim.control", 3, 40000, 7, 0); down = named("mbim.control", 3, 40000, 7, 1); s = ""
  for (k = 1; k <= 24; k++) s = s (k > 1 ? "," : "") up "0300000030000000" hex(k, 1) "0000000100000000000000" service hex(k, 1) "000000" "0000000000000000"
  return s ";" up "03000000{i+44}{B}0100000100000000000000" service "{F}000000{F}000000{i}" ";" down "03000080{i+48}{F}0000000100000000000000" service "{F}000000" "00000000{i}" ";" \
    down "07000080{i+40}0000000001000000" "00000000" service "{F}000000{i}"
}

# ---- NetWare: a request for each function. Then answers: their payload starts with the number of the request and
# of its connection.
function netware(list,   up, down, w, x, n, k, s) {
  up = named("ncp", 3, 40000, 524, 0); down = named("ncp", 3, 40000, 524, 1); n = split(list, w, ";"); s = ""
  for (k = 1; k <= n; k++) {
    split(w[k], x, " ")
    s = s (k > 1 ? "," : "") up "2222" hex(k % 256, 1) hex(1 + int(k / 256), 1) "0100" x[1] (x[3] == 2 ? "0040" : "") (x[3] ? x[2] : "") zeros(80)
  }
  return s ";" down "3333{F}{F}0100"
}

# ---- A media type in HTTP, and in it the payload
function media(type) { return ";" named("http", 2, 40000, 80, 1) hexof("HTTP/1.0 200 OK") "0d0a" hexof("Content-Type: " type) "0d0a0d0a" }
function provisioning() { return media("application/x-gsma-rsp-asn1") ";" named("http", 2, 40000, 80, 0) hexof("POST /gsma/rsp2/asn1 HTTP/1.1") "0d0a" hexof("Content-Type: application/x-gsma-rsp-asn1") "0d0a" hexof("Content-Length: 9000") "0d0a0d0a" }
# ---- Billing records of GPRS in GTP': one record in BER, of release 6 and of release 10
function billing(   s) { s = named("gtpprime", 3, 3386, 3386, 0) "4ef0{H+11}{N}7e01fc{H+6}0101"; return ";" s "2604{H};" s "2a04{H}" }
# ---- The payload of one message of MoldUDP64
function moldudp() { return ";" named("moldudp64", 3, 40000, 7, 1) "30303030303030303031" "00000000{I}" "0001{H}" }

# ---- Ceph: both sides say hello. Then messages: the payload starts with the type (2 bytes) and the version of a
# message, and has its 21 bytes of footer at the end.
function ceph(   up, down, addr, head) {
  up = named("ceph", 2, 40000, 6789, 0); down = named("ceph", 2, 40000, 6789, 1); addr = "00000000" "01000000" "0002" "1a85" "0a000001" zeros(120)
  head = "07{N}000000000000" "0100000000000000" "{F+2}" "0000" "{F}00" "{i-21}" "0000000000000000" "0000" "010000000000000000" "0000" "0000" "00000000"
  return up hexof("ceph v027") addr "0000000000000000" "08000000" "01000000" "01000000" "18000000" "00000000" "00000000" "01" \
    "," down hexof("ceph v027") addr addr "," down "01" "0000000000000000" "01000000" "01000000" "18000000" "00000000" "00" ";" up head ";" down head
}
# ---- A management datagram of InfiniBand over Ethernet: from and to queue pair 1
function subnet() { return ";0200000000010200000000028915" "60000000{H+20}1bff" "fe80000000000000" "0000000000000002" "fe80000000000000" "0000000000000001" "6400ffff" "00000001" "0000{N}" "80010000" "00000001" }
# ---- AFP in DSI: each function is called, then come calls and answers
function filing(   up, down, k, s) {
  up = named("dsi", 2, 40000, 548, 0); down = named("dsi", 2, 40000, 548, 1); s = ""
  for (k = 1; k < 128; k++) s = s (k > 1 ? "," : "") up "0002" hex(k, 2) "00000000" "0000003e" "00000000" hex(k, 1) zeros(61)
  return s ";" up "0002" "01{B}" "00000000" "{I}" "00000000;" down "0102" "00{F}" "00000000" "{I}" "00000000"
}
# ---- AIN in ANSI TCAP: each operation of `list` is called by a transaction with its place in the list
function intelligent(list,   up, k, n, w, s) {
  up = exported("sccp.ssn", 5, 1, 2905, 2905, 0); s = ""; n = split(list, w, " ")
  for (k = 1; k <= n; k++) s = s (k > 1 ? "," : "") up "e213c704000000" hex(k, 1) "e80be909cf0101d102" hex(w[k], 2) "f200"
  return s ";" up "e282{H+17}c704{N}0001e882{H+7}e982{H+3}cf0101;" up "e482{H+16}c704000000{F}e882{H+7}ea82{H+3}cf0101"
}
# ---- What goes through a named pipe of SMB2: it is opened, and 16 reads are asked for. Then writes, and answers
# to the reads, whose payload starts with the number of the read.
function smb2(command, id, back, body,   n) {
  n = body ~ /\{/ ? "{H+" (64 + length_of(body)) "}" : hex(64 + length(body) / 2, 2)
  return named("nbss", 2, 40000, 445, back) "0000" n "fe534d42" "40000000" "00000000" hexle(command) "0100" (back ? "01000000" : "00000000") "00000000" id "00000000000000" "fffe0000" "01000000" "0100000000000000" zeros(16) body
}
function length_of(s) { sub(/\{i\}/, "00000000", s); return length(s) / 2 }
function pipe(name,   n, k, s, w, handle) {
  handle = "01000000000000000100000000000000"; w = ""
  for (n = 1; n <= length(name); n++) w = w hexof(substr(name, n, 1)) "00"
  n = length(name)
  s = smb2(5, "01", 0, "3900" "0000" "02000000" zeros(16) "9f011200" "80000000" "07000000" "01000000" "40000000" "7800" hexle(2 * n) "00000000" "00000000" w) \
    "," smb2(5, "01", 1, "5900" "0000" "01000000" zeros(32) zeros(16) "80000000" "00000000" handle "00000000" "00000000")
  for (k = 2; k < 18; k++) s = s "," smb2(8, hex(k, 1), 0, "3100" "5000" "00400000" zeros(8) handle "00000000" "00000000" "00000000" "00000000" "00")
  return s ";" smb2(9, "{B}", 0, "3100" "7000" "{i}" zeros(8) handle "00000000" "00000000" "00000000" "00000000") ";" smb2(8, "{F}", 1, "1100" "5000" "{i}" "00000000" "00000000")
}
# ---- Air traffic: CLNP between an aircraft (up is 0) and the ground, transport class 4. An association is asked for in
# both directions for each application: 1 contact, 2 plain and 22 protected CPDLC. Then come data for them.
function packed(s,   k, v, o) { while (length(s) % 8) s = s "0"; o = ""; for (k = 1; k <= length(s); k += 4) { v = 8 * substr(s, k, 1) + 4 * substr(s, k + 1, 1) + 2 * substr(s, k + 2, 1) + substr(s, k + 3, 1); o = o substr("0123456789abcdef", v + 1, 1) } return o }
function binary(v, n,   s) { s = ""; while (n-- > 0) { s = v % 2 s; v = int(v / 2) } return s }
# bytes: how long what follows is, without a payload; open: whether a payload follows
function clnp(up, bytes, open,   air, ground) {
  air = "4700274100000000000000000000000000000121"; ground = "4700278100000000000000000000000000000221"
  bytes += 51
  return named("clnp", 0, 0, 0, 0) "8133013f1c" (open ? "{H+" bytes "}" : hex(bytes, 2)) "0000" "14" (up ? air "14" ground : ground "14" air)
}
function flight(application,   k, n, w, s, call) {
  n = split("1 2 22", w, " "); s = ""
  for (k = 1; k <= 2 * n; k++) {
    call = "06e00000" hex(w[int((k + 1) / 2)], 2) "40" "e802" packed("0000" "0" "000000100000000" binary(2, 8) binary(42, 8) binary(3, 8) "00" binary(1, 8) binary(w[int((k + 1) / 2)], 8))
    s = s (k > 1 ? "," : "") clnp(k % 2, length(call) / 2, 0) call
  }
  call = "04f0" hex(application, 2) "80" "00"
  return s ";" clnp(0, 9, 1) call "{P+10};" clnp(1, 9, 1) call "{P+10}"
}
function association() {
  return ";" clnp(0, 9, 1) "06e00000{N}40e802;" clnp(1, 9, 1) "06d00001{N}40f002;" clnp(1, 9, 1) "06d00001{N}40e002;" clnp(0, 9, 1) "04f000018000{P+2}"
}
# ---- Bluetooth Mesh: encrypted with the keys of search/src/mesh.blood
function mesh_keys() { return " -o uat:btmesh_nw_keys:\"0x000102030405060708090a0b0c0d0e0f\",\"0x101112131415161718191a1b1c1d1e1f\",\"0x00000000\"" }
function mesh_message(control) { return ";" named("btmesh.msg", 0, 0, 0, 0) "{M+" control "}" }
# ---- Near real time control of radio networks: E2AP. A setup names service models with their object numbers; then come
# what these models define: the definition itself, triggers, actions, indications, control.
function octets(h) { return hex(32768 + length(h) / 2, 2) h }
function printable(s, bits,   n) { n = binary(length(s) - 1, bits); return (bits > 8 ? "00" hex(length(s) - 1, 2) : packed("0" n)) hexof(s) }
function model(name, more, oid) { return packed("0" binary(0, more) "000" binary(length(name) - 1, 8)) hexof(name) printable(oid, 16) printable("d", 8) }
function ie(id, h) { return hex(id, 2) "00" octets(h) }
function e2ap(code, head, n) { return named("e2ap", 1, 40000, 36421, 0) "00" hex(code, 1) "00{H+" (32768 + 3 + length(head) / 2 + n) "}00" "0003" head }
function service(name, more, oid,   up, def, s, f, k) {
  def = "00" "0007" octets(model(name, more, oid)) "0001" printable(oid, 16)
  s = ie(10, "00" ie(8, def)); up = named("e2ap", 1, 40000, 36421, 0)
  s = "000001" s; s = up "000100" octets(s)
  f = ie(29, "0000010002") ie(5, "0007")
  k = "0008" "00{H+32775}" "00" "0007" "{H+32768}"
  return s ";" up "000100{H+" (32768 + 3 + 5 + 1 + length(k "") * 0 + 5 + 3 + 2) "}00" "0001" "000a00{H+" (32768 + 13) "}" "00" "000800{H+" (32768 + 5) "}" "00" "0007" "{H+32768}" \
    ";" e2ap(8, f, 5 + 3) "001e00{H+32771}" "00" "{H+32768}" \
    ";" e2ap(8, f, 5 + 2 + 1 + 5 + 3 + 2) "001e00{H+" (32768 + 2 + 1 + 5 + 3 + 2) "}" "0000" "00" "001300{H+32773}" "400100" "{H+32768}" \
    ";" e2ap(5, f, 5 + 2) "001900{H+32770}{H+32768}" ";" e2ap(5, f, 5 + 2) "001a00{H+32770}{H+32768}" ";" e2ap(5, f, 5 + 2) "001400{H+32770}{H+32768}" \
    ";" e2ap(4, f, 5 + 2) "001600{H+32770}{H+32768}" ";" e2ap(4, f, 5 + 2) "001700{H+32770}{H+32768};" \
    up "200400{H+" (32768 + 3 + length(f) / 2 + 7) "}00" "0003" f "002000{H+32770}{H+32768}"
}
# ---- Protocols that need no more than a right header. The payload is what comes after it.
function framed(name,   up, down, s, k, n, w, v, t) {
  up = named(name, 2, 40000, 9, 0); down = named(name, 2, 40000, 9, 1)
  if (name == "s5066sis") return ";" up "90eb00{H};" down "90eb00{H}"
  if (name == "pvfs") return ";" up "bfca000002000000{N}000000000000{i}00000000;" down "bfca000001000000{N}000000000000{i}00000000;" up "bfca000004000000{N}000000000000{i}00000000"
  if (name == "uftp") { up = named(name, 3, 40000, 1044, 0); return ";" up "30{F}{H}000000010a0000010a000002;" up "31{F}{H}000000010a0000010a000002" }
  if (name == "otp") { up = named(name, 3, 40000, 5568, 0); s = "0000" "00112233445566778899aabbccddeeff" "0000{N}" "00000000" "0000000000" hexof("probe") zeros(27); return ";" up hexof("OTP-E1.59") "000000" "0001{H+63}" s ";" up hexof("OTP-E1.59") "000000" "0002{H+63}" s }
  if (name == "ndmp") {
    up = named(name, 2, 40000, 10000, 0); down = named(name, 2, 40000, 10000, 1)
    s = "{N}12ceec51"; return ";" up "8000{H+24}0000" s "000000000000{F+2}0000000000000000;" down "8000{H+24}0000" s "000000010000{F+2}0000000100000000;" down "8000{H+28}0000" s "000000010000{F+2}000000010000000000000000"
  }
  if (name == "rdm") {
    n = split("10 11 20 21 30 31", w, " "); s = ""
    for (k = 1; k <= n; k++) s = s ";" up "01{B+22}" (k % 2 ? "657400000001" : "7a7000000002") (k % 2 ? "7a7000000002" : "657400000001") "01" (k % 2 ? "01" : "00") "000000" w[k] "{F+2}{B-2}"
    return s ";" up "01{B+22}65740000000165740000000201010000002065{F+1}{B-2};" up "01{B+22}657400000001657400000002010000000021{F+2}{B-2}"
  }
  if (name == "zbncp") {
    s = "dead{h+9}06c00000000000"; t = "dead{h+10}06c00000000000"; up = named(name, 0, 0, 0, 0)
    return ";" up s "00{F+2}{F};" up s "0000{F+2}{N};" up "dead{h+12}06c0000000" "0001{F+2}010000;" up "dead{h+9}06c0000000" "0002{F+2}"
  }
  # A login with version 7.60, after which nothing is encrypted
  if (name == "tibia") { up = named(name, 2, 40000, 7171, 0); down = named(name, 2, 40000, 7171, 1); return up "1c000a0200f802" zeros(23) ";" up "{h};" down "{h};" up "{h+5}0a0200f802" }
  if (name == "pn_sxp") return ";" up "0700{H+8}0100" "{N}" "0006" "0100;" down "0701{H+8}0100" "{N}" "0006" "0100;" up "{F+2}{H}"
  if (name == "roon_disco") { up = named(name, 3, 40000, 9003, 0); return ";" up "534f4f440251;" up "534f4f440252;" up "534f4f440252" "0a" hexof("service_id") "0024" hexof("d7634b85-8190-470f-aa51-6cb5538dc1b9") "09" hexof("tcp_port") "0004" hexof("9100") }
  if (name == "lsdp") { up = named(name, 3, 40000, 11430, 0); return ";" up "064c53445001;" up "064c53445001{B+2}41;" up "064c53445001{B+2}44;" up "064c53445001{B+2}51" }
  if (name == "papi") { up = named(name, 3, 40000, 8211, 0); return ";" up "49720003" "0a0000010a000002" "00000000" "{F+2}{F+2}" "0000{H+44}{N}{F+2}" zeros(16) ";" up "4972" }
  # Fibre Channel frames in TCP: one whole frame of each, with the lengths in words and their complements
  if (name == "fcip") return up "0101fefe0101fefe0000ffff0012ffed0000000100000000" "00000000" "2e2ed1d1" "0001020300040506080000000000000012345678000000000000000000000000414141d2" "414141be" "," up "0101fefe0101fefe0100feff000bfff40000000100000000" "00000000" "0001020300040506" "0102030405060708;" up
  if (name == "ifcp") return up "0201fdfe000000000000" "2e41" "0010ffef0000000100000000" "00000000" "0001020300040506080000000000000012345678000000000000000000000000414141d2" ";" up
  if (name == "xcp") {
    up = "02000000000202000000000108004500{H+32}{N}0000401100000a0000020a0000019c4015b3{H+12}0000{h}{N}"
    down = "02000000000102000000000208004500{H+32}{N}0000401100000a0000010a00000215b39c40{H+12}0000{h}{N}"
    return ";" up ";" down ";" up "{F};" down "ff"
  }
}
# Lustre in LNet: a request and its reply, with four buffers. The payload starts with the operation and the lengths.
function lustre(   k, s, up, down, tail) {
  s = "c100000000000000" zeros(16) "0100000a00000200" "0200000a00000200" "3930000039300000" "01000000{i+136}" zeros(16) "{N}000000000000" zeros(8)
  up = named("lnet", 2, 40000, 988, 0) s; down = named("lnet", 2, 40000, 988, 1) s
  s = "0400000001000000d30bd00b" zeros(20) "58000000{F}000000{F}000000{F}000000" zeros(8)
  tail = "03000000{F+2}0000" zeros(68)
  return ";" up "0c00000000000000" s "67120000" tail ";" down "0a00000000000000" s "69120000" tail
}
# Kafka: a server's answer has only the number of the question, so each question is asked first, in two versions.
function kafka(list,   up, down, w, x, n, k, s) {
  up = exported("tcp.port", 9092, 2, 40000, 9092, 0); down = exported("tcp.port", 9092, 2, 40000, 9092, 1); n = split(list, w, " "); s = ""
  for (k = 1; k <= n; k++) {
    split(w[k], x, ":")
    s = s (k > 1 ? "," : "") up "0000001c" hex(x[1], 2) hex(x[2], 2) "0000" "00" hex(x[1], 1) "000161" zeros(17) "," up "0000001c" hex(x[1], 2) hex(x[3], 2) "0000" "01" hex(x[1], 1) "000161" zeros(17)
  }
  return s ";" up "{I+11}{F+2}{F+2}0001{N}000161;" up "{I+12}{F+2}{F+2}0001{N}00016100;" down "{I+4}0000{F+2};" down "{I+5}0000{F+2}00"
}
# Remote operations (X.400, X.500) whose abstract syntax is `name`: bind, invoke, result, error, unbind. The reliable
# ones: a transfer, and an opening with its answers
function operations(name, reliable,   s, k, n, w, up) {
  s = ber("31", "a003800101" ber("a2", ber("a4", ber("30", "020101" oid(name) "300406025101"))))
  s = "0506130100160102" "14020002" "c1ff" hex(length(s) / 2, 2) s
  up = named("ses", 2, 40000, 102, 0); s = up "0dff" hex(length(s) / 2, 2) s
  up = ";" up "010001006182"
  if (reliable) return s up "{H+26}3082{H+22}020101a082{H+15}0482{H+11}2882{H+7}020101a082{H}" up "{H+15}3082{H+11}020101a082{H+4}b082{H}" up "{H+15}3082{H+11}020101a082{H+4}b182{H}" up "{H+15}3082{H+11}020101a082{H+4}b282{H}"
  return s up "{H+22}3082{H+18}020101a082{H+11}a182{H+7}0201010201{F}" up "{H+26}3082{H+22}020101a082{H+15}a282{H+11}0201013082{H+4}0201{F}" \
    up "{H+22}3082{H+18}020101a082{H+11}a382{H+7}0201010201{F}" up "{H+15}3082{H+11}020101a082{H+4}b082{H}" up "{H+15}3082{H+11}020101a082{H+4}b182{H}" up "{H+15}3082{H+11}020101a082{H+4}b282{H}" up "{H+15}3082{H+11}020101a082{H+4}{F}82{H}"
}
# X2/X3 of lawful interception: the payload is one kind of record with its length
function intercepted(   up) { up = named("xiri", 2, 40000, 9, 0); return ";" up "3082{H+9}8103010203a282{H}" }
# Bluetooth's service discovery: answers with a list of attributes. The payload's last byte says that nothing follows.
function discovery(   w) {
  split(l2cap(1), w, ";")
  return w[1] ";00000000024020{h+17}{h+13}4100" "07{N}{H+8}{H+5}36{H+2}36{H-1};00000001024020{h+17}{h+13}4000" "07{N}{H+8}{H+5}36{H+2}36{H-1}" \
    ";00000000024020{h+14}{h+10}4100" "05{N}{H+5}{H+2}36{H-1};00000001024020{h+4}{h}4000"
}
# Bluetooth's file exchange: parameters, whose meaning a profile gives (it is chosen with -d), and whole messages
function exchange(   up, down) {
  up = named("obex", 2, 40000, 9, 0); down = named("obex", 2, 40000, 9, 1)
  return ";" up "82{H+6}4c{H+3};" down "a0{H+6}4c{H+3};" up "82{H+3};" down "a0{H+3}"
}
# Bluetooth's remote control: commands and answers of the Bluetooth SIG's own set, and any others
function remote(   w, up, down) {
  split(l2cap(23), w, ";"); up = "00000000024020{h+"; down = "00000001024020{h+"
  return w[1] ";" up "17}{h+13}4100" "10110e" "004800001958{F}00{H};" down "17}{h+13}4000" "12110e" "0c4800001958{F}00{H};" up "17}{h+13}4100" "10110e" "014800001958{F}00{H};" \
    down "17}{h+13}4000" "12110e" "0f4800001958{F}00{H};" down "17}{h+13}4000" "12110e" "0d4800001958{F}00{H};" up "7}{h+3}4100" "10110e;" down "7}{h+3}4000" "12110e"
}
