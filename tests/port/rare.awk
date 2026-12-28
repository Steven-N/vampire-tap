# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Dissectors that want something exact before they look at a packet: an address, a port, a word, a checksum, a
# file name. Targets for targets.awk, after carriers.awk; and payloads to start with:
#
#   awk -f carriers.awk -f rare.awk -v payloads=ID /dev/null      hex digits, each payload with its length in front; "list" gives the IDs
#   awk -f carriers.awk -f rare.awk -v whole=ID /dev/null      a whole capture: bblog, hci_mon, hci_h1, packetlogger, rtpdump, itunes, options

# How many bytes the text of a front makes: see put_text in search/src/frame.blood. What {F} takes comes out of the payload.
function width(s,   n) { n = 0; while (match(s, /\{F(\+[0-9])?\}/)) { n += RLENGTH > 3 ? substr(s, RSTART + 3, 1) : 1; s = substr(s, 1, RSTART - 1) substr(s, RSTART + RLENGTH) }
  while (match(s, /\{[BHhIiN][^}]*\}/)) { n += index("BHhNIi", substr(s, RSTART + 1, 1)) == 1 ? 1 : substr(s, RSTART + 1, 1) ~ /[Ii]/ ? 4 : 2; s = substr(s, 1, RSTART - 1) substr(s, RSTART + RLENGTH) } return n + length(s) / 2 }
# A session of its own for each packet: the address of the client has the packet's number.
function v4(proto, src, dst, n) { return "0800" "4500{H+" (20 + n) "}{N}400040" hex(proto, 1) "0000" src dst }
function udp_(src, dst, sport, dport, more,   n) { n = width(more); return v4(17, src, dst, n + 8) hex(sport, 2) hex(dport, 2) "{H+" (n + 8) "}0000" more }
function tcp_(src, dst, sport, dport, more) { return v4(6, src, dst, 20 + width(more)) hex(sport, 2) hex(dport, 2) "00000001000000015018ffff00000000" more }
function plain() { return "020000000001" "020000000002" }
# Options of one kind after each other, their length bytes from `a` to `b`; `counted` says that this byte counts
# the whole option, not (as in IPv6) only what follows it
function options(kind, a, b, counted,   k, s) { s = ""; for (k = a; k <= b; k++) s = s hex(kind, 1) hex(k, 1) again(hex(k % 4, 1), counted ? k - 2 : k); return s }
function pcap(s) { return le4(1767225600) le4(0) le4(length(s) / 2) le4(length(s) / 2) s }
function rare_(id, options, frames, type, files, s) { if (payloads == "list") { if (s) print id } else print "more", "rare." id, "frame" options, frames, type, files, 0, 0, s ? "seeds/_rare." id : "" }
function f5_() { return hexof("F5-Pseudo-pkt") "00" hexof("CMD: tcpdump -i 0.0") "00" hexof("VER: 11.5.0 0.0 1") "00" hexof("HOST: a.b") "00" hexof("PLAT: D110") "00" hexof("PROD: BIGIP") "00" hexof("SESS: abc") "00" }
# H.460 in the generic data of an H.225 UnregistrationConfirm, in PER
function generic(feature, parameter,   up) {
  up = named("h225.ras", 3, 1719, 1719, 0)
  return up "1e" "0000" "0620" "{H+32780}" "01" "40" hex(feature, 2) "0000" "40" hex(parameter, 2) "00" "{H+32768}"
}
# An event of Windows in a NetMon file: the payload starts with its number, version, kind and keyword.
function event(guid, flags) { return exported("wtap_encap", 187, 0, 0, 0, 0) "00000000" flags "0000" "01000000" "02000000" "0000000000000000" guid "{F+3}0000{F+1}0000{F+8}" "0000000000000000" zeros(16) "00000000" "0000{h}00" }
function rare(   i, n, t, s, w, up, down) {
  # ARINC 615A by the suffix of a file that TFTP carries
  n = split("LCI LCL LCS LNA LND LNL LNO LNR LNS LUI LUR LUS", t, " "); s = ""; w = ""
  for (i = 1; i <= n; i++) { up = hexof("1234." t[i]) "00" hexof("octet") "00"
    s = s (i > 1 ? "," : "") plain() "0800" "4500" hex(30 + length(up) / 2, 2) "000040004011" "0000" "0a000001" "0a000002" hex(40000 + i, 2) "0045" hex(10 + length(up) / 2, 2) "0000" "0001" up
    w = w ";" plain() udp_("0a000002", "0a000001", 69, 40000 + i, "0003{N}{I+5}41") }
  rare_("a615a", "", s w, 1, "packet-arinc615a.c", 0)
  rare_("adwin_config", "", ";" "0050c20a2101" "0050c20a2102" udp_("0a01{N}", "0a000002", 7000, 7000) ";" "0050c20a2101" "0050c20a2102" tcp_("0a01{N}", "0a000002", 7000, 7000, "{I+4}"), 1, "packet-adwin-config.c", 1)
  rare_("atldf", "", ";" "0000f4277101" "020000000001" "{H+3}0000e3", 1, "packet-at-ldf.c", 0)
  rare_("atrl", "", ";" "0100cdfa1bac" "020000000001" "fbac", 1, "packet-at-rl.c", 0)
  rare_("clique_rm", " --enable-heuristic clique_rm_udp", ";" plain() udp_("0a01{N}", "0a000002", 50111, 50111, "436c6971756501"), 1, "packet-clique-rm.c", 0)
  rare_("djiuav", "", ";" plain() tcp_("0a01{N}", "0a000002", 50111, 2001, "55bb{B+8}") ";" plain() tcp_("0a000002", "0a01{N}", 2001, 50111, "55bb{B+8}"), 1, "packet-dji-uav.c", 0)
  rare_("esun", " -d ethertype==0x88b5,esun", ";" plain() "88b5", 1, "packet-esun.c", 0)
  rare_("etch", "", ";" plain() tcp_("0a01{N}", "0a000002", 50111, 4001, "deadbeef{I}"), 1, "packet-etch.c", 0)
  rare_("f5fileinfo", "", again("00", 12) "05ff" f5_() ";" plain() "05ff", 1, "f5fileinfo", 0)
  rare_("gbcs", "", ";" named("gbcs_message", 3, 50111, 7, 0), 252, "packet-gbcs.c", 1)
  rare_("hci_usb", " -d usb.device==65537,bluetooth", usb("e00101", ""), 189, "packet-hci_usb.c", 0)
  rare_("gmtrailer", "", ";" plain(), 1, "packet-gmhdr.c", 1)
  rare_("ixiatrailer", "", ";" plain(), 1, "packet-ixiatrailer.c", 1)
  split("2 1 3 1 4 1 4 3 5 1 9 1 9 2 10 1 14 1 15 1 17 1 18 1 18 2 20 1 21 1 1000 1", t, " "); s = ""
  for (i = 1; i <= 32; i += 2) s = s ";" generic(t[i], t[i + 1])
  rare_("h460", "", s, 252, "packet-h460.c packet-h323.c h323", 0)
  rare_("icep", "", ";" plain() tcp_("0a01{N}", "0a000002", 50111, 10000, "49636550{F+6}{i+14}") ";" plain() udp_("0a01{N}", "0a000002", 50111, 10000, "49636550{F+6}{i+14}"), 1, "packet-icep.c", 0)
  rare_("iso10681", " -d flexray.subdissector,iso10681", ";0100{F+5}", 210, "packet-iso10681.c", 0)
  rare_("kf", "", ";" plain() udp_("0a01{N}", "0a000002", 473, 473), 1, "packet-kingfisher.c", 1)
  rare_("lbmpdm", " -d tcp.port==14400,lbmpdm_tcp", ";" plain() tcp_("0a01{N}", "0a000002", 50111, 14400), 1, "packet-lbmpdm.c packet-lbmpdmtcp.c", 1)
  rare_("ldss", "", ";" "ffffffffffff" "020000000001" udp_("0a000001", "ffffffff", 6087, 6087) ";" "ffffffffffff" "020000000001" udp_("0a01{N}", "ffffffff", 6087, 6087), 1, "packet-ldss.c", 0)
  rare_("mqpcf", "", ";" named("mq", 2, 50111, 1414, 0), 252, "packet-mq-pcf.c packet-mq-base.c packet-mq.h", 1)
  rare_("msnip", "", ";" plain() v4(2, "0a000001", "e0000016", 0), 1, "packet-msnip.c", 1)
  rare_("rgmp", "", ";" plain() v4(2, "0a000001", "e0000019", 0), 1, "packet-rgmp.c", 1)
  rare_("paltalk", "", ";" plain() tcp_("0a01{N}", "c76a0001", 50111, 5001, "{F+4}{H}") ";" plain() tcp_("c76a0001", "0a01{N}", 5001, 50111, "{F+4}{H}"), 1, "packet-paltalk.c", 0)
  rare_("pn_mrrt", "", ";" plain() "8892ff60", 1, "packet-pn-mrrt.c", 0)
  rare_("pnrp", "", ";" named("pnrp", 3, 3540, 3540, 0) "0010000c51", 252, "pnrp", 1)
  rare_("qllc", " -o x25.payload_is_qllc_sna:TRUE", ";" named("x.25", 0, 0, 0, 0) "900100;" named("x.25", 0, 0, 0, 0) "100100", 252, "packet-qllc.c packet-x25.c", 1)
  rare_("rlm", "", ";" plain() udp_("0a01{N}", "0a000002", 3000, 3000, "02"), 1, "packet-rlm.c", 1)
  rare_("s101", "", ";" plain() tcp_("0a01{N}", "0a000002", 50111, 9000), 1, "packet-s101.c packet-glow.c", 1)
  rare_("sdap", " --enable-heuristic pdcp_nr_udp", ";" plain() udp_("0a01{N}", "0a000002", 50111, 40001, hexof("pdcp-nr")), 1, "packet-pdcp-nr.c", 1)
  rare_("shicp", "", ";" plain() udp_("0a000001", "ffffffff", 3250, 3250, "c0ab"), 1, "packet-shicp.c", 0)
  rare_("sinecap", "", ";" plain() tcp_("0a01{N}", "0a000002", 50111, 102, "0300{H+29}02f080" "00{F+1}{F+1}{F+6}{F+7}{H+22}{F+2}{H}"), 1, "packet-sinecap.c", 0)
  rare_("sparkplugb", "", ";" plain() tcp_("0a01{N}", "0a000002", 50111, 1883, "30{B+20}0012" hexof("spBv1.0/g/NDATA/en")) ";" plain() tcp_("0a01{N}", "0a000002", 50111, 1883, "30{B+23}0015" hexof("spBv1.0/g/DDATA/en/dv")), 1, "packet-sparkplug.c", 0)
  rare_("s5066dts", "", ";" named("s5066dts", 2, 50111, 7, 0) "90eb;" named("s5066dts.raw", 2, 50111, 7, 0) "90eb", 252, "packet-s5066dts.c", 1)
  rare_("stt", " -o ip.try_heuristic_first:TRUE", ";" plain() v4(6, "0a01{N}", "0a000002", 20) "9c401d2f{H}0000" "00000001" "5018ffff00000000", 1, "packet-stt.c", 0)
  rare_("tpncp", " -o tpncp.load_db:TRUE", ";" named("tpncp", 3, 2424, 2424, 0) "0001{H}00010000;" named("tpncp", 3, 50111, 2424, 0) "0001{H}00010000", 252, "packet-tpncp.c tpncp", 1)
  rare_("uavcan_dsdl", " -d can.subdissector,uavcan_can", ";{F+4}{B}000000", 227, "packet-uavcan-dsdl.c packet-uavcan-can.c", 1)
  rare_("wai", "", ";" plain() "88b4" "0001{F+1}{F+1}0000{H+12}{F+4}", 1, "packet-wai.c", 0)
  rare_("waveagent", "", ";" plain() udp_("0a01{N}", "0a000002", 50111, 50111), 1, "packet-waveagent.c", 1)
  rare_("xcsl", "", ";" plain() tcp_("0a01{N}", "0a000002", 50111, 40001, hexof("xcsl")), 1, "packet-xcsl.c", 1)
  rare_("yhoo", " --enable-protocol yhoo --enable-heuristic yhoo_tcp", ";" plain() tcp_("0a01{N}", "0a000002", 50111, 5050, hexof("YHOO1.0") "00") ";" plain() tcp_("0a000002", "0a01{N}", 5050, 50111, hexof("YPNS2.0") "00"), 1, "packet-yhoo.c", 1)
  rare_("stcsig", " --enable-protocol stcsig", ";" plain() "88b5", 1, "packet-stcsig.c", 1)
  rare_("fcoib", "", ";" "0200000000010200000000028915" "60000000{H+20}1bff" "fe80000000000000" "0000000000000002" "fe80000000000000" "0000000000000001" "6400ffff" "00000005" "0000{N}" "00000000" "00000002", 1, "packet-fcoib.c", 1)
  rare_("cbrs_oids", "", media("application/pkix-cert"), 252, "packet-cbrs-oids.c", 1)
  rare_("dvb-s2_gse", " -o dvb-s2_modeadapt.decode_df:TRUE -o dvb-s2_modeadapt.full_decode:TRUE", ";" named("dvb-s2_modeadapt", 3, 50111, 7, 0), 252, "packet-dvb-s2-bb.c", 1)
  rare_("ftdi-mpsse", " -d usb.device==65537,ftdi-ft", ftdi(), 189, "packet-ftdi-mpsse.c packet-ftdi-ft.c", 1)
  rare_("btp-matter", "", matter(), 201, "packet-btp-matter.c packet-matter.c", 0)
  rare_("h248", "", ";" named("h248", 3, 2944, 2944, 0) ";" named("h248", 3, 2944, 2944, 1), 252, "packet-h248.c packet-h248_annex_e.c packet-h248_annex_c.c packet-h248_2.c packet-h248_3gpp.c packet-h248_7.c packet-h248_10.c packet-h248_q1950.c h248 h248e h248.2 h248.an h248.chp h248c h248q1950 h248.3gpp", 1)
  split("system_trace 00d9fd683e4ad11184f40000f80464e3 system_config 653a85018f41364faefcdc0f1d2fd235 process d0a86f3d05fed0119dda00c04fd7ba7c wfp_capture 141b2dc242c2de499f171d76b8b9c458 ndis 6e00d62e29470946b4233ee7bcd678ef usbport f54e8ac848d013409408e04b7db2814a", t, " ")
  for (i = 1; i in t; i += 2) rare_("event." t[i], "", ";" event(t[i + 1], "4000") ";" event(t[i + 1], "2000"), 252, i < 6 ? "packet-netmon.c" : i < 10 ? "packet-messageanalyzer.c" : "packet-usb.c usbport", 1)
}

# ---- Payloads to start with
function put(s) { print hex(length(s) / 2, 4) s }
function again(h, n,   s) { s = ""; while (n-- > 0) s = s h; return s }
function byte(h, k) { return 16 * (index("0123456789abcdef", substr(h, 2 * k + 1, 1)) - 1) + index("0123456789abcdef", substr(h, 2 * k + 2, 1)) - 1 }
function xor(a, b,   r, p) { r = 0; for (p = 1; a > 0 || b > 0; p *= 2) { if (a % 2 != b % 2) r += p; a = int(a / 2); b = int(b / 2) } return r }
# The sum of 16 bit words, as in IP
function sum16(h,   k, s) { if (length(h) % 4) h = h "00"; s = 0; for (k = 0; k < length(h) / 2; k += 2) s += byte(h, k) * 256 + byte(h, k + 1); while (s > 65535) s = s % 65536 + int(s / 65536); return hex(65535 - s, 2) }
function crc16(h,   k, i, c, crc) { crc = 0; for (k = 0; k < length(h) / 2; k++) { c = byte(h, k); for (i = 0; i < 8; i++) { c *= 2; if (crc >= 32768) { crc = (crc * 2) % 65536 + (c >= 256); crc = xor(crc, 4129) } else crc = crc * 2 + (c >= 256); c %= 256 } } return hex(crc, 2) }
function der(tag, body,   n) { n = length(body) / 2; return tag (n < 128 ? hex(n, 1) : n < 256 ? "81" hex(n, 1) : "82" hex(n, 2)) body }
function crc8(h,   k, i, c) { c = 0; for (k = 0; k < length(h) / 2; k++) { c = xor(c, byte(h, k)); for (i = 0; i < 8; i++) c = c >= 128 ? xor((c * 2) % 256, 213) : c * 2 } return hex(c, 1) }
# CRC-32 of these bytes, going on from `c`, as it stands at the end of a frame
function crc32(h, c,   k, i) { for (k = 0; k < length(h) / 2; k++) { c = xor(c, byte(h, k)); for (i = 0; i < 8; i++) c = c % 2 ? xor(int(c / 2), 3988292384) : c / 2 } c = 4294967295 - c; return le4(c) }
BEGIN { PAD_ = "0800" "4500001c000040004011" "0000" "0a0000010a0000029c40000900080000" again("00", 18); if (payloads == "list") rare(); if (payloads != "") { rare_seeds(payloads); exit } }
# Endpoint 2 carries what goes to the first half of the chip.
function ftdi(   s) { s = usb("ff0000", "400bfb0201000000 400bfb0202000000", 1); gsub(/53030301/, "53030201", s); return s }
function rare_seeds(id,   k, i, s, t, w, n, h, part) {
  # A base band frame with one piece of a GSE packet: first or last or both, and the four kinds of labels
  if (id == "dvb-s2_gse") for (k = 0; k < 4; k++) for (i = 0; i < 4; i++) for (n = 0; n < 6; n++) {
    s = (k == 3 ? "" : "07") (k == 2 ? "0040" : "") (k > 1 ? substr("08000800008186dd00c83344", 4 * n + 1, 4) (i == 0 ? "020000000001" : i == 1 ? "020001" : "") : "")
    s = s (n % 3 == 0 ? "4500001c000100004011000a000001000a00000229c40000900080000" : again("01", 24)) (k == 1 ? "01020304" : ""); if (length(s) % 2) s = s "0"
    s = hex(k * 16384 + i * 4096 + length(s) / 2, 2) s
    h = "7" hex(n, 0) "00" "0000" hex(length(s) * 4, 2) "00" "0000"; put("b8" hex(n, 1) "0000" h crc8(h) s)
  }
  if (id == "ftdi-mpsse") for (k = 0; k < 256; k++) for (i = 0; i < 4; i++) put(hex(k, 1) (i == 0 ? "0000" : i == 1 ? "0200" : i == 2 ? "0f0b" : "ff") again(hex(i * 17, 1), i * 4))
  if (id == "h248") for (k = 1; k < 112; k++) for (i = 1; i < (k < 16 ? 80 : 9); i++) for (n = 0; n < 4; n++) {
    # Parameters: number, value; then a signal, an event, a property with its number, and a statistic
    if (n == 3 && i > 8) continue
    w[1] = ""; for (s = 1; s < 9; s++) w[1] = w[1] der("30", der("80", hex(s, 2)) der("a1", der("04", (i + s) % 7 == 0 ? "0403414243" : (i + s) % 7 == 1 ? "0a0101" : "020101")))
    h = hex(k, 2) hex(i, 2)
    if (n == 0) s = der("a5", der("a0", der("80", h) der("83", "05") der("a6", w[1])))
    if (n == 1) s = der("a3", der("80", "01") der("a1", der("30", der("80", h) der("a3", w[1]))))
    if (n == 2) s = der("a0", der("a0", der("a0", der("30", der("80", h) der("a1", der("04", i % 3 == 0 ? "0a0101" : "020101"))))))
    if (n == 3) { put(der("30", der("a1", der("80", n % 2 ? "02" : "03") der("a1", der("a0", der("80", "0a000001"))) der("a2", der("a1", der("a2", der("80", "01") der("a2", der("a1", der("30", der("80", "01") der("a3", der("a7", der("a1", der("30", der("80", "01")))))))))))))); continue }
    s = der("a0", der("30", der("a0", "") der("81", "0001"))) der("a1", s)
    s = der("30", der("80", "01") der("a3", der("30", der("a0", der("a2", s)))))
    put(der("30", der("a1", der("80", n % 2 ? "02" : "03") der("a1", der("a0", der("80", "0a000001"))) der("a2", der("a1", der("a0", der("80", hex(k * 8 + i, 2)) der("a1", s)))))))
  }
  if (id ~ /^event[.]/) {
    n = split(id ~ /config|trace|process/ ? "0" : id ~ /usb/ ? "71 1 2" : id ~ /ndis/ ? "1001 1002 1003 1011 1012 1013 1014 1015 1016 2001 2002 2003 3001 3002 5000 5001 5002 5003" : "10001 10002 10003 10004 10005 10006 20001 20002 20003 20004 60011 60012 60021 60022 60031 60032 60041 60042 60050", w, " ")
    for (i = 1; i <= n; i++) for (k = 0; k < (n > 1 ? 4 : 82); k++) for (s = 0; s < (n > 1 ? 1 : 6); s++) for (h = 0; h < 2; h++)
      put(hexle(w[i] + 0) hex(s, 1) hex(k, 1) (h ? "0100000000000000" : "0000000000000000") (h ? again("41000000", 60) again("4100420000", 30) : again("00", 400)))
  }
  if (id == "adwin_config") { split("52 432 100 104 96 92 22", t, " "); for (i = 1; i in t; i++) for (k = 0; k < 6; k++) put(again(k == 0 ? "00" : k == 1 ? "01" : k == 2 ? "01000000" : k == 3 ? "ff" : k == 4 ? "41" : "00000001", int(t[i] / (k == 2 || k == 5 ? 4 : 1))) (t[i] % 4 && (k == 2 || k == 5) ? "0000" : "")) }
  if (id == "gbcs") for (k = 0; k < 256; k++) put("dd00000000000082" hex(k, 1) again("00", 90)); if (id == "gbcs") for (k = 0; k < 256; k++) put("df0900000000000001" hex(k, 1) "0000" again("01", 90))
  # A message of the smart meters with ZigBee inside: commands and answers of one part (plain, with a date, encrypted), and alerts
  if (id == "gbcs") for (k = 0; k < 16; k++) {
    n = split("8f1c 8f72 8f66 8f67 8f0a 81a0 8145", part, " ")
    if (k < 7) { s = "010901" part[k + 1] "01020304" (k < 2 ? "0010" again("5a", 32) : k < 4 ? "0e0062" again("01", 8) "07020901" : k == 4 ? "00070200070902000100022a" : "0001"); i = 3 }
    else { i = k % 2 + 1; s = "010901" hex(16 * (int(k / 2) % 2) + 2 * (int(k / 4) % 2) + 1, 1) "07020030" again("01", 48) }
    put("df09" hex(i, 1) again("01", 8) "08" again("02", 8) "08" again("03", 8) "0002" "0062" hex(length(s) / 2, 1) s "00")
  }
  # TLVs, their length, the type of the header, the sum of all of it
  if (id == "gmtrailer") for (k = 0; k < 256; k++) { s = hex(k, 1) "0800112233445566770102000103020001"; s = s hex(length(s) / 2, 1) "22e5"; h = s; put(PAD_ h sum16(h)) }
  # The other trailer has the frame check sequence that was, a port, a time, and the sequence that fits all of it
  if (id == "gmtrailer") for (k = 0; k < 16; k++) { s = "11223344" hex(k, 2) hex(1767225600 + k, 4) hex(k * 1000, 4); put(PAD_ s crc32(s, 3150765550)) }
  if (id == "ixiatrailer") for (k = 0; k < 16; k++) { s = hex(k, 1) "08" "0011223344556677" "010200" "40" "03084711223344556677"; s = s hex(length(s) / 2, 1) "af12"; put(PAD_ s sum16(s)) }
  if (id == "kf") for (k = 0; k < 256; k++) for (i = 0; i < 24; i += 6) { s = "01" "02" hex(8 + i, 1) "030405" hex(k, 1) again("01", i); put(s crc16(substr(s, 3))) }
  if (id == "lbmpdm") for (k = 0; k < 2; k++) for (i = 0; i < 4; i++) { h = k ? "a71ccafe" : "feca1ca7"; put(h "01" hex(i < 3 ? i : 255, 1) "0000" (k ? "00000040" : "40000000") again(k ? "00000001" : "01000000", 40)); put(h "10" hex(i < 3 ? i : 255, 1) "0000" (k ? "00000080" : "80000000") again(k ? "00000002" : "02000000", 40)) }
  if (id == "mqpcf") for (k = 0; k < 3; k++) for (i = 1; i < 28; i++) {
    s = hex(i < 8 ? i : 1, 4) "00000024" "00000001" hex(i, 4) "00000001" "00000001" "00000000" "00000000" "00000003" # the header of a command
    s = s "00000003" "00000010" "00000bbd" "00000001" "00000004" "00000018" "000007e0" "00000000" "00000004" "41424344" "00000005" "00000018" "000003ed" "00000002" "00000001" "00000002" again("0000000300000010000003e900000001", 3)
    put(hexof("MD  ") "00000001" again("00", 16) "00000111" "00000333" hexof(k == 0 ? "MQADMIN " : k == 1 ? "MQEVENT " : "MQPCF   ") again("00", 284) s)
    h = hexof("MD  ") "00000001" "00000000" "00000001" "ffffffff" "00000000" "00000111" "00000333" hexof(k == 0 ? "MQADMIN " : k == 1 ? "MQEVENT " : "MQPCF   ") again("00", 284)
    n = 668 + length(s) / 2
    put(hexof("TSH ") hex(n, 4) "01" "86" "30" "00" again("00", 8) "00000111" "0333" "0000" again("00", 16) hexof("OD  ") "00000001" again("00", 160) h hexof("PMO ") "00000001" again("00", 120) hex(length(s) / 2, 4) s) }
  if (id == "msnip" || id == "rgmp") for (k = 32; k < 256; k++) if (k < 48 || k > 247) { s = hex(k, 1) "00" "0000" "00000010" "e1000001" "18000000" "e2000001"; if (id == "rgmp") s = substr(s, 1, 16); h = sum16(s); put(substr(s, 1, 4) h substr(s, 9)) }
  if (id == "pnrp") for (k = 1; k < 16; k++) { put("01020304" hex(k, 1) again("00", 3)); s = ""; split("16 24 48 49 51 56 57 58 64 113 128 154 155 156 157 158 159", t, " "); for (i = 1; i in t; i++) s = s hex(t[i], 2) "0018" again("0002", 10); put("0500" hex(k, 1) "00000001" s); put("050a" hex(k, 1) "00000001" s) }
  if (id == "qllc") for (k = 0; k < 256; k++) { put("ff" hex(k, 1) "0102"); put("01" hex(k, 1) "0102") }
  if (id == "rlm") for (k = 0; k < 8; k++) put(hex(k, 1) "000102030405")
  if (id == "s101") for (k = 0; k < 3; k++) { put("fe000e" hex(k, 1) "01" (k ? "" : "c001021f02" "6004 6b020000") "aabbff"); s = k ? "" : "c00102" "1f02" "600e" "6b0ca00a630861063104a0028001"; gsub(/ /, "", s); put("f801" hex(4 + length(s) / 2, 1) "000e" hex(k, 1) "01" s) }
  # On the user plane, with 12 and 18 bits of numbers; the header of SDAP is there one way, the other, or both
  if (id == "sdap") for (k = 0; k < 24; k++) put("02" "02" (k % 2 ? "12" : "0c") "03" hex(int(k / 2) % 2, 1) "04" "01" "05" "01" "06" "0001" "10" "03" "11" "01" hex(128 * int(k / 12) , 1) "0001" (k % 2 ? "00" : "") hex((k * 41) % 256, 1) again("45", 20))
  if (id == "sdap") for (k = 0; k < 4; k++) for (i = 1; i < 3; i++) put(hex(1, 1) "02" "0c00" "03" hex(k % 2, 1) "04" "01" "05" "01" "06" "0001" "10" hex(i, 1) "11" "01" "80" "01" "45" again("00", 40))
  if (id == "s5066dts") for (k = 0; k < 16; k++) for (i = 0; i < 16; i++) put(hex(16 * k + i, 1) "ff" "30" "24" "1234" "5678" again(i % 2 ? "01" : "00", 60))
  if (id == "tpncp") for (k = 0; k < 6000; k += 1 + (k > 400) * 7) put(hex(k, 4) "00000001" again(k % 2 ? "01" : "00", 200))
  if (id == "uavcan_dsdl") { 
    split("384 385 405 406 407 408 409 430 434 435 500 510 511", t, " ")
    for (k = 1; k in t; k++) for (i = 0; i < 4; i++) for (n = 0; n < 8; n++) { h = 2 ^ 31 + 4 * 2 ^ 26 + 2 ^ 25 + (i % 2) * 2 ^ 24 + t[k] * 2 ^ 14 + 5 * 128 + 6; put(hex(int(h / 65536), 2) hex(h % 65536, 2) again(hex(i * 7, 1), n) "e0") }
    for (k = 0; k < 16; k++) { h = 2 ^ 31 + 4 * 2 ^ 26 + 2 ^ 21 + 2 ^ 22 + (k < 8 ? 7509 : 8164 + k % 4) * 256 + 5; put(hex(int(h / 65536), 2) hex(h % 65536, 2) again(hex(k, 1), 7) "e1") } }
  if (id == "waveagent") { for (k = 0; k < 64; k++) for (i = 0; i < 2; i++) for (n = 0; n < 2; n++) put((n ? "dd" : "cc") again("00", 14) "e2" (i ? "1" : "0") "f87c3a5" "00000100" "00000001" hex(k, 4) again("00000001", 90)); for (k = 0; k < 64; k++) put("cc" again("00", 14) "e2" "1f87c3a5" "00000100" "00000001" hex(k + 128, 4) again("01", 360)) }
  if (id == "yhoo") for (k = 0; k < 256; k++) { put("40000000" hex(k, 1) "000000" "01000000" "02000000" "00000000" hexof("user") again("00", 32) hexof("nick") again("00", 32) hexof("a,b,c") again("00", 40)) }
  if (id == "xcsl") { put(hexof("-1.0;1;invite;a;b;c")); put(hexof(";1;0;a;b")); put(hexof("-1.0;1;12;a")) }
  if (id == "stcsig") for (k = 0; k < 256; k += 5) { h = k; for (i = 1; i <= 10; i++) h = shuffle(h); put(again("00", 40) hex(k, 1) again("01", 9) hex(xor(255 - k, h), 1) again("02", 9)) }
  if (id == "fcoib") { split("40 41 45 46 49 53 54 57", t, " "); split("65 66 68 70 73 78 79 80", w, " "); for (k = 1; k in t; k++) for (i = 1; i in w; i++) put("40000000" again("00", 11) hex(t[k], 1) "22" "010203" "00" "040506" "01" "290000" "00000000" "ffff" "ffff" "00000000" again("00", 40) "01020304" hex(w[i], 1) "000000" "00000000") }
  if (id == "btp-matter") { put("65" "6c" "0400" "0000" "f400" "05"); put("65" "6c" "04" "f400" "05"); put("05" "00" "0a00" again("00", 40)); put("0d" "01" "00" "2000" again("01", 40)); put("08" "01"); put("0a" "0102"); put("02" "00" again("00", 30)) }
  if (id == "cbrs_oids") for (k = 1; k < 10; k++) { s = ""; for (i = 1; i < 12; i++) s = s der("30", "060a2b0601040182ec11" "01" hex(i, 1) der("04", k == 1 ? der("0c", "414243") : k == 2 ? "020105" : k == 3 ? der("30", der("30", "020105020106")) : k == 4 ? der("04", "414243") : k == 5 ? der("13", "414243") : k == 6 ? der("30", "020105020106") : k == 7 ? der("16", "4142") : k == 8 ? "0a0101" : "0101ff"))
    n = der("30", der("31", der("30", "0603550403" der("0c", "41"))))
    h = der("30", "a003020102" "020101" der("30", "06092a864886f70d01010b0500") n der("30", der("17", "3230303130313030303030305a") der("17", "3330303130313030303030305a")) n der("30", der("30", "06092a864886f70d0101010500") der("03", "00" der("30", "0203010001" "0203010001"))) der("a3", der("30", s)))
    put(der("30", h der("30", "06092a864886f70d01010b0500") der("03", "000102030405"))) }
}
# The table of packet-stcsig.c: each bit has a value, and they are added without carry.
function shuffle(v,   k, r, b) { split("113 227 182 28 57 114 228 184", b, " "); r = 0; for (k = 1; k <= 8; k++) { if (v % 2) r = xor(r, b[k]); v = int(v / 2) } return r }
# ---- Whole captures in formats that say more about a packet than pcap can
function le4(v) { return hex(v % 256, 1) hex(int(v / 256) % 256, 1) hex(int(v / 65536) % 256, 1) hex(int(v / 16777216), 1) }
function le2(v) { return hex(v % 256, 1) hex(int(v / 256), 1) }
function custom(type, data,   n) { while (length(data) % 8) data = data "00"; n = 16 + length(data) / 2; return "ad0b0000" le4(n) "c52a0000" data le4(n) }
function option(type, data,   n) { n = length(data) / 2 + 8; while (length(data) % 8) data = data "00"; return "ad0b" le2(n) "c52a0000" le4(type) data }
function snoop(flags, data) { packets++; return hex(length(data) / 2, 4) hex(length(data) / 2, 4) flags "00000000" "00e2" hex(int(packets / 60000), 2) "0000" hex(packets % 60000, 2) data }
BEGIN { if (whole != "") { whole_file(whole); exit } }
function whole_file(id,   k, i, s, n, w) {
  # Every number of an option with many lengths: in the control protocols of PPP, in IPv4, in the destination options
  # of IPv6, and in TCP. A capture of PPP frames. Some options are only read if their length is right.
  if (id == "options") {
    print "d4c3b2a1020004000000000000000000ffff000009000000"; n = split("c021 8021 8057 80fd 8031 805b 8029 802b", w, " ")
    for (i = 1; i <= n; i++) for (k = 0; k < 70; k++) { s = options(k < 64 ? k : 250 + k - 64, 2, 20, 1); print pcap("ff03" w[i] "0101" hex(length(s) / 2 + 4, 2) s) }
    for (k = 2; k < 256; k++) for (i = 0; i < 3; i++) {
      s = options(k, 2 + 6 * i, i < 2 ? 7 + 5 * i : 18, 1); s = substr(s, 1, 80); while (length(s) < 80) s = s "01"
      print pcap("ff030021" "4f00004400010000401100000a0000010a000002" s "c3bfc3bf00080000")
      print pcap("ff030021" "4500005000010000400600000a0000010a000002" "c3bf0050" hex(3 * k + i, 4) "00000001" "f002ffff00000000" s)
    }
    for (k = 1; k < 256; k++) { s = options(k, 0, 20, 0); while (length(s) % 16 != 12) s = s "00"
      print pcap("ff030057" "60000000" hex(length(s) / 2 + 10, 2) (k % 2 ? "3c40" : "0040") "20010db8000000000000000000000001" "20010db8000000000000000000000002" "11" hex((length(s) / 2 + 2) / 8 - 1, 1) s "c3bfc3bf00080000") }
  }
  # What rtpdump of the RTP tools writes: a line, a header, and packets of RTP and (length 0) RTCP
  if (id == "rtpdump") {
    print hexof("#!rtpplay1.0 224.2.0.1/5004") "0a" "657a1f80" "00000000" "0a000001" "138c" "0000"
    for (k = 0; k < 8; k++) print hex(k == 7 ? 36 : 180, 2) hex(k == 7 ? 0 : 172, 2) hex(20 * k, 4) (k == 7 ? "80c80006" "00000001" again("00", 20) : "8000" hex(k, 2) hex(160 * k, 4) "00000001" again(hex(213 + k, 1), 160))
  }
  # A feed of podcasts; the protocol is for a document that starts with its element
  if (id == "itunes") print hexof("<?xml version=\"1.0\"?><itunes><author>A</author><block>no</block><category text=\"C\">D</category><duration>1:02</duration><explicit>no</explicit><keywords>a, b</keywords><owner>E</owner><subtitle>F</subtitle><summary>G</summary></itunes>") "0a"
  # The black box log of FreeBSD's TCP in pcapng: each event with several contents, and blocks of the other kind
  if (id == "bblog") {
    print "0a0d0d0a1c0000004d3c2b1a01000000ffffffffffffffff1c000000" "0100000014000000" "0100" "0000" "00000400" "14000000"
    print custom(1, le4(1) option(4, hexof("FreeBSD 15") "00") option(6, hexof("rack") "00") option(1, "01000000"))
    for (k = 0; k < 96; k++) for (i = 0; i < 3; i++) {
      s = le4(k + 1) "00000000" le4(i * 1000) "00000000" le4(k) hex(i == 1 ? 255 : i, 1) hex(i == 1 ? 255 : 0, 1) hex(i == 1 ? 255 : 1, 1) hex(k % 12, 1) "00" hex(k, 1) (i == 1 ? again("ff", 6) : again("00", 6))
      s = s (i == 0 ? again("01000000", 62) : i == 1 ? again("ffffffff", 62) : again("0f0e0d0c0b0a0908", 31))
      print custom(1, le4(1) option(2, s))
    }
    print custom(1, le4(2) le4(5)); print custom(1, le4(2) le4(1))
  }
  # btsnoop: 2001 is what Linux's btmon writes, 1001 the packets without the byte that tells their kind
  if (id == "hci_mon" || id == "hci_h1") {
    print hexof("btsnoop") "00" "00000001" (id == "hci_mon" ? "000007d1" : "000003e9")
    if (id == "hci_mon") for (k = 0; k < 20; k++) for (i = 0; i < 4; i++)
      print snoop(hex(i % 2, 2) hex(k, 2), k == 2 ? "030c00" : k == 3 ? "0e0401030c00" : k == 4 || k == 5 ? "0020070003000400" "0a0100" : k == 0 ? hex(i, 1) "01" "060504030201" hexof("hci0") "00000000" : k > 11 && k < 14 ? hex(6, 1) hexof("btmon") "00" hexof("a message") "00" : i % 2 ? again("01", 30) : again("00", 30))
    else for (k = 0; k < 4; k++) { print snoop("0000000" k, k > 1 ? (k == 2 ? "030c00" : "0e0401030c00") : "00200700030004000a0100"); print snoop("0000000" k, k > 1 ? "010c04" "33" "8b9e0800" : "0020050001000400ffff") }
  }
  # The log of Apple's PacketLogger
  if (id == "packetlogger") for (k = 0; k < 256; k++) for (i = 0; i < 2; i++) { s = k == 0 ? "030c00" : k == 1 ? "0e0401030c00" : k == 2 || k == 3 || k == 8 || k == 9 ? "00200700030004000a0100" : i ? hexof("A line of text") "00" : "0001000200030004"; print hex(length(s) / 2 + 9, 4) "6955b900" hex(k * 100, 4) hex(k, 1) s }
}
