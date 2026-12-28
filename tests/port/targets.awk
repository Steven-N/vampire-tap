# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Makes the lists of targets for the search from the tables in corpus/dict: one line for each, as
# search.blood reads it, and in front the set it belongs to.
#
#   gen     each dissector that has a name
#   heur    each heuristic dissector
#   link    each link type of capture files
#   more    dissectors that need packets before them or other data around them: written out as frames
#   (a dissector without a name goes by a table and a number in it)
#
# Give: carriers.awk rare.awk targets.awk, then from corpus/dict protocols.tsv files.tsv decodes.tsv heuristics.tsv
# dissectors.tsv, the lines of link types, rpc.tsv, names.tsv.

function safe(s) { gsub(/[^A-Za-z0-9_.-]/, "_", s); return s }
# Two names that differ in their case only would be one file on a Mac.
function unique(set, s,   k) { s = safe(s); k = tolower(set "/" s); while (k in used) { s = s "_"; k = k "_" } used[k] = 1; return s }
function own(name, abbrev) { return (name in file) ? file[name] : (abbrev in file) ? file[abbrev] : abbrev }
# Payloads to start with. Whole files are in seeds of their own.
function seeds(abbrev,   k) { k = abbrev; sub(/^file-/, "", k); return "seeds/" abbrev (k ~ /^(elf|blf|rtpdump|pcap|pcapng)$/ ? " seeds/_" k : "") }

FILENAME != last { last = FILENAME; part++ }
part == 1 { abbrev[$2] = $3; known[$3] = 1; if ($4 == "F") off[$3] = " --enable-protocol " $3; next }
part == 2 { if (!($1 in file)) file[$1] = $2; next }
part == 3 {
  if ($1 == "udp.port" && !($3 in udp)) udp[$3] = $2
  if ($1 == "tcp.port" && !($3 in tcp)) tcp[$3] = $2
  if ($1 == "sctp.port" && !($3 in sctp)) sctp[$3] = $2
  if ($1 == "wtap_encap") encap[number_of($2)] = $3
  if ($1 == "ber.oid") { if (!($3 in oids)) groups[++ng] = $3; oids[$3] = oids[$3] " " $2; count[$3]++ }
  if (!($3 in table) && $1 != "wtap_encap") { handles[++nh] = $3; table[$3] = $1; entry[$3] = $2 }
  if ($1 == "zbee.zcl.cluster") cluster[$3] = $2
  if ($1 == "btl2cap.psm") psm[$2] = $3
  if ($1 == "bluetooth.uuid" && $2 ~ /-/) print "more", unique("more", "gatt." substr($2, 1, 13)), "frame", gatt128($2), 201, own($3, "btatt"), 0, 0, ""
  next
}
part == 4 {
  if ($5 in did) next
  did[$5] = 1
  p = ($2 in known) ? $2 : ""
  kind = $1 == "tcp" ? 2 : $1 == "sctp" ? 1 : 3
  print "heur", unique("heur", $5), "heur" ($3 $4 ~ /F/ ? " --enable-heuristic " $5 : "") off[p], $5, 0, own($5, p), 0, kind, seeds(p)
  next
}
part == 5 {
  named_[$1] = 1
  if ($1 ~ /^btgatt[.]uuid0x....$/) { print "more", unique("more", $1), "frame", gatt(low(substr($1, 14))), 201, own($1, "btatt"), 0, 0, ""; next }
  a = ($2 in abbrev) ? abbrev[$2] : ($1 in known) ? $1 : ""
  port = 0; kind = 0
  if (a in udp) { port = udp[a]; kind = 3 }
  else if (a in tcp) { port = tcp[a]; kind = 2 }
  else if (a in sctp) { port = sctp[a]; kind = 1 }
  s = seeds(a)
  if ($1 != a && ($1 in known)) s = s " " seeds($1)
  print "gen", unique("gen", $1), "name" off[a], $1, 0, own($1, a), port, kind, s
  next
}
part == 6 { linked[$2] = 1; if ($2 in encap) print "link", unique("link", $1 "-" encap[$2]), "link", "-", $1, own(encap[$2], encap[$2]), 0, 0, seeds(encap[$2]) }
part == 7 {
  id = $2; sub(/^packet-(dcerpc-)?/, "", id); sub(/[.]c$/, "", id)
  if ($1 == "dcerpc") print "more", unique("more", "dcerpc." id), "frame", dcerpc($3, $4), 252, $2, 0, 0, "seeds/_dcerpc"
  else print "more", unique("more", "rpc." id ".v" $4), "frame", sunrpc($3, $4), 252, $2, 0, 0, "seeds/_rpc"
}
part == 8 { if ($1 == "ain") ain = ain " " $3; else if ($1 == "giop") calls[$2] = calls[$2] ($2 in calls ? " " : "") $3; else if ($1 == "mbim") services[++ns] = $3; else if ($1 == "ncp") netware_ = netware_ (netware_ == "" ? "" : ";") $3; next }
END {
  for (i = 1; i <= nh; i++) {
    h = handles[i]; tb = table[h]; v = entry[h]
    # Options of a protocol come with it.
    if (h in named_ || h ~ /[.]opt(ions)?[._]/) continue
    if (tb == "media_type") print "more", unique("more", "media." h), "frame", media(v), 252, own(h, h) " " h, 0, 0, seeds(h)
    if (v !~ /^(0x[0-9a-f]+|[0-9]+)$/) continue
    v = number_of(v)
    if (tb == "ethertype") print "gen", unique("gen", h), "ethertype", "-", v, own(h, h), 0, 0, seeds(h)
    else if (tb == "ip.proto") print "gen", unique("gen", h), "ip", "-", v, own(h, h), 0, 0, seeds(h)
    else print "gen", unique("gen", h), "table", tb, v, own(h, h), tb ~ /port$/ ? v : 0, tb ~ /^tcp/ ? 2 : tb ~ /^sctp/ ? 1 : tb ~ /^udp/ ? 3 : 0, seeds(h)
  }
  for (i = 1; i <= ng; i++) { g = groups[i]; print "more", unique("more", "oid." g), "frame", presented(oids[g], count[g]), 252, own(g, g) (g ~ /^(ros|rtse)$/ ? " packet-dap.c packet-dsp.c packet-disp.c packet-dop.c packet-p1.c packet-p7.c packet-x509if.c" : ""), 0, 0, "seeds/_oid." g }
  split("gsm_map 6 camel 146 inap 106", t, " ")
  for (i = 1; i < 6; i += 2) print "more", unique("more", "tcap." t[i]), "frame", tcap(t[i + 1]), 252, own(t[i], t[i]), 0, 0, "seeds/_tcap"
  print "more", "tcap.ansi_map", "frame", ansi_tcap(5), 252, own("ansi_map", "ansi_map"), 0, 0, "seeds/_ansi_tcap"
  split("qsig isdn_sup q932.ros", t, " ")
  for (i = 1; i <= 3; i++) print "more", unique("more", "facility." t[i]), "frame" (i == 2 ? " -o q932.facility_encoding:ETSI" : ""), facility(), 252, own(t[i], t[i]), 0, 0, "seeds/_facility"
  for (v in psm) print "more", unique("more", "l2cap." v "." psm[v]), "frame", l2cap(number_of(v)), 201, own(psm[v], psm[v]), 0, 0, "seeds/" psm[v]
  for (h in cluster) {
    f = h; sub(/^zbee_zcl_/, "", f); sub(/[.].*/, "", f); gsub(/_/, "-", f); if (f == "ias") f = "sas"
    print "more", unique("more", "zcl." h), "frame", zcl(number_of(cluster[h])), 230, h " packet-zbee-zcl-" f ".c", 0, 0, ""
  }
  print "more", "zigbee.zdp", "frame", ";4188{B}341201000200" "0800" "01000200" "0a" "{B}" "00" "00" "{F+2}" "0000" "00" "{B}", 230, "packet-zbee-zdp.c packet-zbee-zdp-management.c packet-zbee-zdp-binding.c packet-zbee-zdp-discovery.c zbee_zdp", 0, 0, "seeds/_zdp"
  split("canopen devicenet j1939 isobus uavcan_can iso15765 xcp", t, " ")
  for (i = 1; i in t; i++) print "more", "can." t[i], "frame -d can.subdissector," t[i], can(), 227, own(t[i], t[i]) (t[i] == "isobus" ? " packet-isobus-vt.c" : ""), 0, 0, ""
  a = asking("a1", "81 82 83 84 85 86 87 01 02", "01 02 04 06", "0001"); vi = asking("a1", "81 82 83 84 85 86 87", "01 02 03 04 0a", "0001") asking("a1", "81 87", "01 02 03 04", "0000")
  c = asking("a1", "01 02 03 21 80 81 84 87 a1 fe 00", "00 01 02 03", "0000") asking("a3 a0 80 c0 c1", "00 03 08 90 0a 05", "00 01 22 2a", "0000")
  usb_("audio.control", "010100", a, "", "packet-usb-audio.c"); usb_("audio.streaming", "010200", a, "", "packet-usb-audio.c"); usb_("audio.midi", "010300", a, "", "packet-usb-audio.c packet-sysex.c")
  usb_("audio2.control", "010120", a, "", "packet-usb-audio.c"); usb_("audio2.streaming", "010220", a, "", "packet-usb-audio.c")
  usb_("video.control", "0e0100", vi, "", "packet-usb-video.c"); usb_("video.streaming", "0e0200", vi, "", "packet-usb-video.c")
  usb_("com", "020201", c, "", "packet-usb-com.c"); usb_("com.ethernet", "020600", c, "", "packet-usb-com.c"); usb_("com.data", "0a0000", c, "", "packet-usb-com.c"); usb_("mbim", "020e00", c, "", "packet-usb-com.c packet-mbim.c")
  usb_("hid", "030101", c, "", "packet-usb-hid.c"); usb_("ptp", "060101", c, "", "packet-usb-ptp.c"); usb_("printer", "070102", c, "", "packet-usb-printer.c")
  usb_("ms.bulk", "080650", c, "", "packet-usb-masstorage.c packet-usbms-bot.c packet-scsi.c", "seeds/_usbms"); usb_("ms.uas", "080662", c, "", "packet-usb-masstorage.c packet-usbms-uasp.c packet-scsi.c"); usb_("hub", "090000", c, "", "packet-usb-hub.c")
  usb_("ccid", "0b0000", c, "", "packet-usb-ccid.c"); usb_("dfu", "fe0102", c, "", "packet-usb-dfu.c"); usb_("u3v", "ef0500", c, "", "packet-u3v.c")
  split("pn532 acr122 gsm_sim iso7816", t, " ")
  for (i = 1; i in t; i++) usb_("ccid." t[i], "0b0000", c, " -d usbccid.subdissector," t[i], own(t[i], t[i]))
  split("ftdi-ft ubertooth pn532_hci i1d3 mbrtu adb usbdfu usbhid", t, " ")
  for (i = 1; i in t; i++) usb_("device." t[i], "ff0000", c, " -d usb.device==65537," t[i], own(t[i], t[i]) (t[i] == "ftdi-ft" ? " packet-ftdi-mpsse.c" : t[i] == "pn532_hci" ? " packet-rfid-pn532.c" : ""))
  split("sbc 00 ssc 01 spc 03 mmc 05 smc 08 osd 11", t, " ")
  for (i = 1; i < 12; i += 2) print "more", "scsi." t[i], "frame", scsi(t[i + 1]), 252, "packet-scsi.c packet-scsi-" t[i] ".c", 0, 0, "seeds/_scsi"
  split("els packet-fcels.c swils packet-fcswils.c fc02 packet-fcdns.c fa01 packet-fcfcs.c fa03 packet-fcfzs.c", t, " ")
  for (i = 1; i < 10; i += 2) print "more", "fibre." t[i], "frame", fibre(t[i]), 224, t[i + 1] " packet-fcct.c packet-fc.c", 0, 0, ""
  split("nl80211 MAC80211_HWSIM NET_DM psample ovs_datapath ovs_flow ovs_packet ovs_vport ovs_meter ovs_ct_limit", t, " ")
  for (i = 1; i in t; i++) { h = tolower(t[i]); print "more", "genl." h, "frame", family(t[i]), 253, own(h, h) " packet-netlink-generic.c", 0, 0, "" }
  split("0 netlink-route 4 netlink-sock_diag 12 netlink-netfilter 16 genl", t, " ")
  for (i = 1; i < 8; i += 2) print "more", t[i + 1], "frame", ";" netlink(t[i]) "{i+4}", 253, own(t[i + 1], t[i + 1]) " packet-netlink.c", 0, 0, seeds(t[i + 1])
  print "more", "post.communityid", "udp --enable-protocol communityid", "-", 40100, "communityid packet-communityid.c", 40100, 3, ""
  print "more", "post.transum", "tcp --enable-protocol transum", "-", 40100, "transum packet-transum.c", 40100, 2, ""
  print "more", "mesh.messages", "frame" mesh_keys(), mesh_message(0), 252, "packet-btmesh.c", 0, 0, ""
  print "more", "mesh.control", "frame" mesh_keys(), mesh_message(1), 252, "packet-btmesh.c", 0, 0, ""
  print "more", "air.protected", "frame", flight(22), 252, "packet-atn-cpdlc.c", 0, 0, ""
  print "more", "air.plain", "frame", flight(2), 252, "packet-atn-cpdlc.c", 0, 0, ""
  print "more", "air.contact", "frame", flight(1), 252, "packet-atn-cm.c", 0, 0, ""
  print "more", "air.association", "frame", association(), 252, "packet-atn-ulcs.c", 0, 0, ""
  print "more", "sim.provisioning", "frame", provisioning(), 252, "packet-sgp22.c packet-sgp32.c", 0, 0, "seeds/_rsp"
  print "more", "erf.metadata", "link", "-", 197, "packet-erf.c", 0, 0, "seeds/_erf"
  print "more", "ceph.messages", "frame", ceph(), 252, "packet-ceph.c", 0, 0, "seeds/_ceph"
  print "more", "dsi.afp", "frame", filing(), 252, "packet-afp.c packet-dsi.c", 0, 0, ""
  print "more", "tcap.ain", "frame", intelligent(ain), 252, "packet-ain.c", 0, 0, "seeds/_ain"
  print "more", "pipe.wsp", "frame", pipe("MsFteWds"), 252, "packet-mswsp.c", 0, 0, ""
  print "more", "json.3gpp", "name", "json", 0, "json.3gpp packet-json_3gpp.c", 0, 0, "seeds/_json"
  print "more", "json.features", "name", "http", 0, "json.3gpp packet-json_3gpp.c", 0, 0, "seeds/_path"
  print "more", "iso8583.fields", "name", "iso8583", 0, "packet-iso8583.c", 0, 0, "seeds/_iso8583"
  # Kinds of frames that have no number in pcap files
  for (v in encap) if (!(v in linked)) print "gen", unique("gen", "encap." encap[v]), "table", "wtap_encap", v, own(encap[v], encap[v]) " " encap[v], 0, 0, seeds(encap[v])
  print "more", "infiniband.mad", "frame", subnet(), 1, "packet-infiniband.c", 0, 0, ""
  print "more", "opa.mad.port1", "name", "opa.mad", 0, "packet-opa-mad.c", 1, 3, ""
  print "more", "mle.mesh", "frame", mesh(), 230, "packet-mle.c", 0, 0, ""
  print "more", "terminal.tn3270", "frame", terminal("IBM-3278-2"), 252, "packet-tn3270.c packet-telnet.c", 0, 0, ""
  print "more", "terminal.tn5250", "frame", terminal("IBM-3179-2"), 252, "packet-tn5250.c packet-telnet.c", 0, 0, ""
  print "more", "telephone.ua3g", "frame", telephone(), 252, "packet-ua3g.c packet-ua.c", 0, 0, ""
  print "more", "telephone.noe", "frame", telephone(), 252, "packet-noe.c packet-ua.c", 0, 0, ""
  for (f in calls) { h = f; sub(/^packet-/, "", h); sub(/[.]c$/, "", h); print "more", "corba." h, "frame", corba(calls[f]), 252, f " packet-giop.c", 0, 0, "seeds/_giop." h }
  for (i = 1; i <= ns; i++) print "more", "modem." substr(services[i], 1, 8), "frame", modem(services[i]), 252, "packet-mbim.c", 0, 0, "seeds/_mbim"
  if (netware_ != "") print "more", "netware.answers", "frame", netware(netware_), 252, "packet-ncp.c packet-ncp2222.c ncp", 0, 0, "seeds/_ncp"
  print "more", "billing", "frame", billing(), 252, "packet-gprscdr.c", 0, 0, "seeds/_cdr"
  split("nasdaq_itch bist_itch", t, " ")
  for (i = 1; i in t; i++) print "more", "moldudp." t[i], "frame -d moldudp64.payload," t[i], moldudp(), 252, own(t[i], t[i]), 0, 0, seeds(t[i])
  # Those that belong to no port by default
  split("icep hsfz iperf2 linxtcp lsc navitrol optommp osc pdu_transport riemann rk512 sick_cola.ascii sick_cola.binary asphodel dlt", t, " ")
  for (i = 1; i in t; i++) print "more", "tcp." t[i], "tcp -d tcp.port==40100," t[i], "-", 40100, own(t[i], t[i]) " " t[i], 40100, 2, seeds(t[i])
  split("bt-tracker gelf vlp16_data vlp16_position pdu_transport", t, " ")
  for (i = 1; i in t; i++) print "more", "udp." t[i], "udp -d udp.port==40100," t[i], "-", 40100, own(t[i], t[i]) " " t[i], 40100, 3, seeds(t[i])
  split("mscml smil reginfo list presence rss itunes watcherinfo xcap-caps xcap-error poc-settings dc", t, " ")
  for (i = 1; i in t; i++) print "more", "xml." t[i], "name", "xml", 0, t[i] " packet-xml.c", 0, 0, "seeds/_xml." t[i]
  # Radio networks' service models, with their object identifiers
  o = "1.3.6.1.4.1.53148.1."; split("kpm3 KPM 2 3.2.2 packet-e2ap.c kpm2 KPM 2 2.2.2 packet-kpm-v2.c rc RC 5 1.2.3 packet-rc-v3.c ni NI 1 1.2.1 packet-e2ap.c llc LLC 3 1.2.5 packet-llc-v1.c", t, " ")
  for (i = 1; i < 25; i += 5) print "more", "e2." t[i], "frame", service("ORAN-E2SM-" t[i + 1], t[i + 2], o t[i + 3]), 252, t[i + 4] " packet-e2ap.c", 0, 0, ""
  # Those that need no more than a right header
  split("s5066sis packet-s5066sis.c pvfs packet-pvfs2.c uftp packet-uftp.c otp packet-otp.c ndmp packet-ndmp.c rdm packet-rdm.c zbncp packet-zbncp.c tibia packet-tibia.c pn_sxp packet-pn-sxp.c roon_disco packet-roon_discovery.c lsdp packet-lsdp.c papi packet-aruba-papi.c fcip packet-fcip.c ifcp packet-ifcp.c", t, " ")
  for (i = 1; i in t; i += 2) print "more", "framed." t[i], "frame", framed(t[i]), 252, own(t[i], t[i]) " " t[i + 1], 0, 0, "seeds/" t[i]
  print "more", "framed.rdm_etc", "frame", framed("rdm"), 252, "packet-rdm-etc.c", 0, 0, "seeds/_rdm_etc"
  print "more", "framed.xcp", "frame -o uat:XCP_Mapping_UDP_TCP:\"IPv4\",\"10.0.0.1\",\"UDP\",\"5555\",\"1\"", framed("xcp"), 1, "packet-xcp.c", 0, 0, ""
  print "more", "lnet.lustre", "frame", lustre(), 252, "packet-lustre.c packet-lnet.c", 0, 0, ""
  print "more", "kafka.answers", "frame", kafka("0:0:13 1:0:18 2:0:9 3:0:13 4:0:7 5:0:4 6:0:8 7:0:3 8:0:9 9:0:9 10:0:5 11:0:9 12:0:4 13:0:5 14:0:5 15:0:6 16:0:3 17:0:1 18:0:5 19:0:7 20:0:6 21:0:1 22:0:5 23:0:3 24:0:2 25:0:2 26:0:2 27:0:0 28:0:5 29:0:2 30:0:2 31:0:2 32:0:4 33:0:1 34:0:1 35:0:1 36:0:2 37:0:3 38:0:2 39:0:2 40:0:2 41:0:2 42:0:2 43:0:2 44:0:1 45:0:0 46:0:0 47:0:0 48:0:1 49:0:1 53:0:1 56:0:3 60:0:1 63:0:2 67:0:0 68:0:1"), 252, "packet-kafka.c", 0, 0, "seeds/kafka"
  print "more", "l2cap.discovery", "frame", discovery(), 201, "packet-btsdp.c", 0, 0, "seeds/_sdp"
  print "more", "x2.records", "frame", intercepted(), 252, "packet-lix2.c", 0, 0, "seeds/_xiri"
  split("dap 2.5.9.1 packet-dap.c dsp 2.5.9.2 packet-dsp.c disp 2.5.9.3 packet-disp.c dop 2.5.9.4 packet-dop.c p7 2.6.0.2.9 packet-p7.c p3 2.6.0.2.1 packet-p1.c p3-mase 2.6.0.2.6 packet-p1.c", t, " ")
  for (i = 1; i in t; i += 3) print "more", "ros." t[i], "frame", operations(t[i + 1], 0), 252, t[i + 2] " packet-p1.c packet-x509af.c packet-x509if.c", 0, 0, "seeds/_ber"
  split("p1 2.6.0.2.7 packet-p1.c disp 2.5.9.5 packet-disp.c", t, " ")
  for (i = 1; i in t; i += 3) print "more", "rtse." t[i], "frame -o rtse.reassemble:FALSE", operations(t[i + 1], 1), 252, t[i + 2] " packet-p1.c packet-x509af.c packet-x509if.c packet-rtse.c", 0, 0, "seeds/_ber"
  # Bluetooth's headsets, with the role of each side told; what OBEX's parameters mean in each profile; remote control
  print "more", "headset.hfp", "name -o bthfp.hfp.hfp_role:ag", "bthfp", 0, "packet-bthfp.c", 0, 0, "seeds/_at.bthfp"
  print "more", "headset.hsp", "name -o bthsp.hsp.hsp_role:ag", "bthsp", 0, "packet-bthsp.c", 0, 0, "seeds/_at.bthsp"
  split("bpp bip avrcp ctn gpp map pbap", t, " ")
  for (i = 1; i in t; i++) print "more", "exchange." t[i], "frame -d obex.profile==0,obex.profile.bt." t[i], exchange(), 252, "packet-obex.c", 0, 0, ""
  print "more", "l2cap.remote", "frame", remote(), 201, "packet-btavrcp.c", 0, 0, ""
  # Behind options that are off by default
  print "more", "ipmi.commands", "name -o ipmi.dissect_bus_commands:TRUE", "kcs", 0, "packet-ipmi.c ipmi", 0, 0, "seeds/_ipmi"
  print "more", "radius.lengths", "name -o radius.show_length:TRUE", "radius", 0, "radius", 1812, 3, "seeds/_radius seeds/radius"
  rare()
  print "more", "bthci_cmd", "frame", ";0000000001", 201, "packet-bthci_cmd.c", 0, 0, ""
  print "more", "bthci_evt", "frame", ";0000000104", 201, "packet-bthci_evt.c", 0, 0, ""
  split("7000 130 60 7001 204 14 7002 500 24 7003 501 40 7004 1 24 7005 100 40 7007 80 40 7021 100 24", t, " ")
  for (i = 1; i < 24; i += 3) print "more", "afs." t[i], "frame", afs(t[i], t[i + 1], t[i + 2]), 252, "packet-afs.c", 0, 0, "seeds/_afs"
  n = split("BIG-REQUESTS Composite DAMAGE DOUBLE-BUFFER DPMS DRI2 DRI3 Generic_Event_Extension GLX Present RANDR RECORD RENDER X-Resource MIT-SCREEN-SAVER SHAPE MIT-SHM SYNC XC-MISC XEVIE XFree86-DRI XFree86-VidModeExtension XFIXES XINERAMA XInputExtension XKEYBOARD XpExtension SELinux XTEST XVideo XVideo-MotionCompensation", x, " ")
  for (i = 1; i <= n; i++) { s = x[i]; gsub(/_/, " ", s); print "more", unique("more", "x11." x[i]), "frame", x11(s), 252, "packet-x11.c", 0, 0, "" }
}
function usb_(id, class, asked, options, files, seeds_) { print "more", unique("more", "usb." id), "frame" options, usb(class, asked), 189, files, 0, 0, seeds_ }
