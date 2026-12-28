#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Makes corpus/cases/list.tsv, the list that cases.sh works on, and the files that the cases need.
# The captures come from captures.tsv, so refs.sh comes first.
#
#   sh tests/port/make-cases.sh          everything
#   sh tests/port/make-cases.sh stat     only the statistics; the other cases stay as they are
#   sh tests/port/make-cases.sh rest     all but the statistics, which stay as they are: after new captures
#
# Then: sh tests/port/cases.sh save
set -u
here=$(cd "$(dirname "$0")" && pwd)
. "$here/lib.sh"
TSHARK=${TSHARK:-tshark}
export TSHARK
cd "$CORPUS" && mkdir -p cases/config cases/files || exit 1
work=$(mktemp -d) || exit 1
trap 'rm -rf "$work"' EXIT
fresh_config "$work"
tests=$VT_REF/src/test
tab=$(printf '\t')

# case_ GROUP TOOL SETTINGS ARGUMENTS...: writes a case. Its name is the group and a number made from
# the arguments, so that it stays the same when others come and go.
case_() {
  c_group=$1 c_tool=$2 c_config=$3
  shift 3
  c_args=
  for c_a; do c_args="$c_args$tab${c_a:-"{empty}"}"; done
  printf '%s\t%s\t%s%s\n' "$c_group" "$c_tool" "$c_config" "$c_args"
}

if [ "${1:-}" != stat ]; then
# Settings: none, the keys of Wireshark's test suite, its display filter macros
rm -rf cases/config cases/files
mkdir -p cases/config/none cases/config/keys cases/config/user_tk cases/config/macros cases/files/txt
cp -R "$tests/keys" cases/files/keys
for f in 80211_keys dtlsdecrypttablefile esp_sa ssl_keys c1222_decryption_table ikev1_decryption_table ikev2_decryption_table; do
  sed 's|TEST_KEYS_DIR|keys/|g' "$tests/config/$f.tmpl" > "cases/config/keys/$f"
done
sed 's|TEST_KEYS_DIR|keys/|g' "$tests/config/80211_keys.user_tk_tmpl" > cases/config/user_tk/80211_keys
cp "$(find "$tests" -name test_dmacros | head -n 1)" cases/config/macros/dmacros
cp "$tests"/captures/*.txt "$tests"/captures/sipmsg.log cases/files/txt/

# ---- The captures: for each of these protocols the one that has the most other protocols too. Once chosen they
# stay, or new captures would change half of the cases: remove cases/captures.txt and cases/pool.txt to choose again.
[ -s cases/pool.txt ] ||
  awk -F'\t' '$1 !~ /^(gen|heur|link|table|real|automated|suricata)\// && $2 >= 4 && $2 <= 1500 && $3 < 1500000 { print $1 }' captures.tsv > cases/pool.txt
awk -F'\t' 'NR == FNR { w[$1] = 1; next } $1 in w' cases/pool.txt captures.tsv > "$work/small"
[ -s cases/captures.txt ] || {
for p in dns http tls tcp ipv6 icmpv6 arp dhcp smb smb2 dcerpc sip rtp sctp wlan usb bthci_acl gtp radius snmp kerberos ldap ftp smtp \
  quic http2 websocket bgp ospf mpls gre l2tp nfs stp lldp cdp dnp3 modbus s7comm bacapp zbee_nwk fr ppp ipx mctp netlink dccp mp2t can tftp imf; do
  awk -F'\t' -v p=$p 'index(" " $4 " ", " " p " ") { n = split($4, w, " "); if (n > most) { most = n; who = $1 } } END { if (who) print who }' "$work/small"
done | awk '!s[$0]++' > cases/captures.txt
}
echo "$(($(wc -l < cases/captures.txt))) captures for the cases"

{
# ---- Statistics: chosen from many captures, see below
cat "$work/none" 2> /dev/null

# ---- Reports
for r in column-formats decodes dissector-tables dissectors elastic-mapping enterprises fieldcount fields ftypes heuristic-decodes manuf \
  protocols services values currentprefs defaultprefs help "fields,ip" "fields,tcp" "fields,nosuch" nosuch; do case_ report tshark none -G "$r"; done
case_ report tshark none -h
case_ report tshark none -z help
case_ report tshark none -d help
case_ report tshark none -d "udp.port==1,nosuch"
case_ report tshark none -d "tcp.port==1,"
case_ report tshark none -F ""
case_ report tshark none -T ""
case_ report tshark none --export-objects help
case_ report tshark none -L -r cap/test/dhcp.pcap
for t in capinfos captype editcap mergecap reordercap text2pcap dftest; do case_ report $t none -h; done
case_ report editcap none -F ""
case_ report editcap none -T ""
case_ report editcap none --inject-secrets help
case_ report mergecap none -I ""
case_ report text2pcap none -E ""
case_ report text2pcap none -F ""

# ---- Mistakes and their messages
case_ mistake tshark none -n -r cap/nosuch.pcap
case_ mistake tshark none -n -r cap
case_ mistake tshark none -n -r keys/key.p12
case_ mistake tshark none -n -r cap/test/dhcp.pcap -T nosuch
case_ mistake tshark none -n -r cap/test/dhcp.pcap -T fields
case_ mistake tshark none -n -r cap/test/dhcp.pcap -T fields -e nosuch.field
case_ mistake tshark none -n -r cap/test/dhcp.pcap -T fields -e ip.src -E nosuch=1
case_ mistake tshark none -n -r cap/test/dhcp.pcap -o nosuch.pref:1
case_ mistake tshark none -n -r cap/test/dhcp.pcap -o tcp.desegment_tcp_streams:maybe
case_ mistake tshark none -n -r cap/test/dhcp.pcap -z nosuch
case_ mistake tshark none -n -r cap/test/dhcp.pcap -z io,stat
case_ mistake tshark none -n -r cap/test/dhcp.pcap -z follow,tcp
case_ mistake tshark none -n -r cap/test/dhcp.pcap -z follow,tcp,nosuch,0
case_ mistake tshark none -n -r cap/test/dhcp.pcap -z conv,ip,nosuch.field
case_ mistake tshark none -n -r cap/test/dhcp.pcap -t nosuch
case_ mistake tshark none -n -r cap/test/dhcp.pcap -c -1
case_ mistake tshark none -n -r cap/test/dhcp.pcap -c abc
case_ mistake tshark none -n -r cap/test/dhcp.pcap -R ip
case_ mistake tshark none -n -r cap/test/dhcp.pcap -Q -Y "ip and"
case_ mistake tshark none -n -r cap/test/dhcp.pcap --nosuch
case_ mistake tshark none -n -r cap/test/dhcp.pcap -w out.pcap -F nosuch
case_ mistake tshark none -n -r cap/test/dhcp.pcap extra words
case_ mistake tshark none -n -r cap/test/dhcp.pcap -Y ip extra
case_ mistake tshark none -n -r cap/test/dhcp.pcap -N x
case_ mistake tshark none -n -r cap/test/dhcp.pcap --disable-protocol nosuch
case_ mistake tshark none -n -r cap/test/dhcp.pcap --export-objects nosuch,out
case_ mistake tshark none -n -r cap/test/dhcp.pcap -K keys/nosuch
# ---- Files of other kinds, read as what they are: captures too, with their blocks and records as fields
for f in more/rtpdump.rtpdump more/itunes.xml test/dhcp.pcap test/dhcp.pcapng test/comments.pcapng test/dns-mdns.pcap more/hci_mon.btsnoop more/bblog.pcapng; do
  [ -f "cap/$f" ] || continue
  case_ mime tshark none -n -X "read_format:MIME Files Format" -r "cap/$f" -V
  case_ mime tshark none -n -X "read_format:MIME Files Format" -r "cap/$f" -T json
done
case_ mistake capinfos none cap/nosuch.pcap
case_ mistake capinfos none cap/nosuch.pcap cap/test/dhcp.pcap
case_ mistake capinfos none -C cap/nosuch.pcap cap/test/dhcp.pcap
case_ mistake capinfos none txt/text2pcap_hash_eol.txt
case_ mistake captype none cap/nosuch.pcap txt/text2pcap_hash_eol.txt
case_ mistake editcap none cap/nosuch.pcap out.pcap
case_ mistake editcap none cap/test/dhcp.pcap
case_ mistake editcap none -F nosuch cap/test/dhcp.pcap out.pcap
case_ mistake editcap none cap/test/dhcp.pcap out.pcap x-y
case_ mistake mergecap none cap/test/dhcp.pcap
case_ mistake mergecap none -w out.pcap cap/nosuch.pcap
case_ mistake reordercap none cap/nosuch.pcap out.pcap
case_ mistake text2pcap none txt/nosuch.txt out.pcap

# ---- For each of the captures: the forms of output, and the tools
while IFS= read -r c; do
  f=cap/$c
  case_ form tshark none -n -r $f -T fields -e frame.number -e frame.time_epoch -e frame.len -e _ws.col.protocol -e _ws.col.info -e ip.src -e ipv6.src -e tcp.srcport -e udp.srcport
  case_ form tshark none -n -r $f -T fields -E header=y -E separator=, -E quote=d -E occurrence=f -e frame.number -e eth.addr -e ip.addr -e tcp.flags -e frame.protocols
  case_ form tshark none -n -r $f -T fields -E header=y -E separator=/s -E quote=s -E occurrence=l -E aggregator=/s -E bom=y -e ip.addr -e eth.type -e ip.ttl -e tcp.flags.str
  case_ form tshark none -n -r $f -T ek -c 100
  case_ form tshark none -n -r $f -T jsonraw -c 100
  case_ form tshark none -n -r $f -T json --no-duplicate-keys -c 100
  case_ form tshark none -n -r $f -T json -x -c 60
  case_ form tshark none -n -r $f -T psml
  case_ form tshark none -n -r $f -T tabs
  case_ form tshark none -n -r $f -T text -P -V -c 60
  case_ form tshark none -n -r $f -T pdml -c 100
  case_ form tshark none -n -r $f -x -c 100
  case_ form tshark none -n -r $f -O ip,tcp,udp
  case_ form tshark none -n -r $f -T json -j "ip tcp frame" -c 100
  case_ form tshark none -n -r $f -T ek -J "ip udp" -c 100
  case_ form tshark none -r $f -N mt
  case_ form tshark none -r $f -N d
  case_ form tshark none -n -r $f -q
  case_ write tshark none -n -r $f -w out.pcap -F pcap
  case_ write tshark none -n -r $f -w out.pcapng -Y "frame.number % 2 == 1"
  case_ write tshark none -n -r $f -2 -R "frame.len > 80" -w out.pcapng -F pcapng
  case_ capinfos capinfos none $f
  case_ capinfos capinfos none -M $f
  case_ capinfos capinfos none -T -m -Q $f
  case_ editcap editcap none -F pcap -r $f out.pcap 1-10 15 20-30
  case_ editcap editcap none -F pcap -s 60 -t 3600.5 $f out.pcap
done < cases/captures.txt

# ---- Forms that one capture of a kind is enough for
for c in test/dhcp.pcap test/http.pcap test/dns+icmp.pcapng.gz; do
  f=cap/$c
  for t in a ad adoy d dd e r u ud udoy rs a.3 r.9 e.0 ad.6 rs.2; do case_ time tshark none -n -r $f -t $t; done
  case_ time tshark none -n -r $f -t d -u hms
  case_ time tshark none -n -r $f -u hms -t r
  for t in a:utf8 ascii delimit noascii all frames all,noascii frames,delimit; do case_ form tshark none -n -r $f -x --hexdump $t; done
  case_ form tshark none -n -r $f -o 'gui.column.format:"No.","%m","Time","%t","Src","%us","Dst","%ud","Len","%L","Bytes","%B","Port","%uS","Info","%i"'
  case_ form tshark none -n -r $f -o 'gui.column.format:"A","%Cus:ip.ttl:0:R","B","%Cus:frame.len","C","%Yt","D","%q","E","%F"'
  case_ form tshark none -n -r $f --color
  case_ form tshark none -n -r $f -S "=====" -V -c 3
  case_ form tshark none -n -r $f -l -P -w out.pcapng
  case_ form tshark none -n -r $f -c 2 -V -x
  case_ form tshark none -n -r $f --disable-protocol udp
  case_ form tshark none -n -r $f --only-protocols eth,ip
  case_ form tshark none -n -r $f --disable-all-protocols --enable-protocol eth
  case_ form tshark none -n -r $f --disable-heuristic dhcp_udp
  case_ form tshark none -n -r $f -M 2 -V
  case_ form tshark none -n -r $f -T fields -e _ws.col.Info -e _ws.col.No. -e "@frame.len"
  case_ form tshark none -n -r $f -T fields -e "frame.len * 2" -e "ip.src ~ 1" -e "len(udp.payload)"
done

# ---- Following streams, and objects
while IFS="$tab" read -r c packets bytes protocols; do
  for p in tcp udp tls dtls http http2 quic websocket dccp sip; do
    case " $protocols " in *" $p "*) ;; *) continue ;; esac
    for m in ascii hex raw yaml utf-8 ebcdic carray; do
      case $p in http2) s=0,1 ;; quic) s=0,0 ;; *) s=0 ;; esac
      case_ follow tshark keys -n -q -r "cap/$c" -z "follow,$p,$m,$s"
    done
    case_ follow tshark none -n -q -r "cap/$c" -z "follow,$p,ascii,1" -z "follow,$p,hex,2,1-3"
  done
done < "$work/small" | awk -F'\t' '{ k = $9; sub(/,[0-9].*$/, "", k); if (++n[k] <= 6) print }'
while IFS="$tab" read -r c packets bytes protocols; do
  for p in http smb tftp imf dicom ftp-data x509af; do
    w=$p; [ $p != x509af ] || w=tls; [ $p != smb ] || case " $protocols " in *" smb2 "*) w=smb2 ;; esac
    case " $protocols " in *" $w "*) case_ objects tshark none -n -q -r "cap/$c" --export-objects "$p,out" ;; esac
  done
done < "$work/small" | awk -F'\t' '{ k = $9; if (++n[k] <= 12) print }'

# ---- Decode as, read filters, preferences
case_ decode tshark none -n -r cap/test/dhcp.pcap -d udp.port==67,dns -V
case_ decode tshark none -n -r cap/test/dhcp.pcap -d udp.port==67:2,data
case_ decode tshark none -n -r cap/test/dhcp.pcap -d udp.port==60-70,rtp
case_ decode tshark none -n -r cap/test/http.pcap -d tcp.port==80,echo
case_ decode tshark none -n -r cap/test/http.pcap -d tcp.port==80,tls -V
case_ decode tshark none -n -r cap/test/http.pcap -d ip.proto==6,udp
case_ decode tshark none -n -r cap/test/http.pcap -d ethertype==0x0800,ipv6
case_ decode tshark none -n -r cap/test/dns+icmp.pcapng.gz -d udp.port==53,sip -T fields -e _ws.col.protocol
for p in tcp.desegment_tcp_streams:FALSE tcp.relative_sequence_numbers:FALSE tcp.check_checksum:TRUE ip.check_checksum:TRUE udp.check_checksum:TRUE \
  tcp.analyze_sequence_numbers:FALSE tcp.calculate_timestamps:FALSE ip.defragment:FALSE ip.summary_in_tree:FALSE frame.show_file_off:TRUE \
  frame.generate_md5_hash:TRUE frame.generate_bits_field:FALSE eth.check_fcs:TRUE eth.assume_fcs:Always tls.desegment_ssl_records:FALSE http.decompress_body:FALSE \
  dns.desegment_dns_messages:FALSE tcp.summary_in_tree:FALSE tcp.no_subdissector_on_error:FALSE tcp.try_heuristic_first:TRUE udp.try_heuristic_first:TRUE \
  http.desegment_headers:FALSE http.tcp.port:8080 frame.force_docsis_encap:TRUE http.dechunk_body:FALSE ip.tso_support:FALSE; do
  for c in test/http.pcap test/dns+icmp.pcapng.gz $(sed -n '3p;9p;20p' cases/captures.txt); do case_ pref tshark none -n -r "cap/$c" -o "$p" -V -c 40; done
done
while IFS= read -r c; do
  case_ readfilter tshark none -n -r "cap/$c" -2 -R "tcp or dns"
  case_ readfilter tshark none -n -r "cap/$c" -2 -R "frame.len >= 100" -Y "ip.ttl > 60 or ipv6.hlim > 60"
  case_ readfilter tshark none -n -r "cap/$c" -Y "frame.number in {2, 4..9}" -V
done < cases/captures.txt

# ---- The display filters of the first version, on several captures
while IFS= read -r filter; do
  [ -n "$filter" ] || continue
  for c in $(sed -n '1p;5p;8p;12p;17p' cases/captures.txt); do case_ filter2 tshark none -n -r "cap/$c" -Y "$filter" -T fields -e frame.number; done
done < "$here/../filters.txt"

# ---- editcap, mergecap, reordercap, captype, text2pcap
d=cap/test/dhcp.pcap h=cap/test/http.pcap g=cap/test/dns+icmp.pcapng.gz
case_ editcap editcap none $d out.pcapng
case_ editcap editcap none -V $d out.pcapng
for o in "-d" "-D 10" "-D 0" "-w 1" "-d --novlan" "-I 26 -d" "-S 0" "-S -0.5" "-S 0.001" "-t -100000000" "-C 14" "-C -20" "-C 12:4 -L" "-C 4 -C -4" "-C -10:-4" \
  "-s 40 -L" "-E 0.05 --seed 1" "-E 0.5 -o 34 --seed 77" "-A 2004-12-05T19:16:24" "-B 2004-12-05T19:16:25" "-A 1102274184.5" "-T user0" "-T ieee-802-11" "-T rawip" \
  "-R 2:2020-01-01T00:00:00.5" "--set-unused" "--skip-radiotap-header -d"; do
  # shellcheck disable=SC2086
  for f in $d $h $g; do case_ editcap editcap none -V $o -F pcap $f out.pcap; done
done
case_ editcap editcap none -a "1:a comment" -a "3:another" $d out.pcapng
case_ editcap editcap none --capture-comment "about the file" $d out.pcapng
case_ editcap editcap none --discard-packet-comments $g out.pcapng
case_ editcap editcap none --discard-all-secrets cap/test/tls12-dsb.pcapng out.pcapng
case_ editcap editcap none --extract-secrets cap/test/tls12-dsb.pcapng out.keys
case_ editcap editcap none --inject-secrets tls,keys/tls12-dsb-1.keys $h out.pcapng
case_ editcap editcap none -c 2 $d out.pcap
case_ editcap editcap none -i 1 $h out.pcap
case_ editcap editcap none -F pcap --compress gzip $d out.pcap.gz
for t in $(editcap -F "" 2>&1 | awk '/^ +[a-z0-9_-]+ - /{ print $1 }'); do for f in $d $h; do case_ editcap editcap none -F "$t" $f "out.$t"; done; done
for o in "" "-a" "-s 50" "-I none" "-I all" "-I any" "--no-merging-comment" "-V"; do
  # shellcheck disable=SC2086
  case_ mergecap mergecap none $o -w out.pcapng $d $h
  # shellcheck disable=SC2086
  case_ mergecap mergecap none $o -w out.pcapng $g $h $g
done
case_ mergecap mergecap none -F pcap -w out.pcap $d $h
case_ mergecap mergecap none -a -F pcap -w out.pcap $h $d $h
case_ reordercap reordercap none $d out.pcapng
case_ reordercap reordercap none -n $h out.pcapng
sed -n '1,30p' cases/captures.txt | while IFS= read -r c; do case_ reordercap reordercap none "cap/$c" out.pcapng; done
case_ captype captype none $d $h $g
cut -f1 captures.tsv | awk '/^(test|wiki)\//' | sed 's/^/cap\//' | while IFS= read -r f; do case_ captype captype none "$f"; case_ capinfos capinfos none -A "$f"; done
for o in "" "-q" "-e 0x800" "-i 17" "-i 6 -4 10.0.0.1,10.0.0.2" "-u 1000,69" "-T 50,60" "-s 30,40,34" "-S 30,40,34" "-P dns" "-u 5000,53 -6 fe80::1,fe80::2" "-l 101" "-E user0" "-m 32" "-N name"; do
  for t in a.txt b.txt; do
    # shellcheck disable=SC2086
    case_ text2pcap text2pcap none $o -t %s.%f -F pcap "txt/$t" out.pcap
  done
done
case_ text2pcap text2pcap none -a -t %s.%f -F pcap txt/c.txt out.pcap
case_ text2pcap text2pcap none -o dec -t %s.%f -F pcap txt/d.txt out.pcap
case_ text2pcap text2pcap none -o oct -t %s.%f -F pcap txt/o.txt out.pcap
case_ text2pcap text2pcap none -o none -t %s.%f -F pcap txt/n.txt out.pcap
case_ text2pcap text2pcap none -t "%Y-%m-%d %H:%M:%S.%f" -D -F pcapng txt/t.txt out.pcapng
case_ text2pcap text2pcap none -t ISO -F pcap txt/i.txt out.pcap
case_ text2pcap text2pcap none -r '^(?<dir>[<>])\s(?<time>\d+)\s(?<data>[0-9a-fA-F]+)$' -t %s -F pcap txt/r.txt out.pcap
} > "$work/cases"

# Texts for text2pcap. All have times, because it takes the time of day when there are none.
awk 'BEGIN { for (p = 1; p <= 4; p++) { printf "17672%05d.%06d\n", p, p * 1000; for (i = 0; i < 40 * p; i += 16) { printf "%06x ", i; for (j = i; j < i + 16 && j < 40 * p; j++) printf " %02x", (j * p) % 256; printf "\n" } printf "\n" } }' > cases/files/txt/a.txt
awk 'BEGIN { for (p = 1; p <= 3; p++) { printf "# a comment\n1767225600.%06d some words\n", p; for (i = 0; i < 60; i += 8) { printf "%04x", i; for (j = i; j < i + 8; j++) printf " %02X", (j * 7 + p) % 256; printf "   ........\n" } } }' > cases/files/txt/b.txt
awk 'BEGIN { print "1767225601.5"; s = "GET / HTTP/1.1 ab cd ef 01"; for (i = 0; i < 26; i += 16) { printf "%04x ", i; for (j = i; j < i + 16 && j < 26; j++) printf " %02x", 97 + j % 26; for (; j < i + 16; j++) printf "   "; printf "  "; for (j = i; j < i + 16 && j < 26; j++) printf "%c", 97 + j % 26; printf "\n" } }' > cases/files/txt/c.txt
awk 'BEGIN { print "1767225601.5"; for (i = 0; i < 48; i += 16) { printf "%06d ", i; for (j = i; j < i + 16; j++) printf " %02x", j; printf "\n" } }' > cases/files/txt/d.txt
awk 'BEGIN { print "1767225601.5"; for (i = 0; i < 48; i += 16) { printf "%06o ", i; for (j = i; j < i + 16; j++) printf " %02x", j; printf "\n" } }' > cases/files/txt/o.txt
printf '1767225601.5\n00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 08 00 45\n' > cases/files/txt/n.txt
printf 'I 2026-01-01 10:20:30.5\n0000 00 01 02 03\nO 2026-01-01 10:20:31.25\n0000 04 05 06 07 08\n' > cases/files/txt/t.txt
printf '2026-01-01T10:20:30.123456Z\n0000 00 01 02 03\n2026-01-01T10:20:31+02:00\n0000 04 05 06 07 08\n' > cases/files/txt/i.txt
printf '> 1767225601 a130368b000000080060\n< 1767225602 a2010800000000000000000800000000\n' > cases/files/txt/r.txt

fi

# ---- Statistics. Each is tried on the captures that have its protocol, and on some others; those where
# it has the most to say are kept.
awk -F'\t' '$1 !~ /^(automated|suricata)\// && $2 >= 2 && $2 <= 3000 && $3 < 4000000' captures.tsv > "$work/fit"
if [ "${1:-}" != rest ]; then
"$TSHARK" -z help 2>&1 | sed -n 's/^ \{5\}//p' | while IFS= read -r z; do
  first=${z%%,*}
  q=-q
  set -- "$z"
  hints=$first
  case $z in
    conv,* | endpoints,*) hints=${z#*,}; [ "$hints" != bluetooth ] || hints="bluetooth bthci_acl btl2cap"
      [ "$z" != conv,tcp ] || set -- "$z" "conv,tcp,ip.ttl > 60"; [ "$hints" != opensafety ] || hints="opensafety opensafety_udp"; [ "$hints" != wlan ] || hints="wlan radiotap" ;;
    flow,*) hints=${z#*,}; set -- "$z,standard" "$z,network"; [ "$hints" != any ] || hints=ip ;;
    follow,*) continue ;;
    io,stat) hints="ip tcp"; set -- io,stat,0 io,stat,1 io,stat,0.1,tcp,udp "io,stat,1,ip.ttl > 60,SUM(frame.len)frame.len,MIN(frame.len)frame.len,MAX(frame.len)frame.len,AVG(frame.len)frame.len,COUNT(frame)frame" "io,stat,10,LOAD(tcp.time_delta)tcp.time_delta" ;;
    io,phs) hints="ip tcp"; set -- "$z" "$z,tcp" ;;
    dcerpc,srt) set -- dcerpc,srt,12345778-1234-abcd-ef00-0123456789ac,1.0 dcerpc,srt,4b324fc8-1670-01d3-1278-5a47bf6ee188,3.0 dcerpc,srt,e1af8308-5d1f-11c9-91a4-08002b14a0fa,3.0 dcerpc,srt,12345778-1234-abcd-ef00-0123456789ab,0.0 ;;
    rpc,srt) set -- rpc,srt,100003,3 rpc,srt,100003,4 rpc,srt,100005,3 rpc,srt,100000,2; hints="rpc nfs" ;;
    scsi,srt) set -- scsi,srt,0 scsi,srt,1; hints="scsi scsi_sbc iscsi" ;;
    ncp,srt) hints="ncp" ;;
    proto,colinfo) hints="ip tcp"; q=; set -- proto,colinfo,ip.ttl,ip.ttl "proto,colinfo,tcp.port==80,tcp.len" ;;
    diameter,avp) set -- diameter,avp diameter,avp,257 "diameter,avp,*,Session-Id,Origin-Host,Result-Code" ;;
    expert) hints="tcp ip tls sip"; set -- expert expert,error expert,warn expert,note expert,chat "expert,note,tcp" ;;
    hosts) hints="dns mdns"; set -- hosts hosts,ipv4 hosts,ipv6 ;;
    credentials) hints="ftp http imap pop smtp" ;;
    ansi_a,*) hints="ansi_a_bsmap ansi_a_dtap" ;;
    bacapp*) hints=bacapp ;;
    calcapp*) hints=calcappprotocol ;;
    dests* | ip_* | plen* | ptype*) hints="ip ipv6" ;;
    ipv6_*) hints=ipv6 ;;
    dns_qr*) hints=dns ;;
    f5_*) hints="f5ethtrailer" ;;
    gsm_a | gsm_a,bssmap) hints="gsm_a.bssmap" ;;
    gsm_a,*) hints="gsm_a.dtap" ;;
    gsm_map*) hints="gsm_map" ;;
    h225_ras*) hints=h225 ;;
    http*) hints=http ;;
    ilnp_*) hints="ilnp ipv6.ilnp ilnpv6" ;;
    imsi) hints="e212 gtp gtpv2 nas-eps gsm_a.dtap sgsap" ;;
    isup_msg*) hints=isup ;;
    lbmr*) hints=lbmr ;;
    mac-3gpp*) hints="mac-lte mac-nr" ;;
    rlc-3gpp*) hints="rlc-lte rlc-nr" ;;
    nfsv4*) hints=nfs ;;
    npm*) hints=npm ;;
    oran*) hints=oran_fh_cus ;;
    smpp*) hints=smpp ;;
    someipsd*) hints=someipsd ;;
    smb2*) hints=smb2 ;;
    dhcp*) hints=dhcp ;;
  esac
  awk -F'\t' -v h="$hints" 'BEGIN { n = split(h, w, " ") } { for (i = 1; i <= n; i++) if (index(" " $4 " ", " " w[i] " ") || $1 == "gen/" w[i] ".pcap") { print; break } }' "$work/fit" |
    sort -t"$tab" -k2,2rn | head -n 40 | cut -f1 > "$work/try"
  awk 'NR % 7 == 1' cases/captures.txt >> "$work/try"
  for a; do awk '!s[$0]++' "$work/try" | while IFS= read -r c; do printf '%s\t%s\t%s\n' "$a" "$c" "$q"; done; done
done > "$work/tries"
echo "$(($(wc -l < "$work/tries"))) statistics to try"
parallel "${JOBS:-6}" 40 "$work/tries" nice sh -c '
  for line; do
    IFS="	" read -r z c q <<END
$line
END
    o=$(ulimit -t 20; "$TSHARK" -n $q -r "cap/$c" -z "$z" 2>&1 < /dev/null | cksum)
    printf "%s\t%s\t%s\t%s\t%s\n" "$z" "$c" "${o#* }" "${o%% *}" "$q"
  done' sh > "$work/tried"
cp "$work/tried" work/statistics.tsv
# The longest outputs that differ from each other, at most four, but not enormous ones
sort -t"$tab" -k1,1 -k3,3rn "$work/tried" | awk -F'\t' '$3 < 400000 && !(($1, $4) in s) { s[$1, $4] = 1; if (++n[$1] <= 4) print }' |
  while IFS="$tab" read -r z c size sum q; do
    # shellcheck disable=SC2086
    case_ stat tshark none -n $q -r "cap/$c" -z "$z"
  done >> "$work/cases"

fi

# ---- Names, and Wireshark's own test suite
names() {
  awk -F'\t' 'BEGIN { for (i = 32; i < 127; i++) code[sprintf("%c", i)] = i }
    { h = 7; for (i = 1; i <= length($0); i++) h = (h * 31 + code[substr($0, i, 1)]) % 2147483647
      n = $1 "-" sprintf("%08x", h); if (n in seen) next; seen[n] = 1; print n "\t" $0 }' "$work/cases"
}
if [ "${1:-}" = stat ]; then { awk -F'\t' '$2 != "stat"' cases/list.tsv; names; } > "$work/list"
else
{
  [ "${1:-}" != rest ] || awk -F'\t' '$2 == "stat"' cases/list.tsv
  names
  (cd "$tests" && LC_ALL=C awk -f "$here/suite.awk" suite_*.py suite_dissectors/*.py suite_dfilter/group_*.py) |
    awk -F'\t' -v OFS='\t' '{ if ($4 == "-") $4 = "none"; for (i = 5; i <= NF; i++) if ($i ~ /^cap\/test\// && (getline x < $i) < 0) next; else if ($i ~ /^cap\/test\//) close($i); if (!s[$0]++) print }'
} > "$work/list"
fi
cp "$work/list" cases/list.new && mv cases/list.new cases/list.tsv
awk -F'\t' '{ n[$2]++ } END { for (g in n) printf "%s %d, ", g, n[g]; print NR " cases" }' cases/list.tsv
