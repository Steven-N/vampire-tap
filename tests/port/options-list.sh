# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# What options.sh compares: read by it. $P is the folder of the programs; cap, txt, keys, mmdb and config are links or copies.
# shellcheck shell=sh disable=SC2016

make_files() { # FOLDER
  printf '192.168.0.1 router.office\n192.168.0.10 printer\n10.0.0.1 left\n10.0.0.2 right\n2001:db8::1 six\n' > "$1/txt/hosts"
  printf 'ip.src == 192.168.0.1\nudp.port in {67, 68}\nip.addr ==\n' > "$1/txt/filters"
  printf '000000 ff ff ff ff ff ff 00 11 22 33 44 55 08 00\n' > "$1/txt/one.txt"
  cp "$1/txt/hosts" "$1/config/hosts"
  printf '00:0b:82:01:fc:42 grandstream\n00:08:74 dell-people\n' > "$1/config/ethers"
  printf '192.168.0.0/24 office-net\n10.0.0.0/8 ten-net\n' > "$1/config/subnets"
  printf 'my-dhcp 67/udp\nmy-web 80/tcp\n' > "$1/config/services"
  printf '1 first-vlan\n32 thirty-two\n100 hundred\n' > "$1/config/vlans"
  printf '2-1 first-point\n2-2 second-point\n' > "$1/config/ss7pcs"
  printf '9 CiscoByHand\n' > "$1/config/enterprises"
  # Nothing may leave this computer: whoever asks for names from outside asks a port here that nobody listens on.
  printf '"127.0.0.1","9","9"\n' > "$1/config/addr_resolve_dns_servers"; cp "$1/config/addr_resolve_dns_servers" "$1/config/profiles/Office/"
  printf 'nameres.use_custom_dns_servers: TRUE\n' > "$1/config/preferences"
  printf '"%s"\n' "$VT_REF/cenv/lib/libmaxminddb/t/maxmind-db/test-data" > "$1/config/maxmind_db_paths"
  printf '"private","ip.addr == 192.168.0.0/16"\n"len_over","frame.len > $1"\n' > "$1/config/dmacros"
  cp "$1/config/dmacros" "$1/config/profiles/Office/dmacros"
  printf 'nameres.use_custom_dns_servers: TRUE\ngui.column.format: "Nr","%%m","Who","%%s","What","%%i"\n' > "$1/config/profiles/Office/preferences"
  printf '192.168.0.1 other-name\n' > "$1/config/profiles/Office/hosts"
  # Packets between places that the test data of libmaxminddb knows.
  for a in 81.2.69.142,2.125.160.216 1.128.0.0,89.160.20.128 10.0.0.1,81.2.69.142; do text2pcap -q -4 "$a" -u 1000,2000 -r "^(?<data>[0-9a-f ]+)$" - "$1/txt/$a.pcap" 2> /dev/null <<END
61 62 63
END
  done
  mergecap -w "$1/txt/geo.pcap" "$1"/txt/*.pcap 2> /dev/null
  # Protocols that no capture at hand shows as their report wants it: a packet a line.
  craft "$1/txt/lbmr.pcap" -4 10.1.1.1,224.9.10.11 -u 12965,12965 <<END
0001000141424300414243000006003c000000010a0101013039
0101000001412e2a00
0101000002422e2a00
06010001513100513100543100000000070000000200000001000000010a010105303a000000000000
END
  craft "$1/txt/ltp-1.pcap" -4 10.1.1.1,10.1.1.2 -u 1113,1113 <<END
03050700640004010061626364
000508006400026162
END
  craft "$1/txt/ltp-2.pcap" -4 10.1.1.2,10.1.1.1 -u 1113,1113 <<END
0805070002010400010004
0c05080001
END
  craft "$1/txt/ltp-3.pcap" -4 10.1.1.1,10.1.1.2 -u 1113,1113 <<END
0905070002
0d050800
END
  mergecap -a -w "$1/txt/ltp.pcap" "$1"/txt/ltp-?.pcap
  craft "$1/txt/ping6-1.pcap" -6 2001:db8::1,2001:db8::2 -i 58 <<END
800092a8000100016162636465666768
END
  craft "$1/txt/ping6-2.pcap" -6 2001:db8::2,2001:db8::1 -i 58 <<END
810091a8000100016162636465666768
END
  editcap -t 0.25 "$1/txt/ping6-2.pcap" "$1/txt/ping6-3.pcap"; mergecap -w "$1/txt/ping6.pcap" "$1/txt/ping6-1.pcap" "$1/txt/ping6-3.pcap"
  craft "$1/txt/uim-1.pcap" -4 10.1.1.1,10.1.1.2 -T 14371,40000 <<END
0064004100000000000000014b1c0000000000010a01010238400000000000010a01010138410000001400000000000700000001616263646566676868656c6c6f
0064004100000000000000024b1c0000000000010a01010238400000000000010a01010138410000001400000000000700000002616263646566676868656c6c6f
END
  craft "$1/txt/uim-2.pcap" -4 10.1.1.2,10.1.1.1 -T 40000,14371 <<END
0064004100000000000000014b1c0000000000010a01010138400000000000010a01010238410000001400000000000700000001616263646566676868656c6c6f
END
  mergecap -a -w "$1/txt/uim.pcap" "$1/txt/uim-1.pcap" "$1/txt/uim-2.pcap"
  printf '"%s"\n' "$VT_REF/cenv/lib/libsmi-0.4.8/mibs/ietf" "$VT_REF/cenv/lib/libsmi-0.4.8/mibs/iana" > "$1/config/smi_paths"
  printf '"%s"\n' SNMPv2-MIB IF-MIB RFC1213-MIB NO-SUCH-MIB > "$1/config/smi_modules"
  # The modules are loaded once, at the start: -o comes too late for them.
  mkdir "$1/config/profiles/Mibs"; cp "$1/config/addr_resolve_dns_servers" "$1/config/profiles/Mibs/"
  printf 'nameres.use_custom_dns_servers: TRUE\nnameres.load_smi_modules: TRUE\n' > "$1/config/profiles/Mibs/preferences"
}

# craft FILE OPTIONS < lines of hexadecimal numbers
craft() { o=$1; shift; text2pcap -q "$@" -r '^(?<data>[0-9a-f]+)$' - "$o" 2> /dev/null; }

# d ROWS COMMAND
d() { printf '%s\t%s\n' "$1" "$2"; }

list_all() {
  # ---- capinfos
  A=cap/test/comments.pcapng B=cap/test/dhcp.pcap G=cap/test/http2-brotli.pcapng S=cap/test/tls12-dsb.pcapng I=cap/test/many_interfaces.pcapng.1
  n=0
  for o in t E I F H k p c s d l u a e o S y i z x n D L T M R r B m b N q Q C A K P; do
    n=$((n + 1)); id=X-INF-$(printf %02d $n)
    d "$id" "\$P/capinfos -$o $A $B $G $S $I"
    d "$id" "\$P/capinfos -M$o $S $B"
    d "$id" "\$P/capinfos -T$o $A $B $I"
    d "$id" "\$P/capinfos -A -$o $A nosuch.pcap $S"
  done
  for o in rmq RbQ rBN RmN; do d "X-INF-24 X-INF-26 X-INF-27 X-INF-28 X-INF-29 X-INF-30 X-INF-31 X-INF-32 X-INF-33" "\$P/capinfos -T$o $A $B"; done

  # ---- dftest
  for f in 'ip.addr == 1.2.3.4 && tcp.port in {80, 443..445}' '${private} or ${len_over:100}' 'http.host matches "a.c$" and not udp' 'ip.src == ${ip.dst} and frame.len + 1 > 10' 'max(tcp.srcport, 80) == 80 || eth.src[0:3] == 00:11:22' 'ip.addr ==' 'nosuch.field == 1' 'ip.src == "x' 'tcp.port == 99999'; do
    i=0
    for o in "" -V "-C Office" "-d" -D -f -l -s -m -t -r -0 --types --refs; do
      i=$((i + 1)); d "X-DFT-$(printf %02d $i)" "\$P/dftest $o -- '$f'"
    done
    d X-DFT-04 "\$P/dftest --debug=3 -- '$f'"; d X-DFT-12 "\$P/dftest --optimize=0 -- '$f'"
  done
  d X-DFT-09 '$P/dftest -m'; d "X-DFT-03 X-DFT-09" '$P/dftest -C Office -m'; d X-DFT-03 '$P/dftest -C nosuch -- ip'
  d X-DFT-15 '$P/dftest --file txt/filters'; d X-DFT-15 '$P/dftest --file - < txt/filters'; d X-DFT-15 '$P/dftest -s --file txt/filters'; d X-DFT-15 '$P/dftest --file nosuch'

  # ---- rawshark
  for f in cap/test/dhcp.pcap cap/test/dns_port.pcap cap/test/http.pcap; do
    r="cat $f | \$P/rawshark -s"; e="-d encap:1 -r -"; w="-F ip.src -F udp.srcport -F tcp.port -F frame.time_relative -F eth.src"
    d "X-RAW-01 X-RAW-02 X-RAW-03 X-RAW-09" "$r $e $w"
    d "X-RAW-01" "mkfifo p; exec 3<>p; cat $f >&3; \$P/rawshark -s -d encap:1 -r p $w; rm p"
    d "X-RAW-01" "\$P/rawshark -s -d encap:1 -r $f $w"
    d "X-RAW-02" "$r -d proto:eth -r - $w"; d "X-RAW-02" "$r -d encap:EN10MB -r - $w"; d "X-RAW-02" "$r -d proto:nosuch -r - $w"; d "X-RAW-02" "$r -d nosuch:1 -r - $w"; d "X-RAW-02" "$r -d proto:ip -r - -F ip.version"
    d "X-RAW-03" "$r $e -F nosuch.field"; d "X-RAW-03" "$r $e"
    d "X-RAW-04" "$r -m 8000000000 $e $w"; d "X-RAW-04" "$r -m abc $e $w"
    d "X-RAW-05" "$r -n $e $w -S '%D %S;'"
    for x in m n t d mnt N v x; do d "X-RAW-06" "$r -N $x $e $w"; done
    d "X-RAW-07" "$r -p $e $w"; d "X-RAW-07 X-RAW-09" "cat $f | \$P/rawshark -p $e $w"
    d "X-RAW-08" "$r $e $w -R 'ip.src == 0.0.0.0 or tcp'"; d "X-RAW-08" "$r $e $w -R 'ip.src =='"
    d "X-RAW-10" "$r $e $w -Y udp"; d "X-RAW-10" "$r $e $w -Y tcp"; d "X-RAW-10" "$r $e $w -Y nosuch"
    d "X-RAW-11 X-RAW-14" "$r $e $w --disable-all-protocols --enable-protocol eth --enable-protocol ip"; d "X-RAW-11" "$r $e $w --enable-protocol nosuch"
    d "X-RAW-12" "$r $e $w --disable-protocol udp"; d "X-RAW-13" "$r $e $w --only-protocols eth,ip,tcp"; d "X-RAW-14" "$r $e $w --disable-all-protocols"
    d "X-RAW-15" "$r $e $w --enable-heuristic rtp_udp"; d "X-RAW-16" "$r $e $w --disable-heuristic stun_udp"; d "X-RAW-15 X-RAW-16" "$r $e $w --disable-heuristic nosuch"
    d "X-RAW-17" "$r -l $e $w"
    for x in '%D' '%S' '%N' '%D=%S (%N);' '%x' ''; do d "X-RAW-18" "$r $e $w -S '$x'"; done
    for x in a ad adoy d dd e r rc u ud udoy a.3 r.6 .2 nosuch; do d "X-RAW-19" "$r $e -t $x -F _ws.col.time -F frame.time -F frame.time_delta"; done
    for x in s hms nosuch; do d "X-RAW-20" "$r $e -u $x -F _ws.col.time -F frame.time_relative"; done
    d "X-RAW-21" "$r $e $w -o udp.check_checksum:TRUE -F udp.checksum.status"; d "X-RAW-21" "$r $e $w -o nosuch:1"
    d "X-RAW-22" "$r $e $w -K keys/krb-816.keytab"; d "X-RAW-22" "$r $e $w -K nosuch"
  done

  # ---- randpkt: the bytes are random, so what is compared is the form
  for x in arp bgp bvlc dns eth fddi giop icmp ip ipv6 llc m2m megaco nbns ncp2222 sctp syslog tds tcp tr udp usb usb-linux nosuch; do
    d "X-RAND-05 X-RAND-02" "\$P/randpkt -t $x -c 7 o; capinfos -MtEc o; rm -f o"
  done
  for x in 60 100 1500; do d "X-RAND-01" "\$P/randpkt -b $x -c 200 -t eth o; capinfos -Mc o; tshark -r o -T fields -e frame.len | sort -n | tail -1 | awk '{ print (\$1 <= $x + 200) }'; rm o"; done
  d X-RAND-02 '$P/randpkt -t dns o; capinfos -Mc o; rm o'; d X-RAND-02 '$P/randpkt -c abc -t dns o'
  for x in pcap pcapng nsecpcap k12text snoop nosuch; do d "X-RAND-03" "\$P/randpkt -F $x -c 5 -t dns o; capinfos -MtEc o; rm -f o"; done
  d X-RAND-03 '$P/randpkt -F'; d X-RAND-04 '$P/randpkt -r -c 30 o; capinfos -Mc o; rm o'; d "X-RAND-01 X-RAND-05" '$P/randpkt -h'

  # ---- mmdbresolve
  for a in 2.125.160.216 81.2.69.142 1.128.0.0 89.160.20.128 2001:218:: 2a02:d280:: ::1 nonsense '' 999.1.1.1; do
    d "X-MMDB-01" "echo '$a' | \$P/mmdbresolve -f mmdb/GeoIP2-City-Test.mmdb -f mmdb/GeoLite2-ASN-Test.mmdb"
  done
  d X-MMDB-01 '$P/mmdbresolve'; d X-MMDB-01 'echo 1.1.1.1 | $P/mmdbresolve -f nosuch'; d X-MMDB-01 'printf "81.2.69.142\n2.125.160.216\n" | $P/mmdbresolve -f mmdb/GeoLite2-Country-Test.mmdb'

  # ---- all programs
  for x in capinfos captype dftest dumpcap editcap mergecap mmdbresolve randpkt rawshark reordercap sharkd text2pcap tshark; do
    d X-ALL-01 "\$P/$x -h"; d X-ALL-01 "\$P/$x --help"; d X-ALL-02 "\$P/$x -v"; d X-ALL-02 "\$P/$x --version"
  done
  B=cap/test/dhcp.pcap
  for x in noisy debug info message warning critical error nosuch; do
    d X-ALL-03 "\$P/capinfos --log-level $x -c $B"; d X-ALL-03 "\$P/tshark --log-level $x -r $B"; d X-ALL-03 "\$P/editcap --log-level $x --log-file log $B out"
  done
  for x in Main Epan,Dfilter '!Epan' Capture nosuch; do d X-ALL-04 "\$P/tshark --log-level debug --log-domains '$x' -r $B -Y udp"; d X-ALL-04 "\$P/tshark --log-debug '$x' -r $B -Y udp"; d X-ALL-04 "\$P/tshark --log-noisy '$x' -r $B -Y udp"; done
  for x in warning critical nosuch; do d X-ALL-05 "\$P/tshark --log-fatal $x -r $B"; done
  d X-ALL-05 "\$P/tshark --log-fatal-domains Main -r $B"; d X-ALL-05 "\$P/tshark --log-fatal-count 1 --log-level debug -r $B"
  for x in gzip zstd lz4 none nosuch ''; do
    d "X-ALL-08" "\$P/editcap --compress '$x' $B out"; d "X-ALL-08" "\$P/mergecap --compress '$x' -w out $B $B"; d "X-ALL-08" "\$P/text2pcap --compress '$x' txt/one.txt out; captype out; tshark -r out -x; rm -f out"
    d "X-ALL-08 X-TSH-66" "\$P/tshark --compress '$x' -r $B -w out"
  done
  for x in gz zst lz4; do d "X-ALL-08 X-TSH-66" "\$P/tshark -r $B -w out.pcapng.$x; \$P/captype out.pcapng.$x"; done

  # ---- tshark: capturing, from a pipe, which needs no rights
  c="cat cap/test/http2-brotli.pcapng | \$P/tshark -i -"; w='2>&1 | grep -v "^[0-9]* *packets\{0,1\}"'
  d "X-TSH-01 X-TSH-18" "$c"; d "X-TSH-01" "$c -V"; d "X-TSH-01" "$c -Y http2"; d "X-TSH-01" "mkfifo p; cat $B > p & w=\$!; \$P/tshark -i p; kill \$w 2> /dev/null; rm p"; d X-TSH-01 '$P/tshark -i nosuch0'; d X-TSH-01 '$P/tshark -i ""'
  d X-TSH-02 "$c -f 'tcp port 80'"; d X-TSH-02 '$P/tshark -i lo0 -f "not a filter"'; d X-TSH-02 '$P/tshark -f "not a filter"'
  for x in 60 96 0 abc; do d X-TSH-03 "$c -s $x -w out"; d X-TSH-03 "$c -s $x -T fields -e frame.cap_len"; done
  d X-TSH-04 "$c -p"; d X-TSH-05 "$c -I"; d X-TSH-06 "$c -B 4"; d X-TSH-06 "$c -B x"; d X-TSH-07 "$c -y EN10MB"; d X-TSH-07 '$P/tshark -i lo0 -y nosuch'; d X-TSH-08 "$c --time-stamp-type host"; d X-TSH-08 '$P/tshark -i lo0 --time-stamp-type nosuch'
  d X-TSH-09 '$P/tshark -D'; d X-TSH-10 '$P/tshark -L'; d X-TSH-10 '$P/tshark -i lo0 -L'; d X-TSH-10 '$P/tshark -i nosuch0 -L'; d X-TSH-11 '$P/tshark --list-time-stamp-types'; d X-TSH-11 '$P/tshark -i lo0 --list-time-stamp-types'
  d X-TSH-12 "$c --no-optimize"; d X-TSH-13 "$c --process-info"; d X-TSH-13 "$c --process-info=full"; d X-TSH-13 "$c --process-info=nosuch"; d X-TSH-14 "$c --update-interval 50"; d X-TSH-14 "$c --update-interval x"
  for x in 3 0 x; do d X-TSH-15 "$c -c $x"; done; d X-TSH-15 "\$P/tshark -r $B -c 2"
  for x in packets:4 filesize:1 duration:30 nosuch:1 packets:x files:1; do d X-TSH-16 "$c -a $x"; d X-TSH-16 "$c -a $x -w out"; done
  for x in packets:5 filesize:1 files:2 nosuch:1; do d X-TSH-17 "$c -b $x -w out.pcapng"; done; d X-TSH-17 "$c -b packets:5 -b files:2 -w out.pcapng"; d X-TSH-17 "$c -b packets:5"
  d "X-TSH-33 X-TSH-85" "$c -w out -P"; d "X-TSH-33 X-TSH-85" "$c -w out -V"; d "X-TSH-33 X-TSH-52" "$c -w out -q"; d "X-TSH-85" "$c -w out -P -T fields -e frame.number -e ip.src"
  d "X-TSH-86 X-TSH-33" "$c -w - | \$P/tshark -r -"; d "X-TSH-86" "$c -w - -F pcap | \$P/capinfos -c -t -"; d "X-TSH-86" "\$P/tshark -r $B -w - | \$P/tshark -r - -V"
  d "X-TSH-34" "$c -w out --capture-comment 'said here'; \$P/capinfos -k out"; d "X-TSH-34" "$c -w out --capture-comment one --capture-comment two; \$P/capinfos -k out"; d "X-TSH-34" "$c -F pcap -w out --capture-comment one"; d X-TSH-34 "\$P/tshark -r $B -w out --capture-comment read; \$P/capinfos -k out"
  d "X-TSH-87" "\$P/tshark -r $B ip.src == 192.168.0.1"; d "X-TSH-87" "\$P/tshark -r $B 'udp.port == 67' and ip"; d "X-TSH-87" "\$P/tshark -r $B ip =="; d "X-TSH-87" "$c tcp port 80"; d "X-TSH-87" "\$P/tshark -r $B -Y ip udp"

  # ---- tshark: reading
  t="\$P/tshark -r $B"
  for x in txt/hosts nosuch txt/one.txt; do d "X-TSH-26 N-RES-02" "$t -N n -H $x"; d "X-TSH-26" "$t -H $x -q -z hosts | sort"; done
  h=cap/wiki/372390835-rtp-opus-only.pcap
  for x in "" "--enable-heuristic rtp_udp" "--enable-heuristic rtp_udp --disable-heuristic rtp_udp" "--enable-heuristic nosuch"; do d X-TSH-31 "\$P/tshark -r $h -c 20 $x"; done
  for x in "" "--disable-heuristic stun_udp" "--disable-heuristic nosuch"; do d X-TSH-32 "\$P/tshark -r cap/test/quic-with-secrets.pcapng $x"; d X-TSH-32 "\$P/tshark -r cap/wiki/2238621366-sip-rtp-opus.pcap -c 60 $x"; done
  d X-TSH-32 "\$P/tshark -r cap/test/quic-with-secrets.pcapng --disable-heuristic quic"
  d "X-TSH-35 X-TSH-83" "$t -C Office"; d X-TSH-35 "$t -C nosuch"; d X-TSH-35 "$t -C Office -N n"; d X-TSH-35 "$t -C Office -Y '\${private}'"; d X-TSH-35 "$t -C Office -G currentprefs | grep '^#*gui.column'"
  d "X-TSH-36 X-TSH-83" "$t --global-profile"; d "X-TSH-36" "$t --global-profile -C Office"; d "X-TSH-83 X-TSH-104" '$P/tshark -G profiles'; d "X-TSH-83 X-TSH-104" '$P/tshark -C Office -G profiles'; d "X-TSH-83 X-TSH-104" '$P/tshark --global-profile -G profiles'
  d X-TSH-53 "$t -Q"; d X-TSH-53 "$t -Q -w out"; d X-TSH-53 "\$P/tshark -Q -r nosuch"; d X-TSH-53 "$t -Q -z io,phs"
  d X-TSH-54 "$c -g -w out; ls -l out | cut -c 1-10"; d X-TSH-54 "$c -w out; ls -l out | cut -c 1-10"; d X-TSH-54 "$t -g -w out; ls -l out | cut -c 1-10"
  d "X-TSH-55 N-RES-10" "$t -N n -W n -w out; \$P/capinfos -n out; \$P/tshark -r out -q -z hosts | sort"; d "X-TSH-55 N-RES-10" "\$P/tshark -r cap/test/dns_port.pcap -N nd -W n -w out; \$P/capinfos -n out"; d X-TSH-55 "$t -W n"; d X-TSH-55 "$t -W x -w out"; d X-TSH-55 "$t -W n -F pcap -w out"
  for x in "OSI layer 7" "OSI layer 4" "OSI layer 3" "DLT User" Logcat ""; do d X-TSH-57 "\$P/tshark -r cap/test/http.pcap -U '$x' -w out; \$P/tshark -r out -V"; done; d X-TSH-57 "\$P/tshark -r cap/test/dns_port.pcap -U 'OSI layer 4' -w out; \$P/tshark -r out -V"
  d X-TSH-60 "\$P/tshark -r cap/test/tls12-dsb.pcapng --export-tls-session-keys out; sort out; rm out"; d X-TSH-60 "\$P/tshark -r cap/test/tls12-aes256gcm.pcap -o tls.keylog_file:keys/tls12-aes256gcm.keys --export-tls-session-keys out; sort out; rm out"; d X-TSH-60 "$t --export-tls-session-keys out; sort out; rm out"
  for x in json jsonraw ek; do d X-TSH-63 "$t --json-compact -T $x"; d X-TSH-63 "$t --json-compact -T $x -x --no-duplicate-keys"; done; d X-TSH-63 "$t --json-compact"
  d X-TSH-65 "mkdir tmp; $c --temp-dir tmp; ls tmp"; d X-TSH-65 "$t --temp-dir nosuch"; d X-TSH-65 "mkdir tmp; \$P/tshark --temp-dir tmp -G folders | grep '^Temp'"
  for x in "" -V -x "-V -x" "-V -O ip" "-c 1"; do d X-TSH-76 "$t -T ps $x"; done
  for x in n r t rnt "" x; do d X-TSH-77 "$t -T fields -e frame.number -e dhcp -e _ws.col.info -E 'escape=$x'"; done; for x in y n x; do d X-TSH-77 "$t -T fields -e frame.number -e _ws.col.info -E escape_formulas=$x"; d "X-TSH-79" "$t -T fields -e frame.number -e _ws.col.info -E bom=$x"; done
  d X-TSH-77 "\$P/tshark -r cap/test/http.pcap -T fields -e http.file_data -e http.user_agent -E escape=n"; d X-TSH-84 '$P/tshark -z help'
  # These have the addresses of this computer in them, which change.
  for x in currentprefs defaultprefs; do d X-TSH-105 "\$P/tshark -G $x"; done; d X-TSH-105 '$P/tshark -C Office -G currentprefs'
  d X-TSH-107 '$P/tshark -G dmacros'; d X-TSH-107 '$P/tshark -C Office -G dmacros'

  # ---- reports (-z) that no case of cases.sh has, or only where they stay empty
  z() { rows=$1; f=$2; shift 2; d "$rows" "\$P/tshark -q -r $f $*"; }
  for f in cap/wiki/2068813005-jxta-mcast-sample.pcap cap/wiki/3658053097-jxta-sample.pcap txt/ltp.pcap; do
    case $f in txt/*) x=ltp; a="X-Z-29 X-Z-66" ;; *) x=jxta; a="X-Z-28 X-Z-65" ;; esac
    z "$a" $f "-z conv,$x -z endpoints,$x"; z "$a" $f "-z conv,$x,frame.number==1 -z endpoints,$x,frame.number==1"
  done
  z X-Z-167 txt/ltp.pcap "-Y ltp -z ltp,tree"
  for f in gen/fcoe gen/vlan gen/vxlan gen/brdwlk link/137-juniper link/225-fcsof more/fibre.swils more/fibre.els heur/mp2t_usb_bulk wiki/3920503217-fcip_trace.cap wiki/3176766971-fcoe-drop-rddata.cap; do
    case $f in *.*cap) ;; *) f=$f.pcap ;; esac; z X-Z-86 cap/$f "-z fc,srt"
  done
  for x in standard network; do z X-Z-90 txt/uim.pcap "-d tcp.port==14371,lbttcp -z flow,lbm_uim,$x"; done
  for x in ascii hex raw; do
    z X-Z-96 cap/test/http3-qpack-reassembly-anon.pcapng "-2 -z follow,http3,$x,0,0"; z X-Z-96 cap/test/quic-with-secrets.pcapng "-2 -z follow,http3,$x,0,0"
    for y in mp2t mpeg-pes; do z "X-Z-97 X-Z-98" cap/wiki/2116175150-mpeg2_mp2t_with_cc_drop01.pcap "-z follow,$y,$x,0,512"; done
    z X-Z-104 cap/gen/udx.pcap "-z follow,udx,$x,2"; z X-Z-105 cap/more/usb.com.data.pcap "-z follow,usbcom,$x,0"; z X-Z-100 cap/wiki/2238621366-sip-rtp-opus.pcap "-z follow,sip,$x,0"
  done
  z X-Z-134 txt/ping6.pcap "-z icmpv6,srt"; z X-Z-134 txt/ping6.pcap "-z icmpv6,srt,ipv6.src==2001:db8::1"
  n=155
  for x in queue_ads_queue queue_ads_source queue_queries_queue queue_queries_receiver topic_ads_source topic_ads_topic topic_ads_transport topic_queries_pattern topic_queries_pattern_receiver \
    topic_queries_receiver topic_queries_topic; do z X-Z-$n txt/lbmr.pcap "-z lbmr_$x,tree"; n=$((n + 1)); done
  for f in gen/megaco.pcap ndpi/sctp.cap wiki/792057443-3gpp_mc.cap wiki/4217950238-FAX-Call-t38-CA-TDM-SIP-FB-1.pcap; do z X-Z-169 cap/$f "-o megaco.ctx_info:TRUE -o h248.ctx_info:TRUE -z megaco,rtd"; done
  for f in automated/3333553052-fuzz-2010-07-20-24096.pcap suricata/1518349095-input.pcap suricata/2100635856-input.pcap; do z X-Z-173 cap/$f "-2 -z nfsv4,srt"; done
  for f in automated/4154187714-fuzz-2009-08-09-14741.pcap link/117-pflog.pcap link/248-sctp.pcap; do z "X-Z-175 X-Z-201" cap/$f "-z npm,stat -z ssprotocol,stat"; done
  for f in ndpi/snmp.pcap wiki/3423472633-b6300a.cap wiki/2122564734-snmp_usm.pcap wiki/2282266771-c06-snmpv1-req-enc-r1.pcap.gz wiki/3022473467-c06-snmpv1-req-app-r1.pcap.gz zeek/leak_test.pcapng; do z X-Z-198 cap/$f "-z snmp,srt"; done
  for f in someip someip_tcp someip_udp; do z X-Z-199 cap/gen/$f.pcap "-z someip_messages,tree"; done; z X-Z-203 cap/gen/ucp.pcap "-z ucp_messages,tree"; z X-Z-194 cap/test/dhcp.pcap "-z smb,sids"

  # ---- names
  m="\$P/tshark -r cap/test/dhcp.pcap"; e="-T fields -e _ws.col.source -e _ws.col.destination -e eth.src_resolved -e ip.src_host -e udp.srcport -e _ws.col.info"
  for x in m n t d mn mnt N nN v s g "" x; do d "N-RES-01 N-RES-02 N-RES-06" "$m -N '$x'"; d "N-RES-01 N-RES-02 N-RES-06" "$m -N '$x' $e"; done
  d N-RES-01 "\$P/tshark -r cap/test/arp.pcap -N m"; d N-RES-01 "\$P/tshark -r cap/test/arp.pcap -N m -V"; d N-RES-01 '$P/tshark -G manuf | cksum'
  d N-RES-02 "\$P/tshark -r cap/test/dns_port.pcap -N nd -q -z hosts | sort"; d N-RES-02 "\$P/tshark -r cap/test/ipx_rip.pcap -N n"; d N-RES-02 "\$P/tshark -r cap/test/dhcp.pcap -N n -V -O ip"; d N-RES-02 "\$P/tshark -r cap/test/http2-brotli.pcapng -N nd -q -z hosts,ipv4 | sort"
  d N-RES-05 "\$P/tshark -r cap/test/tls12-dsb.pcapng -N s"; d N-RES-05 "\$P/tshark -r cap/test/tls12-dsb.pcapng -N ns -q -z hosts | sort"; d N-RES-05 "\$P/tshark -2 -r cap/test/http2-brotli.pcapng -N s"
  d N-RES-06 '$P/tshark -G services | cksum'; d N-RES-06 "\$P/tshark -r cap/test/http.pcap -N t -V -O tcp"
  d N-RES-07 '$P/tshark -G enterprises | cksum'
  for x in "" "-N v" "-n"; do d N-RES-07 "\$P/tshark -r cap/gen/vlan.pcap $x -V -O vlan"; d N-RES-07 "\$P/tshark -r cap/gen/vlan.pcap $x -T fields -e vlan.id -e vlan.id_name"; done
  for f in gen/isup.pcap link/140-mtp2.pcap wiki/792057443-3gpp_mc.cap; do for x in TRUE FALSE; do d N-RES-07 "\$P/tshark -r cap/$f -o nameres.ss7_pc_name:$x -V | grep -i 'point code\\|[od]pc'"; done; done
  for f in gen/snmp.pcap ndpi/snmp.pcap wiki/2122564734-snmp_usm.pcap; do for x in "" "-V -O snmp" "-o nameres.suppress_smi_errors:TRUE -T fields -e snmp.name -e snmp.value.oid" "-T json"; do d N-RES-09 "\$P/tshark -C Mibs -r cap/$f $x"; done; done
  d N-RES-09 "\$P/tshark -C Mibs -G fields | grep MIB"; d N-RES-09 "\$P/tshark -C Mibs -r cap/ndpi/snmp.pcap -Y 'SNMPv2-MIB.sysName'"; d N-RES-09 '$P/tshark -C Mibs -G folders | grep MIB'
  # ---- places
  for x in ip.geoip ip.geoip.src_country ip.geoip.src_city ip.geoip.src_asnum ip.geoip.dst_country_iso ip.geoip.src_lat; do d N-GEO-02 "\$P/tshark -r txt/geo.pcap -N g -T fields -e ip.src -e $x"; done
  d N-GEO-02 "\$P/tshark -r txt/geo.pcap -N g -V -O ip"; d N-GEO-02 "\$P/tshark -r txt/geo.pcap -N g -q -z endpoints,ip"; d N-GEO-01 '$P/tshark -G folders | grep -i maxmind'
}
