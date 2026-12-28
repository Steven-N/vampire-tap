#!/bin/sh
# Writes units.txt: unit id <tab> library <tab> extra clang options. A unit id is a path under gen/, ../src/ or lib/ (looked up in
# that order). Wireshark's part comes from the CMake lists; the libraries' part is units.lib (see tools/mklibunits.sh).
# Pass --own to print only Wireshark's own units to stdout without modifying units.txt.
set -eu
OWN_ONLY=0
if [ "${1:-}" = "--own" ]; then OWN_ONLY=1; fi
C=$(cd "$(dirname "$0")/.." && pwd); S=$(dirname "$C")/src; L=$C/tools/cmlist.sh
cd "$C" || exit 1
u() { awk -v lib="$1" -v opts="${2:-}" 'NF { sub(/\.l$/, ".c"); sub(/\.lemon$/, ".c"); printf "%s\t%s\t%s\n", $0, lib, opts }'; }
D=epan/dissectors
emit_own() {
# libwireshark
echo epan/epan.c | u wireshark "-DLIBXML_DOTTED_VERSION='\"2.9.13\"'"
$L epan LIBWIRESHARK_NONGENERATED_FILES | u wireshark
printf 'epan/ps.c\nepan/uat_load.c\nepan/protobuf_lang_scanner.c\nepan/protobuf_lang_parser.c\n' | u wireshark
$L epan/crypt CRYPT_FILES | u wireshark
$L epan/ftypes FTYPE_FILES | u wireshark "-isystem $S/epan/ftypes"
$L epan/dfilter DFILTER_NONGENERATED_FILES | u wireshark "-I$S/tools/lemon -isystem $C/gen/epan/dfilter -isystem $S/epan/dfilter"
printf 'epan/dfilter/scanner.c\nepan/dfilter/grammar.c\n' | u wireshark "-I$S/tools/lemon -isystem $C/gen/epan/dfilter -isystem $S/epan/dfilter"
# flags/base.rsp hides __int128, which every library can do without; this file would show no times without it
echo $D/packet-lda-neo-trailer.c | u wireshark "-D__SIZEOF_INT128__=16 -isystem $S/epan/dissectors"
$L $D DISSECTOR_SRC DISSECTOR_DATA_SRC PIDL_DISSECTOR_SRC CLEAN_ASN1_DISSECTOR_SRC DIRTY_ASN1_DISSECTOR_SRC CLEAN_CORBA_IDL_DISSECTOR_SRC \
  DIRTY_CORBA_IDL_DISSECTOR_SRC EVENT_DISSECTOR_SRC EVENT_FILES DISSECTOR_SUPPORT_SRC | u wireshark "-isystem $C/gen/epan/dissectors -isystem $S/epan/dissectors"
printf "$D/packet-ncp2222.c\n$D/radius_dict.c\n$D/dissectors.c\n$D/event-dissectors.c\n" | u wireshark "-isystem $C/gen/epan/dissectors -isystem $S/epan/dissectors"
{ $L epan/wslua WSLUA_MODULES; printf 'epan/wslua/taps_wslua.c\nepan/wslua/register_wslua.c\nepan/wslua/init_wslua.c\n'; } | u wireshark "-isystem $C/gen/epan/wslua -isystem $S/epan/wslua -isystem $S/epan/ftypes"
$L epan/wslua/lrexlib REX_SRC | u wireshark "-DPCRE2_CODE_UNIT_WIDTH=8 -DREX_API=extern -DVERSION='\"2.9.2\"' -isystem $S/epan/wslua/lrexlib"
# libwiretap, libwsutil
{ $L wiretap WIRETAP_C_MODULE_FILES WIRETAP_LEX_MODULE_FILES; for f in pcapng introspection libpcap file_access file_wrappers merge secrets-types socketcan wtap \
  wtap_opttypes ascend_scanner busmaster_scanner ascend_parser busmaster_parser wtap_modules; do echo wiretap/$f.c; done; } | u wiretap "-I$S/tools/lemon -isystem $C/gen/wiretap -isystem $S/wiretap"
$L wsutil WMEM_FILES WSUTIL_COMMON_FILES | grep -Ev '/(filesystem|jsmn|console_win32)\.c$' | u wsutil
printf 'wsutil/plugins.c\nwsutil/process_lookup-macos.c\nwsutil/cfutils.c\n' | u wsutil
echo wsutil/filesystem.c | u wsutil "-DENABLE_APPLICATION_BUNDLE -isystem $C/gen/wsutil"
echo wsutil/jsmn.c | u wsutil -DJSMN_STRICT
# static libraries that the programs share
{ $L ui NONGENERATED_UI_SRC; echo ui/text_import_scanner.c; echo ui/summary.c; printf 'capture/%s.c\n' capture-pcap-util-unix capture-pcap-util capture_ifinfo \
  capture_sync sync_pipe_read sync_pipe_write iface_monitor ws80211_utils; echo writecap/pcapio.c; $L . EXTCAP_SUPPORT_SRC; echo app/wireshark_flavor.c; } | u ui "-isystem $C/gen/ui -isystem $S/ui"
# the programs
{ echo tshark.c; echo tshark-tap-register.c; $L . TSHARK_TAP_SRC TSHARK_COMMON_SRC; } | u tool:tshark
for t in capinfos editcap mergecap text2pcap reordercap captype dftest rawshark randpkt mmdbresolve; do echo $t.c | u tool:$t; done
echo randpkt_core/randpkt_core.c | u tool:randpkt
printf 'sharkd.c\nsharkd_daemon.c\nsharkd_session.c\nui/cli/simple_dialog.c\n' | u tool:sharkd
printf 'dumpcap.c\nringbuffer.c\ncapture/capture_process_info.c\n' | u tool:dumpcap
echo epan/dissectors/dcerpc/idl2wrs.c | u tool:idl2wrs
printf 'file.c\nfileset.c\n' | u tool:wireshark
# libuiqt_plugin: what plugins may ask of the window
$L ui/plugins UIPLUGINS_FILES | u ui "-isystem $S/ui/plugins/include"
# the extcap programs that the app ships
for t in androiddump randpktdump udpdump sshdump ciscodump wifidump; do echo extcap/$t.c | u tool:$t "-isystem $S/extcap"; done
printf 'extcap/extcap-base.c\nextcap/ssh-base.c\n' | u ui "-isystem $S/extcap"
# the plugins that the app ships
if [ -f tools/plugins.txt ]; then
  while read -r d name a b c x kind; do
    [ -n "$d" ] || continue
    inc="-DPLUGIN_VERSION='\"$a.$b.$c\"' -isystem $C/gen/$d -isystem $S/$d -isystem $S/wiretap -isystem $S/codecs"
    { $L "$d" DISSECTOR_SRC DISSECTOR_SUPPORT_SRC CODEC_SRC WIRETAP_SRC TAP_SRC; [ -f "gen/$d/plugin.c" ] && echo "$d/plugin.c"
      [ "$name" = mate ] && printf "%s/mate_grammar.c\n%s/mate_parser.c\n" "$d" "$d"; } | u plugin "$inc -I$S/tools/lemon"
  done < tools/plugins.txt
else
  # Fallback when gen.sh has not written tools/plugins.txt yet (e.g. dry-run unit listing).
  for d in epan/ethercat epan/gryphon epan/irda epan/mate epan/opcua epan/profinet epan/stats_tree epan/transum epan/unistim \
    epan/wimax epan/wimaxasncp epan/wimaxmacphy epan/dfilter/ipaddr wiretap/usbdump codecs/G711 codecs/l16_mono codecs/l24 \
    codecs/G722 codecs/G726 codecs/G729 codecs/amrnb codecs/amrwb codecs/iLBC codecs/opus_dec codecs/sbc; do
    [ -f "$S/plugins/$d/CMakeLists.txt" ] || continue
    inc="-isystem $C/gen/plugins/$d -isystem $S/plugins/$d -isystem $S/wiretap -isystem $S/codecs"
    { $L "plugins/$d" DISSECTOR_SRC DISSECTOR_SUPPORT_SRC CODEC_SRC WIRETAP_SRC TAP_SRC
      [ "$d" != "epan/dfilter/ipaddr" ] && echo "plugins/$d/plugin.c"
      [ "$d" = "epan/mate" ] && printf "plugins/%s/mate_grammar.c\nplugins/%s/mate_parser.c\n" "$d" "$d"; } | u plugin "$inc -I$S/tools/lemon"
  done
fi
}

if [ "$OWN_ONLY" -eq 1 ]; then
  emit_own | awk -F'\t' '!s[$1]++'
  exit 0
fi

{
  emit_own
  cat units.lib 2>/dev/null || true
} | awk -F'\t' '!s[$1]++' > units.txt.new && mv units.txt.new units.txt
cut -f2 units.txt | LC_ALL=C sort | uniq -c
