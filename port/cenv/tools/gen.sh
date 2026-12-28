#!/bin/sh
# Makes gen/: every source file that Wireshark's build writes. Wireshark's own generators, lemon and flex do the work.
C=$(cd "$(dirname "$0")/.." && pwd); S=$(dirname "$C")/src; G=$C/tmp/stage.g; L=$C/tools/cmlist.sh
P="python3 -I"
rm -rf "$G"; mkdir -p "$G"/epan/dissectors "$G"/epan/dfilter "$G"/epan/wslua "$G"/wiretap "$G"/ui "$G"/plugins/epan/mate "$C/tmp"
"$C/tools/mkconfig.sh"

# lemon, built natively from Wireshark's copy
cc -w -O1 -o "$C/tmp/lemon" "$S/tools/lemon/lemon.c" || exit 1
lemon() { ( cd "$S" && "$C/tmp/lemon" -T"$S/tools/lemon/lempar.c" -d"$G/$(dirname "$1")" -- "$1" ); }
lemon epan/protobuf_lang_parser.lemon
lemon epan/dfilter/grammar.lemon
lemon wiretap/ascend_parser.lemon
lemon wiretap/busmaster_parser.lemon
lemon plugins/epan/mate/mate_grammar.lemon

# flex
lex() { b=${1%.l}; ( cd "$G/$(dirname "$1")" && flex --debug -o"$(basename "$b").c" --header-file="$(basename "$b")_lex.h" "$S/$1" ); }
for f in epan/uat_load.l epan/protobuf_lang_scanner.l epan/dfilter/scanner.l epan/dissectors/radius_dict.l \
  wiretap/k12text.l wiretap/ascend_scanner.l wiretap/busmaster_scanner.l ui/text_import_scanner.l plugins/epan/mate/mate_parser.l; do lex $f; done

cd "$G/epan" && $P "$S/tools/rdps.py" "$S/epan/print.ps" ps.c
cd "$S" && $P tools/dissector_generators/generate-ncp2222.py -o "$G/epan/dissectors/packet-ncp2222.c" >/dev/null; cd "$G/epan/dissectors"
abs() { sed "s|^|$S/|"; }
D=epan/dissectors
{ $L $D DISSECTOR_SRC DISSECTOR_DATA_SRC PIDL_DISSECTOR_SRC CLEAN_ASN1_DISSECTOR_SRC DIRTY_ASN1_DISSECTOR_SRC | abs
  echo "$G/epan/dissectors/packet-ncp2222.c"
  $L $D CLEAN_CORBA_IDL_DISSECTOR_SRC DIRTY_CORBA_IDL_DISSECTOR_SRC | abs; } > dissectors.in.txt
$P "$S/tools/make-regs.py" dissectors dissectors.c @dissectors.in.txt
$L $D EVENT_DISSECTOR_SRC EVENT_FILES | abs > event-dissectors.in.txt
$P "$S/tools/make-regs.py" event_dissectors event-dissectors.c @event-dissectors.in.txt
cd "$G/wiretap" && { $L wiretap WIRETAP_C_MODULE_FILES WIRETAP_LEX_MODULE_FILES | abs; } > wtap_modules.in.txt
$P "$S/tools/make-regs.py" wtap_modules wtap_modules.c @wtap_modules.in.txt
cd "$G" && $P "$S/tools/make-regs.py" taps tshark-tap-register.c $($L . TSHARK_TAP_SRC | abs)
cd "$G/epan/wslua" && $P "$S/epan/wslua/make-reg.py" $($L epan/wslua WSLUA_MODULES | abs)
cd "$S/epan/wslua" && $P "$S/epan/wslua/make-taps.py" "$G/epan/wslua/taps_wslua.c" "$G/epan/wslua/taps.txt"

# plugin.c of every plugin that the app ships. plugins.txt: directory, name, the four numbers of set_module_info, kind
PT=$C/tmp/plugins.txt; : > "$PT"
for d in epan/ethercat epan/gryphon epan/irda epan/mate epan/opcua epan/profinet epan/stats_tree epan/transum epan/unistim \
  epan/wimax epan/wimaxasncp epan/wimaxmacphy epan/dfilter/ipaddr wiretap/usbdump codecs/G711 codecs/l16_mono codecs/l24 \
  codecs/G722 codecs/G726 codecs/G729 codecs/amrnb codecs/amrwb codecs/iLBC codecs/opus_dec codecs/sbc; do
  kind=plugin; case $d in codecs/*) kind=plugin_codec;; wiretap/*) kind=plugin_wtap;; *stats_tree) kind=plugin_tap;; esac
  info=$(sed -n 's/^set_module_info(\(.*\))$/\1/p' "$S/plugins/$d/CMakeLists.txt")
  mkdir -p "$G/plugins/$d"; [ $d = epan/dfilter/ipaddr ] && { echo "plugins/$d $info $kind" >> "$PT"; continue; }
  src=$($L plugins/$d DISSECTOR_SRC DISSECTOR_SUPPORT_SRC CODEC_SRC WIRETAP_SRC TAP_SRC | sed "s|^plugins/$d/||")
  ( cd "$G/plugins/$d" && $P "$S/tools/make-plugin-reg.py" "$S/plugins/$d" $kind $src )
  echo "plugins/$d $info $kind" >> "$PT"
done
cd "$C" && tools/put.sh "$G" gen; tools/put.sh "$PT" tools/plugins.txt
