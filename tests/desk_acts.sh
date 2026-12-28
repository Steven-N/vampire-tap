#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Sort, mark, find, reload and stop, with what tshark says of the same packets.
#
#   sh tests/desk_acts.sh CAPTURE...
#
# DESK, TSHARK and OUT are as in tests/desk.sh. STOP=0 leaves out stopping, which needs a file of 100,000 packets.
set -u

here=$(cd "$(dirname "$0")" && pwd)
DESK=${DESK:-$here/../out/vamptap --desk}
TSHARK=${TSHARK:-tshark}
OUT=${OUT:-$(mktemp -d)}
export TZ=UTC LC_ALL=C WIRESHARK_CONFIG_DIR=$OUT/config
[ $# -gt 0 ] || { echo "usage: sh tests/desk_acts.sh CAPTURE..."; exit 2; }
mkdir -p "$WIRESHARK_CONFIG_DIR"
echo 'gui.column.format: "No.","%m","Time","%t","Source","%s","Destination","%d","Protocol","%p","Length","%L","Info","%i"' > "$WIRESHARK_CONFIG_DIR/preferences"
# Nobody is asked for names: external resolution off, and a port here that nobody listens on.
echo "nameres.use_external_name_resolver: FALSE" >> "$WIRESHARK_CONFIG_DIR/preferences"
echo "nameres.use_custom_dns_servers: TRUE" >> "$WIRESHARK_CONFIG_DIR/preferences"; echo '"127.0.0.1","9","9"' > "$WIRESHARK_CONFIG_DIR/addr_resolve_dns_servers"
rm -rf "$OUT/named"; cp -R "$WIRESHARK_CONFIG_DIR" "$OUT/named"; echo "nameres.network_name: TRUE" >> "$OUT/named/preferences"
wrong=0
tab=$(printf '\t')
desk() { $DESK "$f" "$@" 2> /dev/null; }
numbers() { cut -f 1 | tr '\n' ' '; }
same() { # WHAT WANTED GOT
  if [ -n "$2" ] && [ "$2" = "$3" ]; then echo "$name $1: right, $(echo "$2" | cut -c 1-40)"
  else wrong=1; echo "$name $1: WRONG, wanted “$(echo "$2" | cut -c 1-80)”, got “$(echo "$3" | cut -c 1-80)”"; fi
}
for f; do
  name=$(basename "$f")
  $TSHARK -2 -Y frame -r "$f" -T fields -e frame.number -e _ws.col.protocol -e frame.len 2> /dev/null > "$OUT/list"
  last=$(tail -1 "$OUT/list" | cut -f 1)
  # Those that are the same are in the order of the file, downwards from its end.
  same "sort by length" "$(sort -t "$tab" -k 3,3n -k 1,1n "$OUT/list" | numbers)" "$(desk sort 5 lines | numbers)"
  same "sort by length, down" "$(sort -t "$tab" -k 3,3nr -k 1,1nr "$OUT/list" | numbers)" "$(desk sort 5 down lines | numbers)"
  same "sort by protocol" "$(sort -t "$tab" -k 2,2 -k 1,1n "$OUT/list" | numbers)" "$(desk sort 4 lines | numbers)"
  same "sort and back" "$(numbers < "$OUT/list")" "$(desk sort 4 down sort - lines | numbers)"

  same "mark" "2 $last " "$(desk mark 2 mark "$last" filter "frame.marked == 1" lines | numbers)"
  same "ignore" "2 " "$(desk ignore 2 filter "frame.ignored == 1" lines | numbers)"
  same "time reference" "2 " "$(desk reference 2 filter frame.ref_time lines | numbers)"

  # Forward from the first packet and round again; back from there.
  size=$(tail -1 "$OUT/list" | cut -f 3)
  $TSHARK -2 -Y "frame.len == $size" -r "$f" -T fields -e frame.number 2> /dev/null > "$OUT/found"
  next=$( { grep -vx 1 "$OUT/found"; cat "$OUT/found" "$OUT/found"; } | head -3 | tr '\n' ' ')
  same "find a filter, three times" "$next" "$(desk find "" "frame.len == $size" find "" "frame.len == $size" find "" "frame.len == $size" | sed -n 's/^go \([0-9]*\) *$/\1/p' | tr '\n' ' ')"
  same "find a filter, back" "$last" "$(desk find - "frame.len == $size" | sed -n 's/^go \([0-9]*\) *$/\1/p')"

  # A name given by hand is worth as much as one from the hosts file, and the file counts as changed.
  a=$($TSHARK -r "$f" -T fields -e ip.src 2> /dev/null | grep -v "^0\|," | grep -m 1 .)
  if [ -n "$a" ]; then
    rm -rf "$OUT/hand" "$OUT/named2"; cp -R "$WIRESHARK_CONFIG_DIR" "$OUT/hand"; cp -R "$OUT/named" "$OUT/named2"
    echo "$a by.hand" > "$OUT/named2/hosts"
    same "a name by hand" "$(WIRESHARK_CONFIG_DIR=$OUT/named2 $TSHARK -2 -r "$f" -T fields -e _ws.col.number -e _ws.col.def_src -e _ws.col.def_dst 2> /dev/null)" "$(WIRESHARK_CONFIG_DIR=$OUT/hand desk set nameres.network_name TRUE do names.edit "$a
by.hand" lines | cut -f 1,3,4)"
    same "a name by hand, unsaved" "unsaved true" "$(WIRESHARK_CONFIG_DIR=$OUT/hand desk do names.edit "$a
by.hand" facts | grep -o "unsaved [a-z]*")"
  fi

  desk lines > "$OUT/before"; desk mark 2 sort 4 reload lines > "$OUT/after"
  same "reload, the same packets" "$(sort "$OUT/before" | cksum)" "$(sort "$OUT/after" | cksum)"
done
if [ "${STOP:-1}" != 0 ]; then
  name="stop"; big=$OUT/big.pcapng; f=$big
  cp "$1" "$big"; n=$(capinfos -Mrc "$big" | awk 'END { print $NF }')
  while [ "$n" -lt 100000 ]; do mergecap -a -w "$big.2" "$big" "$big" && mv "$big.2" "$big"; n=$((n * 2)); done
  for what in "sort 6" "filter frame.len>70" "find - frame.number==$((n / 2))" "watch conv,tcp"; do
    # shellcheck disable=SC2086
    out=$(desk halt 15 $what facts)
    says=$(echo "$out" | grep "^severity" | cut -c 1-40)
    us=$(echo "$out" | sed -n 's/^stopped in \([0-9]*\) us.*/\1/p')
    if [ -n "$us" ] && [ "$us" -lt 300000 ] && [ -n "$says" ]; then echo "stop, $what, $n packets: $((us / 1000)) ms, and it answers: $says"
    else wrong=1; echo "stop, $what: WRONG, “$us” us"; fi
  done
fi
[ $wrong = 0 ] && echo "all right"
exit $wrong
