#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Makes the generated captures of the corpus: for each dissector a few dozen packets that show as many
# of its fields as the search finds.
#
#   sh tests/port/deep.sh harvest                    payloads out of the captures in cap/, as seeds
#   sh tests/port/deep.sh seeds                      payloads made from the names and tables in the sources, and some whole captures
#   sh tests/port/deep.sh [-j JOBS] [-s SECONDS] [-n PACKETS] [-f] SET [ID...]
#
# SET is gen, heur, link or more (see targets.awk), or a file with lines like theirs. Targets that have their
# capture are left out, except with -f, which goes on from what was found before. deep.tsv says for each:
# set, target, packets, fields found, fields that the capture shows, payloads tried, runs of tshark,
# milliseconds, payloads that crash tshark, payloads that take more than 12 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd)
. "$here/lib.sh"
search=$CORPUS/work/search
tab=$(printf '\t')

if [ "${1:-}" = --harvest ]; then
  cd "$CORPUS" || exit 1
  work=$2
  shift 2
  exec nice "$search" harvest dict "$work/seeds" $$ "$@"
fi
if [ "${1:-}" = --worker ]; then
  work=$2 seconds=$3 packets=$4
  shift 4
  cd "$CORPUS" || exit 1
  out=$work/out.$$
  mkdir "$out" || exit 1
  # One after the other, so that each capture is there as soon as it is ready.
  n=$#
  while [ $n -gt 0 ]; do
    line=$1
    shift
    n=$((n - 1))
    set=${line%%"$tab"*}
    line=${line#*"$tab"}
    id=${line%%"$tab"*}
    # What an earlier search kept is a seed too.
    [ ! -s "found/$set/$id" ] || line="$line found/$set/$id"
    set -- "$@" "$line"
    echo "$id$tab$set" >> "$out/sets"
  done
  nice "$search" deep dict "$out" "$out/try" "$seconds" "$packets" "$@" 2> "$out/err" | while IFS=$tab read -r id rest; do
    # The same name may stand in two sets: they come in the order in which they were given.
    echo "$id" >> "$out/ready"
    set=$(awk -F'\t' -v id="$id" 'FNR == NR { if ($1 == id) n++; next } $1 == id && ++k == n { print $2 }' "$out/ready" "$out/sets")
    mkdir -p "cap/$set" "found/$set"
    mv "$out/$id.pcap" "cap/$set/$id.pcap"
    mv "$out/$id.seeds" "found/$set/$id"
    printf '%s\t%s\t%s\n' "$set" "$id" "$rest" >> "$work/deep.$$"
    printf '%s\t%s\t%s\n' "$set" "$id" "$rest" >> deep.log
  done
  [ ! -s "$out/err" ] || cat "$out/err" >&2
  rm -rf "$out"
  exit
fi

jobs=6 seconds=12 packets=80 force=
while getopts j:s:n:f o; do
  case $o in j) jobs=$OPTARG ;; s) seconds=$OPTARG ;; n) packets=$OPTARG ;; f) force=1 ;; *) exit 2 ;; esac
done
shift $((OPTIND - 1))
[ $# -gt 0 ] || { sed -n '/^#   sh/p' "$0" >&2; exit 2; }
mkdir -p "$CORPUS/work" "$CORPUS/seeds" && cd "$CORPUS" || exit 1
[ -s dict/fields.tsv ] || sh "$here/dict.sh"
if [ ! -x "$search" ] || [ -n "$(find "$here/search/src" -newer "$search")" ]; then
  (cd "$here/search" && blood build search.main --opt 3 -o "$search.$$" > /dev/null) && mv "$search.$$" "$search" || exit 1
fi
work=$(mktemp -d) || exit 1
trap 'rm -rf "$work"' EXIT
trap 'exit 1' INT TERM
fresh_config "$work"

# Payloads that are not in any capture: every attribute in a dictionary, every operation of an interface
made_seeds() {
  r=$VT_REF/src/resources/protocols
  LC_ALL=C awk -v what=radius -f "$here/seeds.awk" "$r"/radius/dictionary "$r"/radius/dictionary.* | xxd -r -p >> seeds/radius
  LC_ALL=C awk -v what=diameter -f "$here/seeds.awk" "$r"/diameter/*.xml "$r"/diameter/*.xml | xxd -r -p >> seeds/diameter
  for w in dcerpc rpc tcap ansi_tcap afs ipmi fix; do LC_ALL=C awk -v what=$w -f "$here/seeds.awk" /dev/null | xxd -r -p > "seeds/_$w"; done
  mv seeds/_fix seeds/fix.all; cat seeds/fix.all >> seeds/fix; rm -f seeds/fix.all
  e=$VT_REF/src/epan
  LC_ALL=C awk -v what=netflow -f "$here/seeds.awk" "$e/sminmpec.h" "$e/dissectors/packet-netflow.c" | xxd -r -p >> seeds/cflow
  cp seeds/_tcap seeds/_facility
  awk -F'\t' '$1 == "ber.oid" && !s[$3]++ { print $3 }' dict/decodes.tsv | while IFS= read -r g; do
    LC_ALL=C awk -F'\t' -v what=oids -v group="$g" -f "$here/seeds.awk" dict/decodes.tsv | xxd -r -p > "seeds/_oid.$g"
  done
  session_seeds
}
# Those for the sessions of carriers.awk
session_seeds() {
  r=$VT_REF/src/resources/protocols
  for w in zdp scsi usbms cdr iso8583 json path ain ceph mbim ncp; do LC_ALL=C awk -F'\t' -v what=$w -f "$here/answers.awk" dict/names.tsv | xxd -r -p > "seeds/_$w"; done
  awk -F'\t' '$1 == "giop" && !s[$2]++ { print $2 }' dict/names.tsv | while IFS= read -r f; do
    id=${f#packet-}
    LC_ALL=C awk -F'\t' -v what=giop -v file="$f" -f "$here/answers.awk" dict/names.tsv | xxd -r -p > "seeds/_giop.${id%.c}"
  done
  for w in elf blf rtpdump erf rsp xiri sdp rdm_etc ber; do LC_ALL=C awk -v what=$w -f "$here/answers.awk" /dev/null | xxd -r -p > "seeds/_$w"; done
  LC_ALL=C awk -f "$here/radius.awk" "$r/radius/dictionary" "$r"/radius/dictionary.* | xxd -r -p > seeds/_radius
  for w in bthfp bthsp; do LC_ALL=C awk -v what=at -f "$here/answers.awk" "$VT_REF/src/epan/dissectors/packet-$w.c" | xxd -r -p > "seeds/_at.$w"; done
  # For the dissectors that want something exact first
  LC_ALL=C awk -f "$here/carriers.awk" -f "$here/rare.awk" -v payloads=list /dev/null | while IFS= read -r w; do
    LC_ALL=C awk -f "$here/carriers.awk" -f "$here/rare.awk" -v payloads="$w" /dev/null | xxd -r -p > "seeds/_rare.$w"
  done
  mkdir -p cap/more
  for w in bblog.pcapng hci_mon.btsnoop hci_h1.btsnoop packetlogger.pklg rtpdump.rtpdump itunes.xml options.pcap; do
    LC_ALL=C awk -f "$here/carriers.awk" -f "$here/rare.awk" -v whole="${w%.*}" /dev/null | xxd -r -p > "cap/more/$w"
  done
  # Copies of captures with options that make tshark say more of them: response times (a protocol of its own
  # that looks at whole sessions, in two passes), and the text of SIP
  while read -r from to more; do
    cp "cap/$from" "cap/more/$to"
    grep -q "^more/$to$tab" options.tsv 2> /dev/null || printf "more/%s\\t%s\\n" "$to" "$more" >> options.tsv
  done << END
ndpi/http.pcapng transum.http.pcapng -2 --enable-protocol transum
ndpi/sip.pcap raw_sip.pcap -o sip.display_raw_text:TRUE
END
  # Small captures, whole, for the dissectors that read files
  : > seeds/_pcap; : > seeds/_pcapng
  find cap/test cap/ndpi cap/zeek cap/tcpdump -type f -size -1400c | sort | while IFS= read -r f; do
    case $(xxd -l4 -p "$f") in 0a0d0d0a) w=pcapng ;; d4c3b2a1 | a1b2c3d4 | 4d3cb2a1) w=pcap ;; *) continue ;; esac
    [ "$(wc -c < seeds/_$w)" -lt 100000 ] || continue
    { printf %08x "$(wc -c < "$f")" | xxd -r -p; cat "$f"; } >> "seeds/_$w"
  done
  for f in "$r"/dtds/*.dtd; do
    p=$(sed -n 's/.*proto_name="\([^"]*\)".*/\1/p' "$f")
    LC_ALL=C awk -v what=xml -f "$here/answers.awk" "$f" | sed 600q | xxd -r -p > "seeds/_xml.$p"
  done
}

if [ "$1" = seeds ]; then session_seeds; exit; fi
if [ "$1" = harvest ]; then
  # In no order, so that each process sees captures of all kinds
  find cap -type f ! -path 'cap/gen/*' ! -path 'cap/heur/*' ! -path 'cap/link/*' ! -path 'cap/more/*' -size -20000k |
    while IFS= read -r f; do printf '%s\t%s\n' "$(printf %s "$f" | cksum | cut -d' ' -f1)" "$f"; done | sort -n | cut -f2- > "$work/all"
  parallel "$jobs" 250 "$work/all" sh "$here/deep.sh" --harvest "$work"
  rm -rf seeds
  mkdir seeds
  for d in "$work"/seeds/*; do cat "$d"/* > "seeds/$(basename "$d")"; done
  made_seeds
  echo "seeds for $(ls seeds | wc -l | tr -d ' ') protocols, $(du -sk seeds | cut -f1) KB"
  exit
fi

set=$1
shift
if [ -f "$set" ]; then cp "$set" "$work/all"
else
  # The numbers of link types in files, and Wireshark's own for them
  awk '/#define WTAP_ENCAP_[A-Z0-9_]+ +[0-9]+/ { n[$2] = $3; next }
    /^[ \t]*\{[ \t]*[0-9]+,[ \t]*WTAP_ENCAP_[A-Z0-9_]+[ \t]*\}/ { s = $0; gsub(/[{},\t]/, " ", s); split(s, w, " "); if (w[2] in n && !(w[1] in d)) { d[w[1]] = 1; print w[1] "\t" n[w[2]] } }' \
    "$VT_REF/src/wiretap/wtap.h" "$VT_REF/src/wiretap/pcap-common.c" > "$work/links"
  awk -f "$here/carriers.awk" -f "$here/rare.awk" -f "$here/targets.awk" dict/protocols.tsv dict/files.tsv dict/decodes.tsv dict/heuristics.tsv dict/dissectors.tsv "$work/links" dict/rpc.tsv dict/names.tsv |
    awk -F'\t' -v s="$set" '$1 == s' > "$work/all"
fi
[ -s "$work/all" ] || { echo "There are no targets $set" >&2; exit 2; }
# A way may have options for tshark with it: these belong to the capture from now on.
awk -F"$tab" -v OFS="$tab" '$3 ~ / / { o = $3; sub(/^[a-z]+ /, "", o); print $1 "/" $2 ".pcap", o }' "$work/all" > "$work/options"
touch options.tsv
awk -F"$tab" '!s[$1]++' "$work/options" options.tsv > "$work/options.new" && cp "$work/options.new" options.tsv
[ $# -eq 0 ] || { for id; do awk -F'\t' -v id="$id" '$2 == id' "$work/all"; done > "$work/some"; mv "$work/some" "$work/all"; }
while IFS= read -r line; do
  rest=${line#*"$tab"}
  [ -z "$force" ] && [ -f "cap/${line%%"$tab"*}/${rest%%"$tab"*}.pcap" ] || printf '%s\n' "$line"
done < "$work/all" > "$work/todo"
todo=$(($(wc -l < "$work/todo")))
echo "$todo targets to do"
[ "$todo" -gt 0 ] || exit 0
# Each process does a few targets, because reading the dictionary takes some time.
each=$((todo / jobs / 4 + 1))
[ $each -le 6 ] || each=6
parallel "$jobs" $each "$work/todo" sh "$here/deep.sh" --worker "$work" "$seconds" "$packets"
cat "$work"/deep.* > "$work/new" 2> /dev/null
# The last line of a target counts.
touch deep.log
awk -F'\t' '{ k = $1 "\t" $2; if (!(k in line)) order[++n] = k; line[k] = $0 } END { for (i = 1; i <= n; i++) print line[order[i]] }' deep.log > deep.new && mv deep.new deep.tsv
awk -F'\t' '{ n++; p += $3; a += $4; b += $5; t += $6; c += $9 } END { printf "%d targets, %d packets, %d fields found, %d shown, %d payloads tried, %d crash tshark\n", n, p, a, b, t, c }' "$work/new"
[ "$(($(wc -l < "$work/new")))" -eq $todo ]
