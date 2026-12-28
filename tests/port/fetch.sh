#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Downloads public sample captures into the corpus: one connection, a pause after each file, a plain
# User-Agent. What comes is untrusted data: it is unpacked and read, never run.
#
#   sh tests/port/fetch.sh [SOURCE...]     without any: all sources, see below
#
# Each source has its own directory download/SOURCE. Files that captype knows get a second name in cap/SOURCE,
# those with the same content only once. sources.tsv has the address of each one. A source that
# answers 401, 403, 429 or 503 is left alone.
set -u
here=$(cd "$(dirname "$0")" && pwd)
. "$here/lib.sh"
# A file may have this many bytes, and all of download/ this many kilobytes.
BIGGEST=${BIGGEST:-41943040}
ALL=${ALL:-4800000}
PAUSE=${PAUSE:-0.5}
AGENT="Mozilla/5.0 (compatible; capture-fetch/1.0)"
tab=$(printf '\t')

mkdir -p "$CORPUS/download" "$CORPUS/cap" && cd "$CORPUS" || exit 1

# get ADDRESS FILE: status 0 if the file is there, 3 if the site refuses
get() {
  [ ! -s "$2" ] || return 0
  if [ "$(du -sk download | cut -f1)" -gt "$ALL" ]; then echo "download/ is full" >&2; return 3; fi
  code=$(curl -sSL -m 300 --max-filesize "$BIGGEST" --proto '=https,http' -A "$AGENT" -D "$2.head" -o "$2.part" -w '%{http_code}' "$1" 2>> download/errors.txt)
  sleep "$PAUSE"
  later=$(tr -d '\r' < "$2.head" 2> /dev/null | awk 'tolower($1) == "retry-after:" { $1 = ""; s = $0 } END { print s }')
  rm -f "$2.head"
  case $code in
    200)
      # Some addresses give nothing at all.
      [ -s "$2.part" ] || { rm -f "$2.part"; printf 'empty\t%s\n' "$1" >> download/missing.tsv; return 1; }
      mv "$2.part" "$2"; return 0 ;;
    401 | 403 | 429 | 503)
      rm -f "$2.part"
      echo "$1 answers $code, stopping there${later:+ (try again after$later)}" >&2
      return 3 ;;
    *) rm -f "$2.part"; printf '%s\t%s\n' "$code" "$1" >> download/missing.tsv; return 1 ;;
  esac
}

# A name that is safe here, made from a remote one
safe() { printf '%s' "$1" | sed -e 's/%20/_/g' -e 's/%2B/+/g' | LC_ALL=C tr -c 'A-Za-z0-9._+-' '_' | sed 's/^[-.]*//' | cut -c1-120; }

# take SOURCE ADDRESS FILE NAME: puts the file into cap/SOURCE if it is a capture that is not there yet
take() {
  [ -s "$3" ] || return 0
  t_type=$(captype "$3" 2>/dev/null | sed 's/.*: //')
  case $t_type in "" | unknown | mime | m_module | *directory* | *short*) return 0 ;; esac
  t_sum=$(cksum < "$3" | tr ' ' '-')
  if grep -q "^$t_sum$tab" sums.tsv 2>/dev/null; then return 0; fi
  t_name=$(safe "$4")
  [ ! -e "cap/$1/$t_name" ] || t_name=${t_sum%%-*}-$t_name
  mkdir -p "cap/$1"
  ln "$3" "cap/$1/$t_name" 2> /dev/null || cp "$3" "cap/$1/$t_name"
  chmod 644 "cap/$1/$t_name"
  printf '%s\t%s\n' "$t_sum" "$1/$t_name" >> sums.tsv
  printf '%s\t%s\t%s\n' "$1/$t_name" "$t_type" "$2" >> sources.tsv
}

# unpack SOURCE ADDRESS FILE: takes a file, or what is in it
unpack() {
  u_name=$(basename "$3")
  case $u_name in
    *.zip | *.ZIP | *.tar | *.tar.gz | *.tgz | *.tar.bz2 | *.tar.xz | *.7z)
      u_dir=$3.d
      [ -d "$u_dir" ] || { mkdir "$u_dir"
        # bsdtar refuses paths that lead out of the directory.
        tar -xkf "$3" -C "$u_dir" --no-same-owner --no-same-permissions 2>> download/errors.txt < /dev/null; }
      find "$u_dir" -type f -size -40000k | LC_ALL=C sort | while IFS= read -r u_file; do
        take "$1" "$2" "$u_file" "$(basename "$u_file")"
      done ;;
    *.bz2) [ -f "${3%.bz2}" ] || bzip2 -dkc "$3" > "${3%.bz2}" 2>/dev/null; take "$1" "$2" "${3%.bz2}" "${u_name%.bz2}" ;;
    *.xz) [ -f "${3%.xz}" ] || xz -dkc "$3" > "${3%.xz}" 2>/dev/null; take "$1" "$2" "${3%.xz}" "${u_name%.xz}" ;;
    *) take "$1" "$2" "$3" "$u_name" ;;
  esac
}

# links SOURCE < ADDRESSES: gets and takes each
links() {
  mkdir -p "download/$1"
  cat > "download/$1.links"
  while IFS= read -r l_url; do
    l_file=download/$1/$(printf %s "$l_url" | cksum | cut -d' ' -f1)-$(safe "${l_url##*/}")
    get "$l_url" "$l_file" < /dev/null
    case $? in 0) unpack "$1" "$l_url" "$l_file" ;; 3) break ;; esac
  done < "download/$1.links"
  # The addresses that gave no file
  while IFS= read -r l_url; do
    [ -s "download/$1/$(printf %s "$l_url" | cksum | cut -d' ' -f1)-$(safe "${l_url##*/}")" ] || printf '%s\n' "$l_url"
  done < "download/$1.links" > "download/$1.missing"
  echo "$1: $(($(wc -l < "download/$1.missing"))) of $(($(wc -l < "download/$1.links"))) files are missing, see download/$1.missing"
}

# hrefs ADDRESS: the addresses in a page
hrefs() { curl -sSL -m 60 -A "$AGENT" "$1" | grep -o 'href="[^"]*"' | sed -e 's/^href="//' -e 's/"$//' -e 's/&amp;/\&/g'; sleep "$PAUSE"; }

# repository SOURCE OWNER/NAME PATTERN [sparse]: the captures of a repository on GitHub. The whole tree
# comes as one archive, and only those files are taken out of it. "sparse" is for a repository that
# is too large for this: git then asks for these files only, all at once.
repository() {
  r_dir=download/$1
  if [ ! -f "$r_dir.done" ]; then
    rm -rf "$r_dir"
    mkdir -p "$r_dir"
    if [ $# -eq 3 ]; then
      BIGGEST=1500000000 get "https://codeload.github.com/$2/tar.gz/HEAD" "$r_dir.tar.gz" || return 1
      tar -tzf "$r_dir.tar.gz" | awk -v p="$3" '{ s = $0; sub(/^[^\/]*\//, ""); if (tolower($0) ~ p) print s }' > "$r_dir.files"
      # bsdtar refuses paths that lead out of the directory. Its lists are patterns, hence the sed.
      sed 's/[][*?\\]/\\&/g' "$r_dir.files" > "$r_dir.patterns"
      tar -xkzf "$r_dir.tar.gz" -C "$r_dir" --no-same-owner --no-same-permissions -T "$r_dir.patterns" 2>> download/errors.txt
      rm -f "$r_dir.tar.gz"
    else
      get "https://api.github.com/repos/$2/git/trees/HEAD?recursive=1" "$r_dir.json" || return 1
      tr -d '\n' < "$r_dir.json" | awk -v p="$3" -v most="$BIGGEST" -v RS='"path"' '
        match($0, /^: *"[^"]*"/) { path = substr($0, RSTART, RLENGTH); sub(/^: *"/, "", path); sub(/"$/, "", path)
          if ($0 ~ /"type": *"blob"/ && match($0, /"size": *[0-9]+/)) { size = substr($0, RSTART, RLENGTH); gsub(/[^0-9]/, "", size)
            if (tolower(path) ~ p && size + 0 < most) print path } }' > "$r_dir.files"
      # No hooks, no links: only bytes come out of this.
      git -c core.hooksPath=/dev/null clone -q --depth 1 --filter=blob:none --no-checkout "https://github.com/$2" "$r_dir" || return 1
      git -C "$r_dir" config core.hooksPath /dev/null
      git -C "$r_dir" config core.symlinks false
      git -C "$r_dir" config gc.auto 0
      git -C "$r_dir" config core.sparseCheckout true
      sed -e 's/[][*?\\]/\\&/g' -e 's|^|/|' "$r_dir.files" > "$r_dir/.git/info/sparse-checkout"
      git -C "$r_dir" checkout -q HEAD 2>> download/errors.txt || return 1
      sleep "$PAUSE"
    fi
    : > "$r_dir.done"
  fi
  while IFS= read -r r_path; do
    [ -f "$r_dir/$r_path" ] && [ ! -L "$r_dir/$r_path" ] || continue
    r_there=$r_path
    [ $# -gt 3 ] || r_there=${r_path#*/}
    unpack "$1" "https://github.com/$2/blob/HEAD/$r_there" "$r_dir/$r_path"
  done < "$r_dir.files"
}

CAPS='[.](p?cap(ng)?|dmp|dump|snoop|erf|cap|pkt|trc|ntar)([.](gz|xz|bz2|zst|lz4))?$'
fetch() {
  case $1 in
    # This server refuses many files at a time, hence the long pause.
    wiki)
      [ "$PAUSE" != 0.5 ] || PAUSE=30
      for page in SampleCaptures; do hrefs "https://wiki.wireshark.org/$page"; done |
        grep -E '^(https://wiki.wireshark.org)?/uploads/|^https://(wiki.wireshark.org|gitlab.com/wireshark/wireshark)/.*uploads/' |
        sed 's|^/|https://wiki.wireshark.org/|' | awk '!s[$0]++' | links wiki ;;
    automated)
      # Captures that once broke Wireshark. The small ones: there are some of 100 MB.
      hrefs "https://www.wireshark.org/download/automated/captures/" | grep -E '^[A-Za-z0-9][^/?]*$' | grep -vE '[.](err|out|txt)$' |
        sed 's|^|https://www.wireshark.org/download/automated/captures/|' | awk '!s[$0]++' | links automated ;;
    tcpdump) repository tcpdump the-tcpdump-group/tcpdump "^tests/.*$CAPS" ;;
    ndpi) repository ndpi ntop/nDPI "^tests/.*$CAPS" ;;
    zeek) repository zeek zeek/zeek "^testing/btest/traces/.*[.](pcap|pcapng|trace|cap)([.]gz)?$" ;;
    suricata) repository suricata OISF/suricata-verify "^tests/.*$CAPS" ;;
    ics) repository ics automayt/ICS-pcap "$CAPS|[.]zip$" sparse ;;
    icsmaster) repository icsmaster w3h/icsmaster "^pcap/.*$CAPS" sparse ;;
    scapy) repository scapy secdev/scapy "^test/.*$CAPS" ;;
    pcapplusplus) repository pcapplusplus seladb/PcapPlusPlus "^tests/.*$CAPS" ;;
    gopacket) repository gopacket google/gopacket "$CAPS" ;;
    pyshark) repository pyshark KimiNewt/pyshark "$CAPS" ;;
    tshark-dev) repository tshark-dev pocc/tshark.dev "$CAPS" ;;
    *) echo "There is no source $1" >&2; return 1 ;;
  esac
}
[ $# -gt 0 ] || set -- tcpdump ndpi zeek scapy pcapplusplus gopacket suricata pyshark tshark-dev ics icsmaster wiki automated
for source; do
  fetch "$source"
  echo "$source: $(find "cap/$source" -type f 2>/dev/null | wc -l | tr -d ' ') captures, $(du -sk "download/$source" 2>/dev/null | cut -f1) KB downloaded"
done
