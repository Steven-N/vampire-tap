#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# From Wireshark's source to src/ws, share/vamptap/image.bin.gz and src/ws/at_of.blood:
#
#   sh port/all.sh          everything. 15 minutes and 3 GB of disk the first time
#   sh port/all.sh link     only links again: after a change to a function written by hand that C calls
#   sh port/all.sh UNIT…    translates these files again (epan/proto.c …) and links
#
# It works in $VT_REF (~/Library/Caches/vampire-tap), where it also puts what it downloads. It needs Apple's or LLVM's clang,
# flex, bison and python3, which runs the generators in Wireshark's own source. How it works: docs/PORT.md, port/cenv/README.md.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
export VT_REF="${VT_REF:-$HOME/Library/Caches/vampire-tap}"
export PORT="$VT_REF/port" VT_RT="$here/src/rt:$here/src/over:$here/src/gui/desk"
parts=$VT_REF/parts
manifest=$here/port/cenv/MANIFEST.txt
SUM=$(awk -F'\t' '$1 == "upstream" && $2 == "wireshark" { print $4; exit }' "$manifest")
URL=$(awk -F'\t' '$1 == "upstream" && $2 == "wireshark" { print $6; exit }' "$manifest")
[ -n "$SUM" ] && [ -n "$URL" ] || { echo "all.sh: missing upstream wireshark entry in $manifest" >&2; exit 1; }

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

sources() {
  [ ! -d "$VT_REF/src" ] || return 0
  mkdir -p "$VT_REF/dl"
  [ -s "$VT_REF/dl/ws.tar.xz" ] || curl -fL -o "$VT_REF/dl/ws.tar.xz" "$URL"
  [ "$(sha256_file "$VT_REF/dl/ws.tar.xz")" = "$SUM" ] || { echo "ws.tar.xz: not the file it was (sha256)" >&2; exit 1; }
  rm -rf "$VT_REF/src.part"
  mkdir "$VT_REF/src.part"
  tar -xf "$VT_REF/dl/ws.tar.xz" -C "$VT_REF/src.part" --strip-components 1
  mv "$VT_REF/src.part" "$VT_REF/src"
}

translator() { (cd "$here/port" && blood build port.main --opt 2 -o "$PORT"); }

# The C as clang has to see it, made in $VT_REF/cenv.
environment() {
  mkdir -p "$VT_REF/cenv"
  cp -R "$here/port/cenv/." "$VT_REF/cenv/"
  sh "$VT_REF/cenv/tools/all.sh"
  cp "$here/port/cenv/window.c" "$VT_REF/cenv/gen/"
}

# The places of the members of C's records, for the code of the window.
places() {
  if ! sh "$VT_REF/cenv/ast.sh" window.c > "$parts/window.json" 2> "$parts/window.err"; then
    cat "$parts/window.err" >&2
    rm -f "$parts/window.json"
    exit 1
  fi
  rm -f "$parts/window.err"
  "$PORT" layout "$parts/window.json" "$here/src/ws/at_of.blood"
  rm "$parts/window.json"
}

link() {
  sed 's|^epan/dissectors/||; s|\.[a-z]*$||; s|[^A-Za-z0-9]|_|g' "$parts/all" > "$parts/units.lst"
  missing=0
  while IFS= read -r u; do
    [ -n "$u" ] || continue
    if [ ! -s "$parts/$u.link" ] || [ ! -s "$parts/$u.blood" ]; then
      printf 'all.sh: missing translated unit before link: %s\n' "$u" >&2
      missing=$((missing + 1))
    fi
  done < "$parts/units.lst"
  if [ "$missing" -gt 0 ]; then
    printf 'all.sh: refusing to link with %d missing unit(s)\n' "$missing" >&2
    exit 1
  fi
  mkdir -p "$here/src/ws" "$here/image"
  "$PORT" link "$parts" "$parts/units.lst" "$here"
  gzip -9 -n -c "$here/image/image.bin" > "$here/share/vamptap/image.bin.gz.part"
  mv "$here/share/vamptap/image.bin.gz.part" "$here/share/vamptap/image.bin.gz"
  mv "$here/image/image.bin" "$here/share/vamptap/image.bin"
  rmdir "$here/image"
}

mkdir -p "$parts" "$here/src/ws"
case ${1:-} in
  '')
    sources
    translator
    environment
    cut -f1 "$VT_REF/cenv/units.txt" > "$parts/all"
    sh "$here/port/run.sh" "$parts" "$parts/all"
    places
    link ;;
  link) translator; link ;;
  *)
    translator
    printf '%s\n' "$@" > "$parts/some"
    sh "$here/port/run.sh" "$parts" "$parts/some"
    link ;;
esac
