#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# unpack.sh: fills lib/ from tools/sources.txt (sha256, file, address). It downloads what dl/ does not have, checks every file,
# unpacks each into its own new folder and applies tools/patches/. A folder that is already in lib/ is left alone.
set -eu
cd "$(dirname "$0")/.." || exit 1
C=$(pwd); mkdir -p dl lib

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  fi
}

while read -r sum f url; do
  [ -n "${sum:-}" ] || continue
  n=${f%.tar.*}
  [ -d "lib/$n" ] && continue
  [ -s "dl/$f" ] || curl -fsSL -o "dl/$f" "$url" || exit 1
  got=$(sha256_file "dl/$f")
  [ "$got" = "$sum" ] || { echo "$f: not the file it was (sha256: got $got, expected $sum)" >&2; exit 1; }
  w=$(mktemp -d "$C/lib/.new.XXXXXX") && tar -xf "dl/$f" -C "$w" --strip-components 1 || { rm -rf "$w"; exit 1; }
  if [ -f "tools/patches/$n.patch" ]; then
    patch -s -d "$w" -p1 < "tools/patches/$n.patch" || { rm -rf "$w"; exit 1; }
  fi
  mv "$w" "lib/$n" && echo "unpacked $n"
done < tools/sources.txt
