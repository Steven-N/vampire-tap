#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# mkwide.sh: writes overlay/overlay.yaml, the files that clang reads in place of others:
# Wireshark's sources with a `long` of 8 bytes (`port widen`), those changed by hand
# (patches/wireshark.patch), and a few written anew (overlay/).
#
# Auto-derives the candidate file list portably (macOS & Linux) from Wireshark's own C units
# and non-Qt headers under $S, with explicit exclusions for files handled separately.
set -eu

C=$(cd "$(dirname "$0")/.." && pwd)
S=$(dirname "$C")/src
O=$C/overlay

LIST_ONLY=0
UNITS_FILE=""
USE_LIST=""

while [ $# -gt 0 ]; do
  case "$1" in
    --list-only) LIST_ONLY=1; shift ;;
    --units) UNITS_FILE=${2:?missing argument for --units}; shift 2 ;;
    --use-list) USE_LIST=${2:?missing argument for --use-list}; shift 2 ;;
    --help|-h)
      cat <<'EOF'
Usage: sh port/cenv/tools/mkwide.sh [--list-only] [--units FILE] [--use-list FILE]
  --list-only     Print auto-derived wide.lst to stdout and exit (no $PORT needed)
  --units FILE    Wireshark units TSV to derive .c list from (default: cenv/units.txt or mkunits.sh --own)
  --use-list FILE Use an explicit wide list instead of auto-deriving
EOF
      exit 0 ;;
    *) echo "mkwide.sh: unknown option: $1" >&2; exit 2 ;;
  esac
done

derive_wide_list() {
  out=$1
  own_tmp=$(mktemp "${TMPDIR:-/tmp}/vt-wide-own.XXXXXX")
  if [ -n "$UNITS_FILE" ]; then
    [ -f "$UNITS_FILE" ] || { rm -f "$own_tmp"; echo "mkwide.sh: units file not found: $UNITS_FILE" >&2; exit 1; }
    awk -F'\t' '$2 ~ /^(wireshark|wiretap|wsutil|ui|plugin|tool:.*)$/ { print $1 }' "$UNITS_FILE" > "$own_tmp"
  elif [ -f "$C/units.txt" ]; then
    awk -F'\t' '$2 ~ /^(wireshark|wiretap|wsutil|ui|plugin|tool:.*)$/ { print $1 }' "$C/units.txt" > "$own_tmp"
  else
    sh "$C/tools/mkunits.sh" --own | cut -f1 > "$own_tmp"
  fi
  {
    while IFS= read -r f; do
      [ -n "$f" ] || continue
      [ -f "$S/$f" ] && printf '%s\n' "$f"
    done < "$own_tmp"
    (cd "$S" && find . -path './ui/qt' -prune -o -type f -name '*.h' -print | sed 's|^\./||')
  } | LC_ALL=C sort -u > "$out"
  rm -f "$own_tmp"
}

if [ "$LIST_ONLY" -eq 1 ]; then
  [ -d "$S" ] || { echo "mkwide.sh: Wireshark source tree not found: $S" >&2; exit 1; }
  tmp_lst=$(mktemp "${TMPDIR:-/tmp}/vt-wide.XXXXXX")
  trap 'rm -f "$tmp_lst"' EXIT
  derive_wide_list "$tmp_lst"
  cat "$tmp_lst"
  exit 0
fi

[ -n "${PORT:-}" ] && [ -x "$PORT" ] || { echo "mkwide.sh: PORT translator not set or not executable: ${PORT:-<unset>}" >&2; exit 1; }
[ -d "$S" ] || { echo "mkwide.sh: Wireshark source tree not found: $S" >&2; exit 1; }

# Stage beside the old ones, then swap into place so concurrent readers never see half-written files.
T=$O/new
rm -rf "$T"
mkdir -p "$T" "$C/tmp"

if [ -n "$USE_LIST" ]; then
  [ -f "$USE_LIST" ] || { echo "mkwide.sh: list file not found: $USE_LIST" >&2; exit 1; }
  cp "$USE_LIST" "$C/tmp/wide.derived.lst"
else
  derive_wide_list "$C/tmp/wide.derived.lst"
fi

grep -vE '^(wsutil/dtoa\.[ch]|wsutil/plugins\.c|wsutil/version_info\.c|epan/exceptions\.h|.*stdckdint.*)$' "$C/tmp/wide.derived.lst" > "$C/tmp/wide.list"
"$PORT" widen "$S" "$T/wide" "$C/tmp/wide.list" > "$T/wide.txt"

# Small hand-maintained changes; a file without `long` is copied into wide/ before patching.
P=$C/tools/patches/wireshark.patch
tab=$(printf '\t')
sed -n "s|^+++ b/\([^${tab}]*\).*|\1|p" "$P" | while IFS= read -r f; do
  [ -n "$f" ] || continue
  if [ ! -e "$T/wide/$f" ]; then
    mkdir -p "$T/wide/$(dirname "$f")"
    cp "$S/$f" "$T/wide/$f"
    printf '  { "type": "directory", "name": "%s/%s", "contents": [ { "type": "file", "name": "%s", "external-contents": "%s/wide/%s" } ] },\n' \
      "$S" "$(dirname "$f")" "$(basename "$f")" "$T" "$f" >> "$T/wide.txt"
  fi
done
patch -s -d "$T/wide" -p1 < "$P"

# Generated Wireshark sources (third-party library sources keep their own `long`).
(cd "$C/gen" && find epan plugins ui wiretap wsutil tshark-tap-register.c -name '*.[chl]' | LC_ALL=C sort) > "$C/tmp/widegen.list"
"$PORT" widen "$C/gen" "$T/widegen" "$C/tmp/widegen.list" >> "$T/wide.txt"

{
  echo '{ "version": 0, "case-sensitive": "true", "roots": ['
  sed "s|$T/|$O/|g" "$T/wide.txt"
  cat <<Y
  { "type": "directory", "name": "$S/epan", "contents": [
    { "type": "file", "name": "exceptions.h", "external-contents": "$O/exceptions.h" } ] },
  { "type": "directory", "name": "$S/wsutil", "contents": [
    { "type": "file", "name": "plugins.c", "external-contents": "$O/plugins.c" },
    { "type": "file", "name": "version_info.c", "external-contents": "$O/version_info.c" } ] } ] }
Y
} > "$T/overlay.yaml"

for f in wide widegen wide.txt overlay.yaml; do
  [ ! -e "$O/$f" ] || mv "$O/$f" "$T/old.$f"
  mv "$T/$f" "$O/$f"
done
rm -rf "$T"
