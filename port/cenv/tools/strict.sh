#!/bin/sh
# Second opinion on the hand-written headers: warnings that show a wrong prototype, a wrong type width or a missing declaration.
# usage: strict.sh [LIST]   prints the warnings, most frequent first
cd "$(dirname "$0")/.." || exit 1
if [ "$1" = -1 ]; then STRICT= ./ast.sh -c "$2" -fbuiltin -Wno-everything -Wincompatible-pointer-types -Wint-conversion -Wimplicit-function-declaration -Wreturn-type \
  -Wincompatible-library-redeclaration -Wmacro-redefined -Wincompatible-function-pointer-types -Wformat -Wno-error -Wsystem-headers 2>&1 | grep 'warning:\|error:'; exit 0; fi
cut -f1 "${1:-units.txt}" | xargs -P ${JOBS:-10} -n 1 tools/strict.sh -1 > tmp/strict.txt
sed 's/^.*vampire-tap\///' tmp/strict.txt | sort | uniq -c | sort -rn
