#!/bin/sh
# put.sh NEW OLD [delete]: brings directory OLD (or file OLD) to the contents of NEW. Others read cenv all the time, so only files
# that differ are touched, each is written beside the old one and moved over it, and "delete" removes what NEW does not have at the end.
n=$1 o=$2; c=0
one() { cmp -s "$1" "$2" && return; mkdir -p "$(dirname "$2")"; cp "$1" "$2.new$$" && mv "$2.new$$" "$2" && echo "  changed $2"; }
if [ -f "$n" ]; then one "$n" "$o"; exit; fi
[ -d "$n" ] || { echo "put.sh: no $n" >&2; exit 1; }
( cd "$n" && find . -type f ) | sed 's/^\.\///' | while IFS= read -r f; do one "$n/$f" "$o/$f"; done
[ "$3" = delete ] && ( cd "$o" && find . -type f ) | sed 's/^\.\///' | while IFS= read -r f; do [ -f "$n/$f" ] || { rm "$o/$f"; echo "  removed $o/$f"; }; done
exit 0
