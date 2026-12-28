#!/bin/sh
# ast.sh UNIT [clang options]: prints clang's JSON tree of a unit (see units.txt) to standard output.
# ast.sh -c UNIT: only checks that the unit parses. ast.sh -n UNIT: prints the command. ast.sh -p UNIT: only the preprocessor.
# ast.sh -l UNIT: the layout (offset of every member, size, alignment) of every record, which the JSON tree does not hold.
C=$(cd "$(dirname "$0")" && pwd)
mode=ast
case $1 in -c) mode=check; shift;; -n) mode=show; shift;; -l) mode=layout; shift;; -p) mode=pre; shift;; esac
u=$1; shift
for d in "$C/gen" "$C/../src" "$C/lib"; do [ -f "$d/$u" ] && f=$(cd "$d" && pwd)/$u && break; done
[ -n "$f" ] || { echo "ast.sh: no such unit: $u" >&2; exit 2; }
line=$(awk -F'\t' -v u="$u" '$1==u {print $2 "\t" $3; exit}' "$C/units.txt" "$C/units.lib.all" 2>/dev/null)
lib=${line%%	*}; extra=${line#*	}
[ -n "$line" ] || { lib=wireshark; extra=; }
case $lib in wireshark) lib=epan;; tool:*|ui|wiretap|wsutil|plugin) lib=wireshark;; esac
eval "set -- $extra \"\$@\""
case $mode in
  show) echo clang "@$C/flags/$lib.rsp" "$@" "$f";;
  check) exec clang ${STRICT--w} "@$C/flags/$lib.rsp" "$@" "$f";;
  layout) exec clang -w "@$C/flags/$lib.rsp" "$@" -Xclang -fdump-record-layouts-complete "$f";;
  pre) exec clang -w "@$C/flags/$lib.rsp" "$@" -E "$f";;
  *) exec clang -w "@$C/flags/$lib.rsp" "$@" -Xclang -ast-dump=json "$f";;
esac
