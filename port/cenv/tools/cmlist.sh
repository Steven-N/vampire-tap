#!/bin/sh
# cmlist.sh DIR NAME...: prints the .c, .l and .lemon files of the CMake lists NAME in src/DIR/CMakeLists.txt, one path
# from the top of the source tree per line, in CMake's order.
S=$(cd "$(dirname "$0")/../../src" && pwd); d=$1; shift
for n; do awk -v n="$n" -v d="$d" '
  /^[ \t]*#/ {next}
  $0 ~ "^[ \t]*(set|list|add_lex_files|add_lemon_files)\\(([A-Z_]+[ \t]+)*" n "[ \t]*$" {on=1; next}
  on && /^[ \t]*\)/ {on=0; next}
  on && NF {f=$1; if (f ~ /^#/) next; gsub(/\$\{CMAKE_CURRENT_SOURCE_DIR\}\//, "", f); top=gsub(/\$\{CMAKE_SOURCE_DIR\}\//, "", f);
    if (f ~ /\$/ || f !~ /\.(c|l|lemon)$/) next; print (top || d == "." ? f : d "/" f)}' "$S/$d/CMakeLists.txt"; done
