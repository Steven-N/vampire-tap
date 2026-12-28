#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Fills in cmakeconfig.h.in, ws_version.h.in, and vcs_version.h from port/cenv/MANIFEST.txt
# matching the official Wireshark macOS (arm64) release build.
# tools/config.on names the features that are on; see README.md for how we know.
set -eu
C=$(cd "$(dirname "$0")/.." && pwd); S=$(dirname "$C")/src; W=$C/tmp/stage.c; M=$C/MANIFEST.txt
[ -f "$M" ] || { echo "mkconfig.sh: missing manifest: $M" >&2; exit 1; }

mget() {
  awk -F'\t' -v k="$1" -v n="$2" '$1 == k && $2 == n { print $3; found=1; exit } END { if (!found) exit 1 }' "$M"
}

WS_VER=$(mget upstream wireshark)
IFS=. read -r WS_MAJOR WS_MINOR WS_PATCH <<EOF
$WS_VER
EOF
SS_VER=$(mget config stratoshark_version)
IFS=. read -r SS_MAJOR SS_MINOR SS_PATCH <<EOF
$SS_VER
EOF
PLUGIN_PATH_ID=$(mget config plugin_path_id)
VCS_COMMIT=$(mget config vcs_commit)
WS_VCS=$(mget config wireshark_vcs_version)
SS_VCS=$(mget config stratoshark_vcs_version)
XXHASH_VER=$(mget archive xxhash)
ZLIBNG_VER=$(mget archive zlib-ng)
MINIZIPNG_VER=$(mget config minizipng_version)
SNAPPY_VER=$(mget archive snappy)
MMDB=$(mget config maxminddb_version_define)
[ "$MMDB" = "-" ] && MMDB=""

# Verify Stratoshark and Wireshark VCS strings stay distinct and match the pinned versions.
[ "$WS_VCS" = "v${WS_VER}-0-g${VCS_COMMIT}" ] || {
  echo "mkconfig.sh: WIRESHARK_VCS_VERSION '$WS_VCS' does not match v${WS_VER}-0-g${VCS_COMMIT}" >&2
  exit 1
}
[ "$SS_VCS" = "ssv${SS_VER}-0-g${VCS_COMMIT}" ] || {
  echo "mkconfig.sh: STRATOSHARK_VCS_VERSION '$SS_VCS' does not match ssv${SS_VER}-0-g${VCS_COMMIT}" >&2
  exit 1
}

# Cross-check upstream CMakeLists.txt version numbers when the source tree is present.
if [ -f "$S/CMakeLists.txt" ]; then
  cmget() { sed -n "s/^set *( *$1  *\([0-9][0-9]*\) *)\$/\1/p" "$S/CMakeLists.txt" | head -n 1; }
  cm_ws="$(cmget PROJECT_MAJOR_VERSION).$(cmget PROJECT_MINOR_VERSION).$(cmget PROJECT_PATCH_VERSION)"
  cm_ss="$(cmget STRATOSHARK_MAJOR_VERSION).$(cmget STRATOSHARK_MINOR_VERSION).$(cmget PROJECT_PATCH_VERSION)"
  [ "$cm_ws" = "$WS_VER" ] || { echo "mkconfig.sh: CMakeLists.txt Wireshark version $cm_ws != MANIFEST.txt $WS_VER" >&2; exit 1; }
  [ "$cm_ss" = "$SS_VER" ] || { echo "mkconfig.sh: CMakeLists.txt Stratoshark version $cm_ss != MANIFEST.txt $SS_VER" >&2; exit 1; }
fi

rm -rf "$W"; mkdir -p "$W/gen"; cd "$W" || exit 1
ON=" $(tr '\n' ' ' < "$C/tools/config.on") "
awk -v on="$ON" '
/^#cmakedefine /{ n=$2; if (n=="LUA_INTEGER_SIZE") { print "#define LUA_INTEGER_SIZE 8"; next }
  if (index(on, " " n " ")) { $1="#define"; print } else print "/* #undef " n " */"; next }
{ print }' "$S/cmakeconfig.h.in" | sed \
 -e 's/\$ENV{WIRESHARK_VERSION_EXTRA}//' \
 -e "s/\\\${PROJECT_VERSION}\\\${VERSION_EXTRA}/$WS_VER/" \
 -e "s/\\\${PROJECT_MAJOR_VERSION}/$WS_MAJOR/" \
 -e "s/\\\${PROJECT_MINOR_VERSION}/$WS_MINOR/" \
 -e "s/\\\${PROJECT_PATCH_VERSION}/$WS_PATCH/" \
 -e "s/\\\${STRATOSHARK_VERSION}\\\${VERSION_EXTRA}/$SS_VER/" \
 -e "s/\\\${PLUGIN_PATH_ID}/$PLUGIN_PATH_ID/" \
 -e 's/\${VERSION_FLAVOR}//' \
 -e "s/\\\${MAXMINDDB_VERSION}/$MMDB/" \
 -e "s/\\\${XXHASH_VERSION_STRING}/$XXHASH_VER/" \
 -e "s/\\\${ZLIBNG_VERSION_STRING}/$ZLIBNG_VER/" \
 -e 's/\${MINIZIP_VERSION}//' \
 -e "s/\\\${MINIZIPNG_VERSION}/$MINIZIPNG_VER/" \
 -e "s/\\\${SNAPPY_VERSION}/$SNAPPY_VER/" \
 > gen/config.h
sed \
 -e "s/@PROJECT_MAJOR_VERSION@/$WS_MAJOR/" \
 -e "s/@PROJECT_MINOR_VERSION@/$WS_MINOR/" \
 -e "s/@PROJECT_PATCH_VERSION@/$WS_PATCH/" \
 "$S/ws_version.h.in" > gen/ws_version.h
cat > gen/vcs_version.h <<X
#define WIRESHARK_VCS_VERSION "$WS_VCS"
#define STRATOSHARK_VCS_VERSION "$SS_VCS"
X
cp gen/config.h gen/ws_version.h gen/vcs_version.h .
mkdir -p gen/wsutil
cat > gen/wsutil/path_config.h <<'X'
#define INSTALL_PREFIX  "/usr/local"
#define DATA_DIR        "share"
#define DOC_DIR         "share/doc/wireshark"
#define PLUGIN_DIR      "lib/plugins"
#define EXTCAP_DIR      "libexec/extcap"
#define STRATOSHARK_EXTCAP_DIR  "libexec/extcap"
X
cd "$C" && tools/put.sh "$W" .
