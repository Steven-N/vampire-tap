#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# port/upgrade.sh: repeatable, isolated Wireshark upgrade & CVE triage pipeline powered by c2blood.
#
# Runs completely in an isolated --work directory (never mutating $VT_REF unless
# explicitly passed as --work) and produces a structured upgrade-report.md.
set -eu

HERE=$(cd "$(dirname "$0")/.." && pwd)
MANIFEST="$HERE/port/cenv/MANIFEST.txt"
REF_DIR="${VT_REF:-$HOME/Library/Caches/vampire-tap}"
C2BLOOD="${C2BLOOD:-c2blood}"

TO_VER=""
TARBALL=""
SRC_DIR=""
URL=""
SHA256=""
WORK_DIR=""
DRY_RUN=0
APPLY=0
KEEP_GOING=0
JOBS="${JOBS:-6}"

usage() {
  cat <<'EOF'
Usage:
  sh port/upgrade.sh --to <VERSION> [--tarball <PATH> | --url <URL> | --src <DIR>] [--sha256 <HEX>] [--dry-run] [--work <DIR>]

Options:
  --to <VERSION>      Target Wireshark version (e.g. 5.0.1, 5.0.2, 5.2.0) [required]
  --tarball <PATH>    Local Wireshark source tarball (.tar.xz/.tar.gz/.tar.bz2)
  --url <URL>         Download URL for Wireshark source tarball
                      (default: https://www.wireshark.org/download/src/all-versions/wireshark-<VERSION>.tar.xz)
  --src <DIR>         Use an existing unpacked Wireshark source tree (read-only)
  --sha256 <HEX>      Expected SHA-256 hex digest of the tarball
  --work <DIR>        Isolated work directory (default: mktemp -d in ${TMPDIR:-/tmp})
                      Never clobbers $VT_REF unless explicitly pointed there.
  --ref <DIR>         Read-only reference cache for cached archives/inventory
                      (default: ${VT_REF:-$HOME/Library/Caches/vampire-tap}; never written to)
  --c2blood <PATH>    Path to c2blood binary (default: ${C2BLOOD:-c2blood})
  --jobs <N>          Parallel workers for translation/checks (default: ${JOBS:-6})
  --dry-run           Run preflight, source verification, config/unit/wide/needed
                      derivation, patch compatibility check, and write upgrade-report.md
                      without translating or modifying the repo
  --keep-going        Continue writing upgrade-report.md even if patching, translation,
                      or linking fails (exits non-zero after writing the report)
  --apply             After a full (non-dry-run) link succeeds, sync staged src/ws/*.blood,
                      image.bin.gz, wide.lst, and MANIFEST.txt into the repository working tree
  --help, -h          Show this help and exit 0
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --to) TO_VER=${2:?missing argument for --to}; shift 2 ;;
    --tarball) TARBALL=${2:?missing argument for --tarball}; shift 2 ;;
    --url) URL=${2:?missing argument for --url}; shift 2 ;;
    --src) SRC_DIR=${2:?missing argument for --src}; shift 2 ;;
    --sha256) SHA256=${2:?missing argument for --sha256}; shift 2 ;;
    --work) WORK_DIR=${2:?missing argument for --work}; shift 2 ;;
    --ref) REF_DIR=${2:?missing argument for --ref}; shift 2 ;;
    --c2blood) C2BLOOD=${2:?missing argument for --c2blood}; shift 2 ;;
    --jobs) JOBS=${2:?missing argument for --jobs}; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --keep-going) KEEP_GOING=1; shift ;;
    --apply) APPLY=1; shift ;;
    --help|-h) usage; exit 0 ;;
    *) echo "upgrade.sh: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[ -n "$TO_VER" ] || { echo "upgrade.sh: --to <VERSION> is required" >&2; usage >&2; exit 2; }
case "$TO_VER" in
  [0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "upgrade.sh: invalid --to version '$TO_VER' (expected MAJOR.MINOR.PATCH)" >&2; exit 2 ;;
esac

src_modes=0
[ -n "$TARBALL" ] && src_modes=$((src_modes + 1))
[ -n "$URL" ] && src_modes=$((src_modes + 1))
[ -n "$SRC_DIR" ] && src_modes=$((src_modes + 1))
if [ "$src_modes" -gt 1 ]; then
  echo "upgrade.sh: specify at most one of --tarball, --url, or --src" >&2
  exit 2
fi

C2BLOOD_BIN=""
if [ "$DRY_RUN" -eq 0 ]; then
  C2BLOOD_BIN=$(command -v "$C2BLOOD" 2>/dev/null || true)
  [ -n "$C2BLOOD_BIN" ] && [ -x "$C2BLOOD_BIN" ] || {
    echo "upgrade.sh: c2blood not found or not executable: $C2BLOOD" >&2
    exit 1
  }
fi

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  fi
}

mget() {
  awk -F'\t' -v k="$1" -v n="$2" '$1 == k && $2 == n { print $3; found=1; exit } END { if (!found) exit 1 }' "$MANIFEST"
}

cmget() {
  sed -n "s/^set *( *$2  *\([0-9][0-9]*\) *)\$/\1/p" "$1/CMakeLists.txt" | head -n 1
}

unit_to_name() {
  sed 's|^epan/dissectors/||; s|\.[a-z]*$||; s|[^A-Za-z0-9]|_|g'
}

# Create isolated work directory (never writes to $REF_DIR unless explicitly passed as --work).
if [ -z "$WORK_DIR" ]; then
  TDIR=${TMPDIR:-/tmp}
  WORK_DIR=$(mktemp -d "${TDIR%/}/vt-upgrade.XXXXXX")
else
  mkdir -p "$WORK_DIR"
  WORK_DIR=$(cd "$WORK_DIR" && pwd)
fi

mkdir -p "$WORK_DIR/dl" "$WORK_DIR/parts" "$WORK_DIR/tmp" "$WORK_DIR/stage-pkg/src/ws"

BASELINE_VER=$(mget upstream wireshark)
BASELINE_SHA=$(awk -F'\t' '$1 == "upstream" && $2 == "wireshark" { print $4; exit }' "$MANIFEST")
MODE_LABEL="full"
[ "$DRY_RUN" -eq 1 ] && MODE_LABEL="dry-run"

echo "==> upgrade.sh: Wireshark $BASELINE_VER -> $TO_VER ($MODE_LABEL)"
echo "    work: $WORK_DIR"
[ -n "$C2BLOOD_BIN" ] && echo "    c2blood: $C2BLOOD_BIN"

# ---------------------------------------------------------------------------
# 1. Validate toolchain & manifest
# ---------------------------------------------------------------------------
echo "==> [1/4] Validating toolchain & manifest (check-manifest.sh --env)"
sh "$HERE/port/cenv/tools/check-manifest.sh" --env > "$WORK_DIR/manifest-check.txt"
cat "$WORK_DIR/manifest-check.txt"

# ---------------------------------------------------------------------------
# 2. Acquire, verify SHA-256, and unpack Wireshark source
# ---------------------------------------------------------------------------
echo "==> [2/4] Preparing Wireshark $TO_VER source tree"
SRC_LABEL=""
ACTUAL_SHA="-"
SHA_STATUS="not-applicable (pre-unpacked source)"

if [ -n "$SRC_DIR" ]; then
  [ -d "$SRC_DIR" ] && [ -f "$SRC_DIR/CMakeLists.txt" ] || {
    echo "upgrade.sh: --src does not look like a Wireshark source tree: $SRC_DIR" >&2
    exit 1
  }
  SRC_ABS=$(cd "$SRC_DIR" && pwd)
  rm -rf "$WORK_DIR/src"
  ln -s "$SRC_ABS" "$WORK_DIR/src"
  SRC_LABEL="source dir $SRC_ABS (read-only)"
elif [ -n "$TARBALL" ]; then
  [ -f "$TARBALL" ] || { echo "upgrade.sh: tarball not found: $TARBALL" >&2; exit 1; }
  ACTUAL_SHA=$(sha256_file "$TARBALL")
  EXPECTED_SHA="$SHA256"
  if [ -z "$EXPECTED_SHA" ] && [ "$TO_VER" = "$BASELINE_VER" ]; then
    EXPECTED_SHA="$BASELINE_SHA"
  fi
  if [ -n "$EXPECTED_SHA" ]; then
    if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
      echo "upgrade.sh: SHA-256 mismatch for $TARBALL" >&2
      echo "  expected: $EXPECTED_SHA" >&2
      echo "  actual:   $ACTUAL_SHA" >&2
      exit 1
    fi
    SHA_STATUS="verified ($ACTUAL_SHA)"
  else
    SHA_STATUS="computed ($ACTUAL_SHA; pass --sha256 to enforce)"
  fi
  rm -rf "$WORK_DIR/src" "$WORK_DIR/src.part"
  mkdir -p "$WORK_DIR/src.part"
  tar -xf "$TARBALL" -C "$WORK_DIR/src.part" --strip-components 1
  mv "$WORK_DIR/src.part" "$WORK_DIR/src"
  SRC_LABEL="tarball $TARBALL"
else
  # Neither --src nor --tarball provided.
  if [ -z "$URL" ] && [ "$DRY_RUN" -eq 1 ] && [ -f "$REF_DIR/src/CMakeLists.txt" ]; then
    ref_ws="$(cmget "$REF_DIR/src" PROJECT_MAJOR_VERSION).$(cmget "$REF_DIR/src" PROJECT_MINOR_VERSION).$(cmget "$REF_DIR/src" PROJECT_PATCH_VERSION)"
    if [ "$ref_ws" = "$TO_VER" ]; then
      rm -rf "$WORK_DIR/src"
      ln -s "$REF_DIR/src" "$WORK_DIR/src"
      SRC_LABEL="read-only ref tree $REF_DIR/src (auto-selected for --dry-run)"
    fi
  fi
  if [ ! -e "$WORK_DIR/src" ]; then
    DL_URL=${URL:-https://www.wireshark.org/download/src/all-versions/wireshark-${TO_VER}.tar.xz}
    DL_FILE="$WORK_DIR/dl/wireshark-${TO_VER}.tar.xz"
    if [ ! -s "$DL_FILE" ]; then
      echo "    downloading $DL_URL"
      curl -fL -o "$DL_FILE" "$DL_URL"
    fi
    ACTUAL_SHA=$(sha256_file "$DL_FILE")
    EXPECTED_SHA="$SHA256"
    if [ -z "$EXPECTED_SHA" ] && [ "$TO_VER" = "$BASELINE_VER" ]; then
      EXPECTED_SHA="$BASELINE_SHA"
    fi
    if [ -n "$EXPECTED_SHA" ]; then
      if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
        echo "upgrade.sh: SHA-256 mismatch for $DL_FILE" >&2
        echo "  expected: $EXPECTED_SHA" >&2
        echo "  actual:   $ACTUAL_SHA" >&2
        exit 1
      fi
      SHA_STATUS="verified ($ACTUAL_SHA)"
    else
      SHA_STATUS="computed ($ACTUAL_SHA; pass --sha256 to enforce)"
    fi
    rm -rf "$WORK_DIR/src" "$WORK_DIR/src.part"
    mkdir -p "$WORK_DIR/src.part"
    tar -xf "$DL_FILE" -C "$WORK_DIR/src.part" --strip-components 1
    mv "$WORK_DIR/src.part" "$WORK_DIR/src"
    SRC_LABEL="url $DL_URL"
  fi
fi

# Cross-check unpacked Wireshark & Stratoshark versions in CMakeLists.txt
[ -f "$WORK_DIR/src/CMakeLists.txt" ] || { echo "upgrade.sh: unpacked source lacks CMakeLists.txt" >&2; exit 1; }
CM_WS_MAJOR=$(cmget "$WORK_DIR/src" PROJECT_MAJOR_VERSION)
CM_WS_MINOR=$(cmget "$WORK_DIR/src" PROJECT_MINOR_VERSION)
CM_WS_PATCH=$(cmget "$WORK_DIR/src" PROJECT_PATCH_VERSION)
CM_WS_VER="${CM_WS_MAJOR}.${CM_WS_MINOR}.${CM_WS_PATCH}"
CM_SS_MAJOR=$(cmget "$WORK_DIR/src" STRATOSHARK_MAJOR_VERSION)
CM_SS_MINOR=$(cmget "$WORK_DIR/src" STRATOSHARK_MINOR_VERSION)
CM_SS_VER="${CM_SS_MAJOR}.${CM_SS_MINOR}.${CM_WS_PATCH}"
if [ "$CM_WS_VER" != "$TO_VER" ]; then
  echo "upgrade.sh: source CMakeLists.txt version ($CM_WS_VER) != --to ($TO_VER)" >&2
  exit 1
fi
echo "    verified source tree: Wireshark $CM_WS_VER, Stratoshark $CM_SS_VER ($SHA_STATUS)"

# ---------------------------------------------------------------------------
# 3. Stage isolated cenv, regenerate config/units/wide/needed (+ translate/link)
# ---------------------------------------------------------------------------
echo "==> [3/4] Staging isolated cenv, regenerating config/units/wide/needed"
rm -rf "$WORK_DIR/cenv"
mkdir -p "$WORK_DIR/cenv"
cp -R "$HERE/port/cenv/." "$WORK_DIR/cenv/"

# Update the staged copy of MANIFEST.txt to reflect the target version for mkconfig.sh.
if [ "$TO_VER" != "$BASELINE_VER" ]; then
  PLUGIN_ID="${CM_WS_MAJOR}-${CM_WS_MINOR}"
  NEW_COMMIT="upgrade"
  awk -F'\t' -v OFS='\t' \
    -v ws="$TO_VER" -v ss="$CM_SS_VER" -v pid="$PLUGIN_ID" -v sha="$ACTUAL_SHA" -v cm="$NEW_COMMIT" '
    $1 == "upstream" && $2 == "wireshark" { $3 = ws; if (sha != "-") $4 = sha; $5 = "wireshark-" ws ".tar.xz"; $6 = "https://www.wireshark.org/download/src/all-versions/wireshark-" ws ".tar.xz" }
    $1 == "config" && $2 == "stratoshark_version" { $3 = ss }
    $1 == "config" && $2 == "plugin_path_id" { $3 = pid }
    $1 == "config" && $2 == "vcs_commit" { $3 = cm }
    $1 == "config" && $2 == "wireshark_vcs_version" { $3 = "v" ws "-0-g" cm }
    $1 == "config" && $2 == "stratoshark_vcs_version" { $3 = "ssv" ss "-0-g" cm }
    { print }
  ' "$WORK_DIR/cenv/MANIFEST.txt" > "$WORK_DIR/cenv/MANIFEST.txt.tmp"
  mv "$WORK_DIR/cenv/MANIFEST.txt.tmp" "$WORK_DIR/cenv/MANIFEST.txt"
fi

# 3a. Regenerate config.h, ws_version.h, vcs_version.h, gen/wsutil/path_config.h
sh "$WORK_DIR/cenv/tools/mkconfig.sh" > "$WORK_DIR/mkconfig.log"

# 3b. Dry-run wireshark.patch compatibility check on isolated file copies (never touches $WORK_DIR/src)
PATCH_FILE="$WORK_DIR/cenv/tools/patches/wireshark.patch"
PATCH_TMP="$WORK_DIR/tmp/patch-check"
rm -rf "$PATCH_TMP"; mkdir -p "$PATCH_TMP"
: > "$WORK_DIR/patch-check.log"
tab=$(printf '\t')
sed -n "s|^+++ b/\([^${tab}]*\).*|\1|p" "$PATCH_FILE" | while IFS= read -r f; do
  [ -n "$f" ] || continue
  if [ -f "$WORK_DIR/src/$f" ]; then
    mkdir -p "$PATCH_TMP/$(dirname "$f")"
    cp "$WORK_DIR/src/$f" "$PATCH_TMP/$f"
  else
    printf 'missing target file: %s\n' "$f" >> "$WORK_DIR/patch-check.log"
  fi
done
PATCH_STATUS="clean"
if [ -s "$WORK_DIR/patch-check.log" ]; then
  PATCH_STATUS="conflict (missing target files)"
elif patch --dry-run -d "$PATCH_TMP" -p1 < "$PATCH_FILE" > "$WORK_DIR/patch-check.log" 2>&1; then
  PATCH_STATUS="clean"
else
  PATCH_STATUS="conflict (see patch-check.log)"
fi
echo "    config regenerated; wireshark.patch check: $PATCH_STATUS"

# 3c. Derive Wireshark own C units & wide.lst
sh "$WORK_DIR/cenv/tools/mkunits.sh" --own > "$WORK_DIR/units.own.txt"
OWN_COUNT=$(wc -l < "$WORK_DIR/units.own.txt" | tr -d ' ')
sh "$WORK_DIR/cenv/tools/mkwide.sh" --list-only --units "$WORK_DIR/units.own.txt" > "$WORK_DIR/wide.derived.lst"
WIDE_COUNT=$(wc -l < "$WORK_DIR/wide.derived.lst" | tr -d ' ')
LC_ALL=C sort -u "$HERE/port/cenv/tools/wide.lst" > "$WORK_DIR/wide.baseline.lst"
LC_ALL=C comm -13 "$WORK_DIR/wide.baseline.lst" "$WORK_DIR/wide.derived.lst" > "$WORK_DIR/wide.added.txt"
LC_ALL=C comm -23 "$WORK_DIR/wide.baseline.lst" "$WORK_DIR/wide.derived.lst" > "$WORK_DIR/wide.removed.txt"
WIDE_ADDED=$(wc -l < "$WORK_DIR/wide.added.txt" | tr -d ' ')
WIDE_REMOVED=$(wc -l < "$WORK_DIR/wide.removed.txt" | tr -d ' ')
echo "    derived $OWN_COUNT Wireshark own C units, $WIDE_COUNT wide.lst files (+$WIDE_ADDED/-$WIDE_REMOVED vs repo)"

# 3d. Checked-in src/ws unit inventory
(cd "$HERE/src/ws" && ls *.blood 2>/dev/null | sed 's/\.blood$//' | grep -Ev '^(at|at_of|f|g|missing|bind[0-9]*|call[0-9]*)$' | LC_ALL=C sort -u) > "$WORK_DIR/repo.ws.units.txt"
REPO_WS_TOTAL=$(ls "$HERE/src/ws"/*.blood 2>/dev/null | wc -l | tr -d ' ')
REPO_WS_UNITS=$(wc -l < "$WORK_DIR/repo.ws.units.txt" | tr -d ' ')

NEEDED_SUMMARY="not run"
LIB_COUNT=0
TRANSLATE_STATUS="skipped (--dry-run)"
LAYOUT_STATUS="skipped (--dry-run)"
LINK_STATUS="skipped (--dry-run)"
LINK_SUMMARY=""
WS_ADDED=0
WS_REMOVED=0
WS_MODIFIED=0
WS_UNCHANGED=0
IMAGE_BYTES="-"
UNRESOLVED_COUNT=0
DUPLICATE_COUNT=0
TYPE_ERR_COUNT=0
STAGE_FAILED=0

if [ "$DRY_RUN" -eq 1 ]; then
  # Read-only reachability check using available reference data without mutating $REF_DIR.
  if [ -f "$REF_DIR/cenv/units.lib.all" ]; then
    if [ "$TO_VER" = "$BASELINE_VER" ] && [ -d "$REF_DIR/cenv/inventory/raw" ]; then
      NEEDED_OUT=$(sh "$WORK_DIR/cenv/tools/needed.sh" \
        --raw "$REF_DIR/cenv/inventory/raw" \
        --units-own "$WORK_DIR/units.own.txt" \
        --units-lib-all "$REF_DIR/cenv/units.lib.all" \
        --out "$WORK_DIR/units.lib" 2>&1)
      NEEDED_SUMMARY=$(printf '%s\n' "$NEEDED_OUT" | grep 'needed\.sh (' | tail -n 1)
    else
      NEEDED_OUT=$(sh "$WORK_DIR/cenv/tools/needed.sh" \
        --ws "$HERE/src/ws" \
        --units-own "$WORK_DIR/units.own.txt" \
        --units-lib-all "$REF_DIR/cenv/units.lib.all" \
        --out "$WORK_DIR/units.lib" 2>&1)
      NEEDED_SUMMARY=$(printf '%s\n' "$NEEDED_OUT" | grep 'needed\.sh (' | tail -n 1)
    fi
    LIB_COUNT=$(wc -l < "$WORK_DIR/units.lib" | tr -d ' ')
    { cut -f1 "$WORK_DIR/units.own.txt"; cut -f1 "$WORK_DIR/units.lib"; } | unit_to_name | LC_ALL=C sort -u > "$WORK_DIR/target.ws.units.txt"
  else
    NEEDED_SUMMARY="skipped (--dry-run without cached units.lib.all in $REF_DIR/cenv)"
    cut -f1 "$WORK_DIR/units.own.txt" | unit_to_name | LC_ALL=C sort -u > "$WORK_DIR/target.ws.units.txt"
  fi
  echo "    reachability: $NEEDED_SUMMARY"
else
  # Full upgrade run inside $WORK_DIR (never mutating $REF_DIR or repo unless --apply).
  PORT_BIN="$WORK_DIR/port"
  echo "    building port widener -> $PORT_BIN"
  (cd "$HERE/port" && blood build port.main --opt 2 -o "$PORT_BIN")

  # Seed read-only third-party download cache via symlinks if present in $REF_DIR/cenv/dl.
  if [ -d "$REF_DIR/cenv/dl" ]; then
    mkdir -p "$WORK_DIR/cenv/dl"
    for f in "$REF_DIR/cenv/dl"/*; do
      [ -f "$f" ] || continue
      ln -sf "$f" "$WORK_DIR/cenv/dl/$(basename "$f")"
    done
  fi

  export PORT="$PORT_BIN"
  export C2BLOOD="$C2BLOOD_BIN"
  export VT_RT="$HERE/src/rt:$HERE/src/over:$HERE/src/gui/desk"
  export CENV="$WORK_DIR/cenv"
  export JOBS

  echo "    running cenv toolchain (unpack, mklibheaders, mkflags, gen, mklibunits, mkunits, mkwide)"
  sh "$WORK_DIR/cenv/tools/unpack.sh"
  sh "$WORK_DIR/cenv/tools/mklibheaders.sh"
  sh "$WORK_DIR/cenv/tools/mkflags.sh"
  sh "$WORK_DIR/cenv/tools/gen.sh"
  sh "$WORK_DIR/cenv/tools/mklibunits.sh"
  sh "$WORK_DIR/cenv/tools/mkunits.sh"
  if ! sh "$WORK_DIR/cenv/tools/mkwide.sh" > "$WORK_DIR/mkwide.log" 2>&1; then
    cat "$WORK_DIR/mkwide.log" >&2
    STAGE_FAILED=1
    TRANSLATE_STATUS="skipped (mkwide.sh failed)"
    LAYOUT_STATUS="skipped (mkwide.sh failed)"
    LINK_STATUS="skipped (mkwide.sh failed)"
    cut -f1 "$WORK_DIR/units.own.txt" | unit_to_name | LC_ALL=C sort -u > "$WORK_DIR/target.ws.units.txt"
    [ "$KEEP_GOING" -eq 1 ] || exit 1
  fi

  if [ "$STAGE_FAILED" -eq 0 ]; then
    echo "    computing reachable library units via needed.sh --scan"
    NEEDED_OUT=$(sh "$WORK_DIR/cenv/tools/needed.sh" --scan --jobs "$JOBS" --out "$WORK_DIR/cenv/units.lib" 2>&1)
    NEEDED_SUMMARY=$(printf '%s\n' "$NEEDED_OUT" | grep 'needed\.sh (' | tail -n 1)
    cp "$WORK_DIR/cenv/units.lib" "$WORK_DIR/units.lib"
    LIB_COUNT=$(wc -l < "$WORK_DIR/units.lib" | tr -d ' ')
    sh "$WORK_DIR/cenv/tools/mkunits.sh"
    sh "$WORK_DIR/cenv/tools/check.sh"

    # Translate every unit via c2blood (port/run.sh exits non-zero on any clang or c2blood error)
    cut -f1 "$WORK_DIR/cenv/units.txt" > "$WORK_DIR/parts/all"
    TOTAL_UNITS=$(wc -l < "$WORK_DIR/parts/all" | tr -d ' ')
    unit_to_name < "$WORK_DIR/parts/all" > "$WORK_DIR/parts/units.lst"
    LC_ALL=C sort -u "$WORK_DIR/parts/units.lst" > "$WORK_DIR/target.ws.units.txt"
    echo "    translating $TOTAL_UNITS units via port/run.sh + c2blood (JOBS=$JOBS)"
    if sh "$HERE/port/run.sh" "$WORK_DIR/parts" "$WORK_DIR/parts/all" > "$WORK_DIR/translate.log" 2>&1; then
      TRANSLATE_STATUS="ok ($TOTAL_UNITS units translated)"
    else
      cat "$WORK_DIR/translate.log" >&2
      TRANSLATE_STATUS="failed (see translate.log)"
      STAGE_FAILED=1
      [ "$KEEP_GOING" -eq 1 ] || exit 1
    fi

    # Generate at_of.blood via c2blood layout
    cp "$HERE/port/cenv/window.c" "$WORK_DIR/cenv/gen/"
    if sh "$WORK_DIR/cenv/ast.sh" window.c > "$WORK_DIR/parts/window.json" 2> "$WORK_DIR/layout.log" && \
       "$C2BLOOD_BIN" layout "$WORK_DIR/parts/window.json" "$WORK_DIR/stage-pkg/src/ws/at_of.blood" --ns ws.at_of --unsigned-enums >> "$WORK_DIR/layout.log" 2>&1; then
      LAYOUT_STATUS="ok"
    else
      cat "$WORK_DIR/layout.log" >&2
      LAYOUT_STATUS="failed (see layout.log)"
      STAGE_FAILED=1
      [ "$KEEP_GOING" -eq 1 ] || exit 1
    fi
    rm -f "$WORK_DIR/parts/window.json"

    # Link into isolated stage-pkg via c2blood link (only when all units translated)
    if [ "$STAGE_FAILED" -eq 0 ]; then
      echo "    linking $TOTAL_UNITS units via c2blood link"
      PIN_DIRS=$(find "$HERE/src" -type d -not -path "$HERE/src/ws" -not -path "$HERE/src/ws/*" | LC_ALL=C sort | paste -sd: -):$HERE/tests
      if C2BLOOD_RUNTIME="$VT_RT" C2BLOOD_NEEDS="rt.Os,std.tasks.Tasks" \
        "$C2BLOOD_BIN" link "$WORK_DIR/parts" "$WORK_DIR/parts/units.lst" "$WORK_DIR/stage-pkg/src/ws" \
        --gen-ns ws \
        --max-static 268435456 \
        --allow-native-overrides \
        --relaxed-call-shapes \
        --pin-dir "$PIN_DIRS" \
        --prune-delivered \
        --keep-file at_of.blood > "$WORK_DIR/link.log" 2>&1; then
        LINK_STATUS="ok"
        LINK_SUMMARY=$(tail -n 1 "$WORK_DIR/link.log")
        echo "    $LINK_SUMMARY"
      else
        cat "$WORK_DIR/link.log" >&2
        LINK_STATUS="failed (see link.log)"
        STAGE_FAILED=1
        UNRESOLVED_COUNT=$(grep -c '^E_LINK_UNRESOLVED:' "$WORK_DIR/link.log" || true)
        DUPLICATE_COUNT=$(grep -c '^E_LINK_DUPLICATE:' "$WORK_DIR/link.log" || true)
        TYPE_ERR_COUNT=$(grep -c '^E_LINK_TYPE:' "$WORK_DIR/link.log" || true)
        [ "$KEEP_GOING" -eq 1 ] || exit 1
      fi
    else
      LINK_STATUS="skipped (translation or layout failed)"
    fi
  fi

  if [ "$STAGE_FAILED" -eq 0 ]; then
    IMAGE_BYTES=$(wc -c < "$WORK_DIR/parts/linked/image.bin" | tr -d ' ')

    # Diff generated src/ws/*.blood against checked-in $HERE/src/ws/*.blood
    python3 -I - "$HERE/src/ws" "$WORK_DIR/stage-pkg/src/ws" "$WORK_DIR/ws-diff.txt" <<'PYEOF'
import filecmp, os, sys
old_dir, new_dir, out_path = sys.argv[1:4]
old_f = {f for f in os.listdir(old_dir) if f.endswith(".blood")}
new_f = {f for f in os.listdir(new_dir) if f.endswith(".blood")}
added = sorted(new_f - old_f)
removed = sorted(old_f - new_f)
modified, unchanged = [], []
for f in sorted(old_f & new_f):
    if filecmp.cmp(os.path.join(old_dir, f), os.path.join(new_dir, f), shallow=False):
        unchanged.append(f)
    else:
        modified.append(f)
with open(out_path, "w") as out:
    out.write(f"added={len(added)}\nremoved={len(removed)}\nmodified={len(modified)}\nunchanged={len(unchanged)}\n")
    for f in added[:50]: out.write(f"+ {f}\n")
    for f in removed[:50]: out.write(f"- {f}\n")
    for f in modified[:50]: out.write(f"~ {f}\n")
PYEOF
    WS_ADDED=$(sed -n 's/^added=//p' "$WORK_DIR/ws-diff.txt")
    WS_REMOVED=$(sed -n 's/^removed=//p' "$WORK_DIR/ws-diff.txt")
    WS_MODIFIED=$(sed -n 's/^modified=//p' "$WORK_DIR/ws-diff.txt")
    WS_UNCHANGED=$(sed -n 's/^unchanged=//p' "$WORK_DIR/ws-diff.txt")

    if [ "$APPLY" -eq 1 ]; then
      echo "    --apply: syncing staged src/ws and image.bin.gz into $HERE"
      sh "$WORK_DIR/cenv/tools/put.sh" "$WORK_DIR/stage-pkg/src/ws" "$HERE/src/ws" delete
      gzip -9 -n -c "$WORK_DIR/parts/linked/image.bin" > "$HERE/share/vamptap/image.bin.gz.part"
      mv "$HERE/share/vamptap/image.bin.gz.part" "$HERE/share/vamptap/image.bin.gz"
      cp "$WORK_DIR/parts/linked/image.bin" "$HERE/share/vamptap/image.bin"
      if [ "$WIDE_ADDED" -gt 0 ] || [ "$WIDE_REMOVED" -gt 0 ]; then
        cp "$WORK_DIR/wide.derived.lst" "$HERE/port/cenv/tools/wide.lst"
      fi
      if [ "$TO_VER" != "$BASELINE_VER" ]; then
        cp "$WORK_DIR/cenv/MANIFEST.txt" "$HERE/port/cenv/MANIFEST.txt"
      fi
    fi
  fi
fi

# Compare C unit inventories (target units vs checked-in repo src/ws units)
if [ -f "$WORK_DIR/units.lib" ]; then
  LC_ALL=C comm -13 "$WORK_DIR/repo.ws.units.txt" "$WORK_DIR/target.ws.units.txt" > "$WORK_DIR/units.added.txt"
  LC_ALL=C comm -23 "$WORK_DIR/repo.ws.units.txt" "$WORK_DIR/target.ws.units.txt" > "$WORK_DIR/units.removed.txt"
  UNIT_COMPARE_SCOPE="Wireshark own + reachable library units"
else
  : > "$WORK_DIR/units.added.txt"
  : > "$WORK_DIR/units.removed.txt"
  while IFS= read -r u; do
    grep -qx "$u" "$WORK_DIR/repo.ws.units.txt" || printf '%s\n' "$u" >> "$WORK_DIR/units.added.txt"
  done < "$WORK_DIR/target.ws.units.txt"
  UNIT_COMPARE_SCOPE="Wireshark own units only (no cached units.lib.all)"
fi
UNITS_ADDED=$(wc -l < "$WORK_DIR/units.added.txt" | tr -d ' ')
UNITS_REMOVED=$(wc -l < "$WORK_DIR/units.removed.txt" | tr -d ' ')

# ---------------------------------------------------------------------------
# 4. Write structured upgrade triage report (upgrade-report.md)
# ---------------------------------------------------------------------------
REPORT="$WORK_DIR/upgrade-report.md"
echo "==> [4/4] Writing upgrade triage report -> $REPORT"
{
  cat <<EOF
# Wireshark Upgrade Triage Report ($BASELINE_VER -> $TO_VER)

- **Mode:** \`$MODE_LABEL\`
- **Baseline version (MANIFEST.txt):** \`$BASELINE_VER\`
- **Target version:** \`$TO_VER\` (Stratoshark \`$CM_SS_VER\`)
- **Source:** $SRC_LABEL
- **Tarball SHA-256:** $SHA_STATUS
- **Translator:** \`${C2BLOOD_BIN:-$C2BLOOD}\`
- **Work directory:** \`$WORK_DIR\`
- **Config headers:** regenerated (\`$WORK_DIR/cenv/gen/config.h\`, \`ws_version.h\`, \`vcs_version.h\`)
- **\`wireshark.patch\` dry-run:** \`$PATCH_STATUS\`
- **Translation (\`port/run.sh\` + \`c2blood unit\`):** $TRANSLATE_STATUS
- **Layout (\`c2blood layout\`):** $LAYOUT_STATUS
- **Linking (\`c2blood link\`):** $LINK_STATUS

## 1. Toolchain & Manifest Check

\`\`\`
$(cat "$WORK_DIR/manifest-check.txt")
\`\`\`

## 2. C Unit & Widening Inventory Delta

- **Comparison scope:** $UNIT_COMPARE_SCOPE
- **Target Wireshark own C units:** $OWN_COUNT
- **Target reachable library units (\`needed.sh\`):** $LIB_COUNT ($NEEDED_SUMMARY)
- **Derived \`wide.lst\` entries:** $WIDE_COUNT (+$WIDE_ADDED / -$WIDE_REMOVED vs checked-in \`port/cenv/tools/wide.lst\`)
- **C units added vs repo \`src/ws\`:** $UNITS_ADDED
- **C units removed vs repo \`src/ws\`:** $UNITS_REMOVED
EOF

  if [ "$PATCH_STATUS" != "clean" ] && [ -s "$WORK_DIR/patch-check.log" ]; then
    echo ""
    echo "### \`wireshark.patch\` Conflicts"
    echo '```'
    head -n 80 "$WORK_DIR/patch-check.log"
    echo '```'
  fi
  if [ "$UNITS_ADDED" -gt 0 ]; then
    echo ""
    echo "### Added C Units (first 50)"
    echo '```'
    head -n 50 "$WORK_DIR/units.added.txt"
    echo '```'
  fi
  if [ "$UNITS_REMOVED" -gt 0 ]; then
    echo ""
    echo "### Removed C Units (first 50)"
    echo '```'
    head -n 50 "$WORK_DIR/units.removed.txt"
    echo '```'
  fi
  if [ "$WIDE_ADDED" -gt 0 ] || [ "$WIDE_REMOVED" -gt 0 ]; then
    echo ""
    echo "### \`wide.lst\` Delta (first 25 each)"
    echo '```'
    head -n 25 "$WORK_DIR/wide.added.txt" | sed 's/^/+ /'
    head -n 25 "$WORK_DIR/wide.removed.txt" | sed 's/^/- /'
    echo '```'
  fi

  cat <<EOF

## 3. Translation & Linker Diagnostics (\`c2blood\`)
EOF

  if [ "$DRY_RUN" -eq 1 ]; then
    echo ""
    echo "_Dry-run mode: translation & linking skipped; run without \`--dry-run\` to populate \`c2blood\` diagnostics._"
  else
    if [ -n "$LINK_SUMMARY" ]; then
      echo ""
      echo "- **Linker summary:** \`$LINK_SUMMARY\`"
    fi
    if [ "$UNRESOLVED_COUNT" -gt 0 ] || [ "$DUPLICATE_COUNT" -gt 0 ] || [ "$TYPE_ERR_COUNT" -gt 0 ]; then
      echo "- **Unresolved symbols (\`E_LINK_UNRESOLVED\`):** $UNRESOLVED_COUNT"
      echo "- **Duplicate symbols (\`E_LINK_DUPLICATE\`):** $DUPLICATE_COUNT"
      echo "- **Type mismatches (\`E_LINK_TYPE\`):** $TYPE_ERR_COUNT"
    fi
    if [ "$TRANSLATE_STATUS" != "skipped (--dry-run)" ] && [ "$STAGE_FAILED" -ne 0 ] && [ -s "$WORK_DIR/translate.log" ]; then
      echo ""
      echo "### Translation Log (\`translate.log\`, first 80 lines)"
      echo '```'
      head -n 80 "$WORK_DIR/translate.log"
      echo '```'
    fi
    if [ "$STAGE_FAILED" -ne 0 ] && [ -s "$WORK_DIR/link.log" ]; then
      echo ""
      echo "### Linker Log (\`link.log\`, first 120 lines)"
      echo '```'
      head -n 120 "$WORK_DIR/link.log"
      echo '```'
    fi
  fi

  cat <<EOF

## 4. Generated \`src/ws/*.blood\` Delta

- **Current repo \`src/ws/*.blood\` files:** $REPO_WS_TOTAL ($REPO_WS_UNITS units + generated bind/call/at/g/f/at_of files)
EOF
  if [ "$DRY_RUN" -eq 1 ] || [ "$STAGE_FAILED" -ne 0 ]; then
    echo "- **Projected unit changes:** +$UNITS_ADDED added / -$UNITS_REMOVED removed"
  else
    cat <<EOF
- **Staged \`src/ws/*.blood\` vs repo:** +$WS_ADDED added, -$WS_REMOVED removed, ~$WS_MODIFIED modified, $WS_UNCHANGED unchanged
- **Staged \`image.bin\` size:** $IMAGE_BYTES bytes
EOF
  fi

  cat <<EOF

## 5. Next-Step Parity Commands

\`\`\`sh
# 1. Run full isolated translation & link (without mutating repo):
sh port/upgrade.sh --to $TO_VER${TARBALL:+ --tarball "$TARBALL"}${URL:+ --url "$URL"}${SRC_DIR:+ --src "$SRC_DIR"}${SHA256:+ --sha256 "$SHA256"} --work "$WORK_DIR"

# 2. Apply staged src/ws/*.blood and image.bin.gz into repo after reviewing upgrade-report.md:
sh port/upgrade.sh --to $TO_VER${TARBALL:+ --tarball "$TARBALL"}${URL:+ --url "$URL"}${SRC_DIR:+ --src "$SRC_DIR"}${SHA256:+ --sha256 "$SHA256"} --work "$WORK_DIR" --apply

# 3. Verify manifest & widener tests:
sh port/cenv/tools/check-manifest.sh --env
(cd port && blood check && blood test)
sh tests/port/torture.sh 'own/*'

# 4. Verify engine, overrides, & capture parity:
blood check
sh make.sh test-engine
sh make.sh
sh tests/parity.sh --saved
\`\`\`
EOF
} > "$REPORT"

echo "==> Done! Upgrade triage report written to: $REPORT"
exit "$STAGE_FAILED"
