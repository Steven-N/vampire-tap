#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   sh make.sh              builds out/vamptap and out/vamptap-dumpcap (~4-10s on GUI edits, ~80s clean engine build)
#   sh make.sh dev          builds GUI and vamptap-dumpcap with --dev --symbols (linking fast engine staticlib)
#   sh make.sh engine       rebuilds only out/libvamptap_engine.a if engine sources changed
#   sh make.sh test         builds engine if needed, then runs GUI/window unit tests
#   sh make.sh test-engine  runs engine & runtime unit tests (tests/rt_*.blood, desk_tests)
#   sh make.sh dist         builds it, and packs dist/vamptap-VERSION-SYSTEM.tar.gz
#   sh make.sh dist-x86_64  cross-compiles macos-x86_64 (Intel Mac, macOS 14.4+) on Apple silicon
#   sh make.sh pack         packs what is in out
set -eu
cd "$(dirname "$0")"
export BLOOD_CACHE_MAX_GB="${BLOOD_CACHE_MAX_GB:-20}"

LINKS="tshark capinfos captype editcap mergecap reordercap text2pcap randpkt rawshark sharkd dftest mmdbresolve"
CATCHERS="androiddump ciscodump randpktdump sshdump udpdump wifidump"
OS=$(uname -s)
if command -v pigz >/dev/null 2>&1; then GZIP=pigz; else GZIP=gzip; fi

ENGINE_SHARED="
src/gui/data.blood
src/gui/block/table_sheet.blood
src/gui/block/filter_names.blood
src/gui/block/filter_complete.blood
src/gui/block/range.blood
src/gui/block/files_list.blood
src/gui/block/form_value.blood
src/gui/block/paper.blood
src/gui/block/paper_file.blood
src/gui/block/paper_font.blood
src/gui/block/paper_width.blood
src/gui/screen/export_paper.blood
"

host_system() {
  case $OS in Darwin) s=macos ;; Linux) s=linux ;; *) s=$(echo "$OS" | tr 'A-Z' 'a-z') ;; esac
  case $(uname -m) in arm64 | aarch64) m=arm64 ;; *) m=$(uname -m) ;; esac
  echo "$s-$m"
}

HOST_SYSTEM=$(host_system)
TARGET=${VT_TARGET:-$HOST_SYSTEM}

configure_target() {
  case $TARGET in
    macos-x64 | darwin-x86_64 | x86_64-apple-darwin) TARGET=macos-x86_64 ;;
    macos-arm64 | darwin-arm64 | aarch64-apple-darwin) TARGET=macos-arm64 ;;
  esac
  IS_CROSS=0
  [ "$TARGET" != "$HOST_SYSTEM" ] && IS_CROSS=1
  TARGET_ARCH=${TARGET#*-}
  BLOOD_TARGET_FLAG=""
  ENGINE_KIND=staticlib
  ENGINE_LIB=libvamptap_engine.a
  OUT_DIR=out
  CACHE_PREFIX=""
  if [ "$IS_CROSS" = 1 ]; then
    case "$HOST_SYSTEM:$TARGET" in
      macos-arm64:macos-x86_64)
        BLOOD_TARGET_FLAG="--target macos-x64"
        ENGINE_KIND=cdylib
        ENGINE_LIB=libvamptap_engine.dylib
        OUT_DIR="out/$TARGET"
        CACHE_PREFIX="$TARGET."
        export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-14.4}"
        export BLOOD_CPU="${BLOOD_CPU:-generic}"
        ;;
      *)
        printf 'make.sh: unsupported cross-build target %s on host %s\n' "$TARGET" "$HOST_SYSTEM" >&2
        exit 2
        ;;
    esac
  fi
}

system() {
  echo "$TARGET"
}

sha256_stdin() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum | awk '{print $1}'
  else shasum -a 256 | awk '{print $1}'; fi
}

copy_file() {
  if [ "$OS" = Darwin ]; then cp -c "$1" "$2" 2>/dev/null || cp "$1" "$2"
  else cp "$1" "$2"; fi
}

# The library's memory as it is at the start is kept packed; PGO profile is stored in portable LLVM text format
# (`port/profile.proftext.gz`) and indexed with the host's `llvm-profdata` so every Clang/LLVM version can read it.
probe_pgo() {
  p_cc="${BLOOD_CC:-clang}"
  [ -f "$1" ] || return 1
  printf 'int vt_pgo_probe(void){return 0;}\n' | "$p_cc" -x c -O2 -fprofile-use="$1" -c - -o /dev/null 2>/dev/null
}

run_llvm_profdata() {
  p_cc="${BLOOD_CC:-clang}"
  if [ "$OS" = Darwin ] && xcrun --find llvm-profdata >/dev/null 2>&1; then
    xcrun llvm-profdata "$@"
    return $?
  fi
  p_ver=$("$p_cc" --version 2>/dev/null | head -n 1 | sed -n 's/.*clang version \([0-9][0-9]*\)\..*/\1/p')
  if [ -n "$p_ver" ] && command -v "llvm-profdata-$p_ver" >/dev/null 2>&1; then
    "llvm-profdata-$p_ver" "$@"
    return $?
  fi
  for p_bin in llvm-profdata llvm-profdata-20 llvm-profdata-19 llvm-profdata-18 llvm-profdata-17; do
    if command -v "$p_bin" >/dev/null 2>&1; then
      "$p_bin" "$@"
      return $?
    fi
  done
  return 127
}

unpack_pgo() {
  mkdir -p .dist/.cache
  p_cc="${BLOOD_CC:-clang}"
  p_cc_id=$("$p_cc" --version 2>/dev/null | head -n 1 || echo "$p_cc")
  if [ -f port/profile.proftext.gz ]; then
    p_key=$(printf '%s\n%s\n' "$(sha256_stdin < port/profile.proftext.gz)" "$p_cc_id" | sha256_stdin | cut -c1-24)
    if [ -f port/profile.profdata ] && [ "$(cat .dist/.cache/pgo.key 2>/dev/null || true)" = "$p_key" ] && probe_pgo port/profile.profdata; then
      return 0
    fi
    "$GZIP" -dc port/profile.proftext.gz > port/profile.proftext.part
    p_rc=0
    run_llvm_profdata merge port/profile.proftext.part -o port/profile.profdata.part || p_rc=$?
    rm -f port/profile.proftext.part
    if [ "$p_rc" -eq 0 ] && [ -s port/profile.profdata.part ] && probe_pgo port/profile.profdata.part; then
      mv port/profile.profdata.part port/profile.profdata
      printf '%s\n' "$p_key" > .dist/.cache/pgo.key
      return 0
    fi
    rm -f port/profile.profdata.part
    return 1
  fi
  if [ -f port/profile.profdata.gz ]; then
    if [ ! -e port/profile.profdata ] || [ port/profile.profdata.gz -nt port/profile.profdata ]; then
      "$GZIP" -dc port/profile.profdata.gz > port/profile.profdata.part && mv port/profile.profdata.part port/profile.profdata
    fi
    probe_pgo port/profile.profdata
    return $?
  fi
  return 1
}

unpack() {
  f=share/vamptap/image.bin
  if [ ! -e "$f" ] || [ "$f.gz" -nt "$f" ]; then "$GZIP" -dc "$f.gz" > "$f.part" && mv "$f.part" "$f"; fi
}

host_ram_gb() {
  if [ "$OS" = Darwin ]; then
    sysctl -n hw.memsize 2>/dev/null | awk '{ printf "%d", $1 / 1073741824 }'
  elif [ -r /proc/meminfo ]; then
    awk '/^MemTotal:/ { printf "%d", $2 / 1048576 }' /proc/meminfo
  else
    echo 16
  fi
}

# Deterministic content fingerprint of everything compiled into libvamptap_engine.
engine_key() {
  ek_cpu="${BLOOD_CPU:-}"
  if [ -z "$ek_cpu" ]; then
    case "$TARGET_ARCH" in
      arm64 | aarch64) ek_cpu="-mno-outline" ;;
    esac
  fi
  ek_blood=$(blood --version 2>/dev/null | head -n 1 || echo "unknown")
  python3 - "$PWD" "$ENGINE_SHARED" "$TARGET" "$ENGINE_KIND" "${MACOSX_DEPLOYMENT_TARGET:-}" "$ek_cpu" "${VT_NO_PGO:-0}" "$ek_blood" <<'PY'
import hashlib, os, sys
root = sys.argv[1]
shared = [x.strip() for x in sys.argv[2].split() if x.strip()]
meta = sys.argv[3:]
h = hashlib.sha256()
for item in meta:
    h.update(item.encode() + b"\0")
h.update(b"\n")
def add_file(rel):
    p = os.path.join(root, rel)
    if not os.path.exists(p): return
    h.update(rel.encode() + b"\0")
    with open(p, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk: break
            h.update(chunk)
    h.update(b"\0")
for rel in ("assets/engine.package.in", "assets/engine_ui_stub.in", "assets/engine_graph_stub.in", "assets/engine_talk_stub.in", "assets/engine_train_main.in", "port/profile.proftext.gz", "port/profile.profdata.gz"):
    add_file(rel)
for rel in sorted(shared):
    add_file(rel)
src_dir = os.path.join(root, "src")
for fn in sorted(os.listdir(src_dir)):
    if fn.endswith(".blood") and fn != "main.blood":
        add_file(f"src/{fn}")
for sub in ("src/ws", "src/rt", "src/over", "src/gui/desk"):
    base = os.path.join(root, sub)
    if not os.path.isdir(base): continue
    for dp, dns, fns in os.walk(base):
        dns.sort()
        for fn in sorted(fns):
            if not fn.endswith(".blood"): continue
            if sub == "src/gui/desk" and fn == "client.blood": continue
            rel = os.path.relpath(os.path.join(dp, fn), root).replace("\\", "/")
            add_file(rel)
print(h.hexdigest()[:24])
PY
}

ws_key() {
  python3 - "$PWD/src/ws" <<'PY'
import hashlib, os, sys
base = sys.argv[1]
h = hashlib.sha256()
if os.path.isdir(base):
    for fn in sorted(os.listdir(base)):
        if fn.endswith(".blood"):
            st = os.stat(os.path.join(base, fn))
            h.update(f"{fn}:{st.st_size}:{int(st.st_mtime)}\n".encode())
print(h.hexdigest()[:24])
PY
}

stage_engine() {
  mkdir -p .engine/src/gui/block .engine/src/gui/screen .engine/tests .dist/.cache
  cmp -s assets/engine.package.in .engine/package.blood 2>/dev/null || cp -p assets/engine.package.in .engine/package.blood
  cmp -s assets/engine_ui_stub.in .engine/src/ui_stub.blood 2>/dev/null || cp -p assets/engine_ui_stub.in .engine/src/ui_stub.blood
  cmp -s assets/engine_graph_stub.in .engine/src/graph_stub.blood 2>/dev/null || cp -p assets/engine_graph_stub.in .engine/src/graph_stub.blood
  cmp -s assets/engine_talk_stub.in .engine/src/talk_stub.blood 2>/dev/null || cp -p assets/engine_talk_stub.in .engine/src/talk_stub.blood
  cmp -s assets/engine_train_main.in .engine/src/engine_train_main.blood 2>/dev/null || cp -p assets/engine_train_main.in .engine/src/engine_train_main.blood
  wk=$(ws_key)
  if [ ! -d .engine/src/ws ] || [ "$(cat .dist/.cache/engine.ws.key 2>/dev/null || true)" != "$wk" ]; then
    if [ "$OS" = Darwin ] && [ ! -d .engine/src/ws ]; then
      cp -cRp src/ws .engine/src/ws
    else
      rsync -a --delete src/ws/ .engine/src/ws/
    fi
    printf '%s\n' "$wk" > .dist/.cache/engine.ws.key
  fi
  rsync -a --delete src/rt/ .engine/src/rt/
  rsync -a --delete src/over/ .engine/src/over/
  rsync -a --delete --exclude=/client.blood src/gui/desk/ .engine/src/gui/desk/
  for f in src/*.blood; do
    bn=$(basename "$f")
    [ "$bn" = "main.blood" ] && continue
    cmp -s "$f" ".engine/src/$bn" 2>/dev/null || cp -p "$f" ".engine/src/$bn"
  done
  for rel in $ENGINE_SHARED; do
    cmp -s "$rel" ".engine/$rel" 2>/dev/null || cp -p "$rel" ".engine/$rel"
  done
}

stage_engine_test() {
  T=.dist/.engine-test
  mkdir -p "$T/src/gui/block" "$T/src/gui/screen" "$T/src/ws" "$T/tests" .dist/.cache
  cmp -s assets/engine.package.in "$T/package.blood" 2>/dev/null || cp -p assets/engine.package.in "$T/package.blood"
  cmp -s assets/engine_ui_stub.in "$T/src/ui_stub.blood" 2>/dev/null || cp -p assets/engine_ui_stub.in "$T/src/ui_stub.blood"
  cmp -s assets/engine_graph_stub.in "$T/src/graph_stub.blood" 2>/dev/null || cp -p assets/engine_graph_stub.in "$T/src/graph_stub.blood"
  cmp -s assets/engine_talk_stub.in "$T/src/talk_stub.blood" 2>/dev/null || cp -p assets/engine_talk_stub.in "$T/src/talk_stub.blood"
  cmp -s assets/engine_train_main.in "$T/src/engine_train_main.blood" 2>/dev/null || cp -p assets/engine_train_main.in "$T/src/engine_train_main.blood"
  wk=$(ws_key)
  ok_over=$(grep -h '^pub fn rt\.Cx\.' src/over/*.blood 2>/dev/null | sed -n 's/^pub fn rt\.Cx\.\([A-Za-z0-9_]*\)(.*/\1/p' | LC_ALL=C sort -u | sha256_stdin | cut -c1-16)
  wk="${wk}:${ok_over}"
  if [ ! -f "$T/src/ws/call.blood" ] || [ "$(cat .dist/.cache/engine-test.ws.key 2>/dev/null || true)" != "$wk" ]; then
    rm -f "$T/src/ws/"*.blood
    cp -p src/ws/at.blood src/ws/at_of.blood src/ws/f.blood src/ws/g.blood "$T/src/ws/"
    over_list="$T/.over_cx.txt"
    grep -h '^pub fn rt\.Cx\.' src/over/*.blood 2>/dev/null | sed -n 's/^pub fn rt\.Cx\.\([A-Za-z0-9_]*\)(.*/\1/p' | LC_ALL=C sort -u > "$over_list"
    awk -v o="$T/src/ws" -v ov="$over_list" '
BEGIN { while ((getline k < ov) > 0) skip[k] = 1; close(ov); skip["except_throw"] = 1 }
/^pub fn rt\.Cx\./ {
  name = $0
  sub(/^pub fn rt\.Cx\./, "", name)
  sub(/\(.*/, "", name)
  if (name in skip) next
  line = $0
  if (sub(/ fails \{ rt\.Thrown \} \{.*$/, " fails { rt.Thrown } {", line) ||
      sub(/ needs \{ rt\.World \} \{.*$/, " needs { rt.World } {", line) ||
      sub(/ needs \{ rt\.Calls \} \{.*$/, " needs { rt.Calls } {", line) ||
      sub(/ \{.*$/, " {", line)) {
    k = int(n / 1000); n++; f = o "/stub" k ".blood"
    if (!(k in seen)) { seen[k] = 1; print "/// Empty stubs for engine unit tests.\nnamespace ws.stub\n" > f }
    r = ""; if (match(line, /\) -> [a-z0-9]+/)) r = substr(line, RSTART + 5, RLENGTH - 5)
    v = r == "" ? "" : r == "bool" ? " false" : (r == "f64" || r == "f32") ? " 0.0" : " 0"
    print line v " }" > f
  }
}' src/ws/*.blood
    rm -f "$over_list"
    cat > "$T/src/ws/call.blood" <<'Y'
/// Empty calls layer and test exception stub for engine unit tests.
namespace ws.call

pub layer All: rt.Calls needs { rt.Os, std.tasks.Tasks } {
    fn call(mut c: rt.Cx, fs: u64, a: [u64]) -> u64 fails { rt.Thrown } { let _ = a; c.bad_call((fs & 0xffffffffu64).to_u32())? }
    fn call6(mut c: rt.Cx, fs: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u64 fails { rt.Thrown } { let _ = (a0, a1, a2, a3, a4, a5); c.bad_call((fs & 0xffffffffu64).to_u32())? }
}

pub fn rt.Cx.except_throw(mut c: rt.Cx, a0: i64, a1: i64, a2: u32) needs { rt.World } fails { rt.Thrown } {
    c.exc_group = a0.to_u32()
    c.exc_code = a1.to_u32()
    c.exc_msg = a2
    c.exc_data = 0u32
    fail rt.Thrown {}
}
Y
    printf '%s\n' "$wk" > .dist/.cache/engine-test.ws.key
  fi
  rsync -a --delete src/rt/ "$T/src/rt/"
  rsync -a --delete src/over/ "$T/src/over/"
  rsync -a --delete --exclude=/client.blood src/gui/desk/ "$T/src/gui/desk/"
  for f in src/*.blood; do
    bn=$(basename "$f")
    [ "$bn" = "main.blood" ] && continue
    cmp -s "$f" "$T/src/$bn" 2>/dev/null || cp -p "$f" "$T/src/$bn"
  done
  for rel in $ENGINE_SHARED; do
    cmp -s "$rel" "$T/$rel" 2>/dev/null || cp -p "$rel" "$T/$rel"
  done
  rsync -a --delete --include='rt_*.blood' --include='desk_tests.blood' --include='settings_desk_tests.blood' --exclude='*' tests/ "$T/tests/"
}

say() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

# Fingerprint of shared engine foundations (`src/rt/`, `src/over/`, and `src/ws/{at,at_of,f,g}.blood`),
# which are imported across all 3,195 src/ws files.
rt_key() {
  python3 - "$PWD" <<'PY'
import hashlib, os, sys
base = sys.argv[1]
h = hashlib.sha256()
for sub in ("src/rt", "src/over"):
    d = os.path.join(base, sub)
    if not os.path.isdir(d): continue
    for name in sorted(os.listdir(d)):
        if not name.endswith(".blood"): continue
        p = os.path.join(d, name)
        st = os.stat(p)
        h.update(f"{sub}/{name}\0{st.st_size}\0{st.st_mtime_ns}\n".encode())
for rel in ("src/ws/at.blood", "src/ws/at_of.blood", "src/ws/f.blood", "src/ws/g.blood"):
    p = os.path.join(base, rel)
    if os.path.exists(p):
        st = os.stat(p)
        h.update(f"{rel}\0{st.st_size}\0{st.st_mtime_ns}\n".encode())
print(h.hexdigest())
PY
}

# Clears only .engine's k2-cache when src/rt/ changes, avoiding Blood 0.0.24's 25+ min incremental
# memo-revalidation cliff while keeping ~/.cache/blood/objs warm.
reset_engine_k2_cache() {
  cache_root="${BLOOD_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/blood}"
  [ -d "$cache_root/v1/ws" ] || return 0
  for orig in "$cache_root"/v1/ws/*/origin; do
    [ -f "$orig" ] || continue
    if grep -Fq "\"physical_path\":\"$1/.engine\"" "$orig" 2>/dev/null; then
      ws_dir=$(dirname "$orig")
      for kc in "$ws_dir"/*/k2-cache; do
        [ -d "$kc" ] || continue
        say "  src/rt/ changed: clearing stale k2-cache (keeping .o cache) to avoid memo thrash"
        rm -rf "$kc"
      done
    fi
  done
}

# Periodically reports elapsed time, active sub-phase, and RSS while blood builds the engine.
watch_build() {
  w_pid=$1 w_start=$2 w_mark=$3 w_objs="${BLOOD_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/blood}/objs"
  w_sleep=""
  trap '[ -n "$w_sleep" ] && kill "$w_sleep" 2>/dev/null || true; exit 0' TERM INT
  while kill -0 "$w_pid" 2>/dev/null; do
    sleep 15 &
    w_sleep=$!
    wait "$w_sleep" 2>/dev/null || break
    w_sleep=""
    kill -0 "$w_pid" 2>/dev/null || break
    now=$(date +%s)
    dt=$((now - w_start))
    mm=$((dt / 60)); ss=$((dt % 60))
    cl=$(ps -A -o comm= 2>/dev/null | awk '$1 ~ /(^|\/)clang(-[0-9]+)?$/ { n++ } END { printf "%d", n + 0 }')
    objs=0
    if [ -d "$w_objs" ]; then
      objs=$(find "$w_objs" -maxdepth 1 -name '*.o' -newer "$w_mark" 2>/dev/null | wc -l | tr -d ' ')
    fi
    rss_kb=$(ps -A -o rss=,comm= 2>/dev/null | awk '$2 ~ /(^|\/)(blood|clang(-[0-9]+)?)$/ { s += $1 } END { printf "%d", s + 0 }')
    rss_gb=$(awk -v k="$rss_kb" 'BEGIN { printf "%.1f", k / 1048576 }')
    swap_note=""
    if [ -r /proc/meminfo ]; then
      swap_gb=$(awk '/^SwapTotal:/ { t=$2 } /^SwapFree:/ { f=$2 } END { if (t > f) printf "%.1f", (t - f) / 1048576 }' /proc/meminfo)
      [ -n "$swap_gb" ] && swap_note=" | swap ${swap_gb} GB"
    fi
    if [ "$cl" -gt 0 ]; then
      if [ "$objs" -gt 0 ]; then phase="clang x$cl ($objs .o cached)"; else phase="clang x$cl"; fi
    elif [ "$objs" -gt 0 ]; then
      phase="finalizing/archiving ($objs .o cached)"
    else
      phase="blood frontend/emit"
    fi
    say "$(printf '  engine build: %dm%02ds | %s | RSS %s GB%s' "$mm" "$ss" "$phase" "$rss_gb" "$swap_note")"
  done
}

build_engine() {
  unpack
  mkdir -p "$OUT_DIR" .dist/.cache
  ek=$(engine_key)
  if [ -f "$OUT_DIR/$ENGINE_LIB" ] && [ "$(cat ".dist/.cache/${CACHE_PREFIX}engine.key" 2>/dev/null || true)" = "$ek" ]; then
    say "[engine] up to date ($OUT_DIR/$ENGINE_LIB)"
    return 0
  fi
  say "[engine] staging .engine..."
  stage_engine
  here=$PWD
  rk=$(rt_key)
  if [ -f .dist/.cache/rt.key ] && [ "$(cat .dist/.cache/rt.key 2>/dev/null || true)" != "$rk" ]; then
    reset_engine_k2_cache "$here"
  elif [ ! -f .dist/.cache/rt.key ]; then
    reset_engine_k2_cache "$here"
  fi
  ram_gb=$(host_ram_gb)
  if [ -z "${BLOOD_QUERY_CACHE_MB:-}" ]; then
    if [ "$ram_gb" -ge 24 ]; then BLOOD_QUERY_CACHE_MB=4096
    elif [ "$ram_gb" -ge 12 ]; then BLOOD_QUERY_CACHE_MB=1024
    else BLOOD_QUERY_CACHE_MB=256; fi
  fi
  export BLOOD_QUERY_CACHE_MB
  if [ -z "${BLOOD_JOBS:-}" ]; then
    if [ "$ram_gb" -lt 12 ]; then export BLOOD_JOBS=1
    elif [ "$ram_gb" -lt 24 ]; then export BLOOD_JOBS=2
    fi
  fi
  case "$TARGET_ARCH" in
    arm64 | aarch64) export BLOOD_CPU="${BLOOD_CPU:--mno-outline}" ;;
  esac
  pgo_flag=""
  if [ "${VT_NO_PGO:-0}" != "1" ]; then
    if unpack_pgo; then
      pgo_flag="--pgo use=$here/port/profile.profdata"
    else
      say "[engine] warning: host clang (${BLOOD_CC:-clang}) cannot read PGO profile; building without --pgo"
    fi
  fi
  prof_flag=""
  [ "${VT_PROFILE:-0}" = "1" ] && prof_flag="--self-profile"
  mark=.dist/.cache/engine.start
  : > "$mark"
  t0=$(date +%s)
  say "[engine] building $OUT_DIR/$ENGINE_LIB (target=$TARGET, RAM=${ram_gb}GB, BLOOD_QUERY_CACHE_MB=$BLOOD_QUERY_CACHE_MB, BLOOD_JOBS=${BLOOD_JOBS:-auto}, CPU=${BLOOD_CPU:-default}, PGO=$([ -n "$pgo_flag" ] && echo on || echo off))..."
  if [ -n "$pgo_flag" ]; then
    # shellcheck disable=SC2086
    (cd .engine && blood build vamptap_engine --emit "$ENGINE_KIND" $BLOOD_TARGET_FLAG --opt 2 --pgo use="$here/port/profile.profdata" --rt-prefix vt_eng $prof_flag -o "$here/$OUT_DIR/$ENGINE_LIB") &
  else
    # shellcheck disable=SC2086
    (cd .engine && blood build vamptap_engine --emit "$ENGINE_KIND" $BLOOD_TARGET_FLAG --opt 2 --rt-prefix vt_eng $prof_flag -o "$here/$OUT_DIR/$ENGINE_LIB") &
  fi
  bpid=$!
  watch_build "$bpid" "$t0" "$mark" &
  wpid=$!
  rc=0
  wait "$bpid" || rc=$?
  kill "$wpid" 2>/dev/null || true
  wait "$wpid" 2>/dev/null || true
  rm -f "$mark"
  [ "$rc" -eq 0 ] || exit "$rc"
  dt=$(($(date +%s) - t0))
  say "[engine] done in $((dt / 60))m$(printf '%02d' $((dt % 60)))s"
  printf '%s\n' "$ek" > ".dist/.cache/${CACHE_PREFIX}engine.key"
  printf '%s\n' "$rk" > .dist/.cache/rt.key
}

# Wraps clang for cross-compiled Mach-O cdylib links so `-L$OUT_DIR` precedes package.blood's `lib_dirs: ["out"]`
# and embeds `@loader_path` + `@loader_path/../Frameworks` rpaths for both `out/macos-x86_64/` and `Vampire Tap.app`.
prepare_cross_cc() {
  CROSS_CC=""
  [ "$IS_CROSS" = 1 ] || return 0
  mkdir -p .dist/.cache
  real_cc="${BLOOD_CC:-/usr/bin/clang}"
  out_abs="$PWD/$OUT_DIR"
  ckey=$(printf '%s\n%s\n%s\n' "$real_cc" "$out_abs" "$TARGET" | sha256_stdin | cut -c1-16)
  cc_dir="$PWD/.dist/.cache/cc-$ckey"
  cc_wrap="$cc_dir/x86_64-apple-darwin-clang"
  if [ ! -x "$cc_wrap" ]; then
    rm -rf "$PWD/.dist/.cache"/cc-*
    mkdir -p "$cc_dir"
    cat > "$cc_wrap" <<SH
#!/bin/sh
is_link=1
for a in "\$@"; do
  case "\$a" in
    -c|-E|-S|-###|--version|-v|-dumpmachine|-print-*) is_link=0; break ;;
  esac
done
if [ "\$is_link" = 1 ]; then
  exec "$real_cc" -L"$out_abs" -Wl,-rpath,@loader_path -Wl,-rpath,@loader_path/../Frameworks "\$@"
fi
exec "$real_cc" "\$@"
SH
    chmod +x "$cc_wrap"
  fi
  CROSS_CC="$cc_wrap"
}

# Packs the top 2,500 PGO-hot engine symbols into contiguous 16 KiB pages at Mach-O link time
# (reduces Apple Silicon L1I/ITLB page footprint from ~520 pages to ~160 pages, well under M4's 192-entry L1 ITLB).
prepare_orderfile() {
  ORDER_CC=""
  [ "$OS" = Darwin ] && [ "$ENGINE_KIND" = staticlib ] && [ "${VT_NO_ORDER:-0}" != "1" ] || return 0
  [ -f out/libvamptap_engine.a ] || return 0
  [ -f port/profile.profdata ] || unpack_pgo || return 0
  command -v xcrun >/dev/null 2>&1 || return 0
  mkdir -p .dist/.cache
  okey=$(printf '%s\n%s\n' "$(cat .dist/.cache/engine.key 2>/dev/null || true)" "$(sha256_stdin < port/profile.profdata)" | sha256_stdin | cut -c1-16)
  ofile="$PWD/.dist/.cache/engine.order"
  if [ ! -s "$ofile" ] || [ "$(cat .dist/.cache/order.key 2>/dev/null || true)" != "$okey" ]; then
    python3 - "$PWD/out/libvamptap_engine.a" "$PWD/port/profile.profdata" "$ofile.part" <<'PY'
import re, subprocess, sys
lib, prof, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
nm_out = subprocess.check_output(["xcrun", "llvm-nm", "--defined-only", lib], text=True)
eng = set()
for line in nm_out.splitlines():
    p = line.split()
    if len(p) >= 3 and p[1] in ("T", "t") and p[2].startswith("_blood$vamptap_engine_"):
        eng.add(p[2])
show = subprocess.check_output(["xcrun", "llvm-profdata", "show", "--topn=3500", prof], text=True, stderr=subprocess.DEVNULL)
hot, seen = [], set()
for line in show.splitlines():
    m = re.match(r"\s+(blood\$[^,]+), max count = (\d+)", line)
    if not m: continue
    sym = "_" + m.group(1)
    if sym in eng and sym not in seen:
        seen.add(sym)
        hot.append(f"prelink.o:{sym}")
        if len(hot) >= 2500: break
with open(out_path, "w") as f:
    f.write("\n".join(hot) + ("\n" if hot else ""))
PY
    mv "$ofile.part" "$ofile"
    printf '%s\n' "$okey" > .dist/.cache/order.key
  fi
  [ -s "$ofile" ] || return 0
  real_cc="${BLOOD_CC:-/usr/bin/clang}"
  real_ld=$(xcrun --find ld 2>/dev/null || echo /usr/bin/ld)
  ld_wrap="$PWD/.dist/.cache/ld-order-$okey.sh"
  cc_wrap="$PWD/.dist/.cache/clang-order-$okey.sh"
  if [ ! -x "$cc_wrap" ]; then
    rm -f "$PWD/.dist/.cache"/ld-order-*.sh "$PWD/.dist/.cache"/clang-order-*.sh
    cat > "$ld_wrap" <<SH
#!/bin/sh
exec "$real_ld" "\$@" -order_file "$ofile"
SH
    chmod +x "$ld_wrap"
    cat > "$cc_wrap" <<SH
#!/bin/sh
is_probe=0
for a in "\$@"; do [ "\$a" = "-###" ] && is_probe=1; done
if [ "\$is_probe" = 1 ]; then
  "$real_cc" "\$@" 2>&1 | sed 's|"$real_ld"|"$ld_wrap"|g' >&2
  exit 0
fi
exec "$real_cc" "\$@"
SH
    chmod +x "$cc_wrap"
  fi
  ORDER_CC="$cc_wrap"
}

build_dumpcap() {
  mkdir -p "$OUT_DIR"
  say "[dumpcap] building $OUT_DIR/vamptap-dumpcap..."
  lp="$PWD/$OUT_DIR${LIBRARY_PATH:+:$LIBRARY_PATH}"
  if [ "$IS_CROSS" = 1 ]; then
    prepare_cross_cc
    if [ "${1:-}" = dev ]; then
      # shellcheck disable=SC2086
      LIBRARY_PATH="$lp" BLOOD_CC="$CROSS_CC" blood build vamptap_dumpcap.main $BLOOD_TARGET_FLAG --dev --symbols -o "$OUT_DIR/vamptap-dumpcap"
    else
      # shellcheck disable=SC2086
      LIBRARY_PATH="$lp" BLOOD_CC="$CROSS_CC" blood build vamptap_dumpcap.main $BLOOD_TARGET_FLAG --opt 2 -o "$OUT_DIR/vamptap-dumpcap"
    fi
  elif [ "${1:-}" = dev ]; then LIBRARY_PATH="$lp" blood build vamptap_dumpcap.main --dev --symbols -o "$OUT_DIR/vamptap-dumpcap"
  else
    prepare_orderfile
    if [ -n "$ORDER_CC" ]; then LIBRARY_PATH="$lp" BLOOD_CC="$ORDER_CC" blood build vamptap_dumpcap.main --opt 2 -o "$OUT_DIR/vamptap-dumpcap"
    else LIBRARY_PATH="$lp" blood build vamptap_dumpcap.main --opt 2 -o "$OUT_DIR/vamptap-dumpcap"; fi
  fi
}

# Generates a deterministic post-epan_init snapshot (`share/vamptap/epan.snap`) under a neutral
# environment so `tshark`, `dftest`, `rawshark`, `sharkd`, and the GUI desk skip protocol registration.
make_snapshot() {
  [ "${VT_NO_SNAPSHOT:-0}" != "1" ] || return 0
  snap_bin="$OUT_DIR/vamptap"
  if [ "$IS_CROSS" = 1 ] && ! arch -x86_64 /usr/bin/true >/dev/null 2>&1; then
    if [ -x out/vamptap ]; then
      snap_bin=out/vamptap
    elif [ -f share/vamptap/epan.snap ]; then
      say "[snapshot] reusing existing share/vamptap/epan.snap (Rosetta 2 unavailable)"
      return 0
    else
      say "[snapshot] skipping share/vamptap/epan.snap (Rosetta 2 unavailable and no native out/vamptap)"
      return 0
    fi
  fi
  [ -x "$snap_bin" ] && [ -f share/vamptap/image.bin ] || return 0
  mkdir -p .dist/.cache
  skey=$(python3 - "$PWD" "$snap_bin" ".dist/.cache/${CACHE_PREFIX}engine.key" <<'PY'
import hashlib, os, sys
root, snap_bin, ek_rel = sys.argv[1], sys.argv[2], sys.argv[3]
h = hashlib.sha256()
ek_path = os.path.join(root, ek_rel)
if os.path.exists(ek_path):
    h.update(open(ek_path, "rb").read().strip() + b"\n")
for rel in ("share/vamptap/image.bin", snap_bin):
    p = os.path.join(root, rel)
    if os.path.exists(p):
        st = os.stat(p)
        h.update(f"{rel}:{st.st_size}:{int(st.st_mtime)}\n".encode())
for sub in ("dtds", "diameter", "radius", "wimaxasncp", "tpncp", "trdp", "json", "protobuf"):
    d = os.path.join(root, "share", "vamptap", sub)
    if os.path.isdir(d):
        for fn in sorted(os.listdir(d)):
            p = os.path.join(d, fn)
            if os.path.isfile(p):
                st = os.stat(p)
                h.update(f"{sub}/{fn}:{st.st_size}:{int(st.st_mtime)}\n".encode())
print(h.hexdigest()[:24])
PY
)
  if [ -f share/vamptap/epan.snap ] && [ "$(cat .dist/.cache/snap.key 2>/dev/null || true)" = "$skey" ]; then
    say "[snapshot] up to date (share/vamptap/epan.snap)"
    return 0
  fi
  say "[snapshot] building share/vamptap/epan.snap..."
  snap_tmp=$(mktemp -d)
  mkdir -p "$snap_tmp/home" "$snap_tmp/tmp" "$snap_tmp/config" "$snap_tmp/data"
  (cd share/vamptap && tar -cf - --exclude='image.bin' --exclude='image.bin.gz' --exclude='epan.snap' --exclude='*.part' .) | tar -xf - -C "$snap_tmp/data"
  here_snap=$PWD
  rc=0
  snap_to=$(command -v timeout 2>/dev/null || true)
  (cd "$snap_tmp/home" && env -i \
    HOME="$snap_tmp/home" \
    TMPDIR="$snap_tmp/tmp" \
    WIRESHARK_CONFIG_DIR="$snap_tmp/config" \
    WIRESHARK_DATA_DIR="$snap_tmp/data" \
    VAMPTAP_SHARE="$here_snap/share/vamptap" \
    PATH="/usr/bin:/bin" \
    ${snap_to:+"$snap_to" 180} "$here_snap/$snap_bin" --make-snapshot "$here_snap/share/vamptap/epan.snap") || rc=$?
  rm -rf "$snap_tmp"
  [ "$rc" -eq 0 ] || exit "$rc"
  printf '%s\n' "$skey" > .dist/.cache/snap.key
  say "[snapshot] done (share/vamptap/epan.snap)"
}

build() {
  build_engine
  mkdir -p "$OUT_DIR"
  say "[gui] building $OUT_DIR/vamptap..."
  if [ "$IS_CROSS" = 1 ]; then
    prepare_cross_cc
    if [ "${1:-}" = dev ]; then
      # shellcheck disable=SC2086
      BLOOD_CC="$CROSS_CC" blood build vamptap.main $BLOOD_TARGET_FLAG --dev --symbols -o "$OUT_DIR/vamptap"
    else
      # shellcheck disable=SC2086
      BLOOD_CC="$CROSS_CC" blood build vamptap.main $BLOOD_TARGET_FLAG --opt 2 -o "$OUT_DIR/vamptap"
    fi
  elif [ "${1:-}" = dev ]; then blood build vamptap.main --dev --symbols -o "$OUT_DIR/vamptap"
  else
    prepare_orderfile
    if [ -n "$ORDER_CC" ]; then BLOOD_CC="$ORDER_CC" blood build vamptap.main --opt 2 -o "$OUT_DIR/vamptap"
    else blood build vamptap.main --opt 2 -o "$OUT_DIR/vamptap"; fi
  fi
  build_dumpcap "${1:-}"
  if [ "${1:-}" != dev ]; then make_snapshot; fi
}

# links DIR FILE NAMES: a link to FILE for each name
links() {
  l_dir=$1 l_file=$2
  shift 2
  mkdir -p "$l_dir"
  for n; do ln -sf "$l_file" "$l_dir/$n"; done
}

data() {
  mkdir -p "$1"
  if [ "$OS" = Darwin ]; then
    cp -cRp share/vamptap/. "$1/" 2>/dev/null || { (cd share/vamptap && tar -cf - --exclude=image.bin.gz --exclude='*.part' .) | tar -xf - -C "$1"; }
    rm -f "$1/image.bin.gz" "$1/"*.part
  else
    (cd share/vamptap && tar -cf - --exclude=image.bin.gz --exclude='*.part' .) | tar -xf - -C "$1"
  fi
}

pack() {
  unpack
  version=$(sed -n 's/^ *version: "\(.*\)",*$/\1/p' package.blood)
  name=vamptap-$version-$(system)
  # Put together in a hidden folder: Blood refuses to build where it finds links.
  mkdir -p dist .dist .dist/.cache
  rm -f "dist/$name.tar.gz"
  if [ "$OS" = Darwin ]; then
    folder="Vampire Tap.app"
    rm -rf ".dist/$folder"
    app "$version" ".dist/$folder"
  else
    folder=$name
    rm -rf ".dist/$folder"
    mkdir -p ".dist/$folder/bin"
    copy_file "$OUT_DIR/vamptap" ".dist/$folder/bin/vamptap"
    copy_file "$OUT_DIR/vamptap-dumpcap" ".dist/$folder/bin/vamptap-dumpcap"
    # shellcheck disable=SC2086
    links ".dist/$folder/bin" vamptap $LINKS
    ln -sf vamptap-dumpcap ".dist/$folder/bin/dumpcap"
    # shellcheck disable=SC2086
    links ".dist/$folder/libexec/extcap" ../../bin/vamptap $CATCHERS
    data ".dist/$folder/share/vamptap"
    cp README.md LICENSE THIRD_PARTY_LICENSES.md ".dist/$folder/"
    cp -R LICENSES ".dist/$folder/LICENSES"
  fi
  if [ "$GZIP" = pigz ]; then
    tar --use-compress-program="pigz -6 -n" -cf "dist/$name.tar.gz" -C .dist "$folder"
  else
    tar -czf "dist/$name.tar.gz" -C .dist "$folder"
  fi
  (cd dist && { sha256sum "$name.tar.gz" 2> /dev/null || shasum -a 256 "$name.tar.gz"; } > "$name.tar.gz.sha256")
  echo "dist/$name.tar.gz"
}

# app VERSION DIR
app() {
  mkdir -p "$2/Contents/MacOS" "$2/Contents/Resources"
  copy_file "$OUT_DIR/vamptap" "$2/Contents/MacOS/vamptap"
  touch "$2/Contents/MacOS/vamptap"
  copy_file "$OUT_DIR/vamptap-dumpcap" "$2/Contents/MacOS/vamptap-dumpcap"
  touch "$2/Contents/MacOS/vamptap-dumpcap"
  if [ "$ENGINE_KIND" = cdylib ]; then
    mkdir -p "$2/Contents/Frameworks"
    copy_file "$OUT_DIR/$ENGINE_LIB" "$2/Contents/Frameworks/$ENGINE_LIB"
    touch "$2/Contents/Frameworks/$ENGINE_LIB"
  fi
  # shellcheck disable=SC2086
  links "$2/Contents/MacOS" vamptap $LINKS
  ln -sf vamptap-dumpcap "$2/Contents/MacOS/dumpcap"
  # shellcheck disable=SC2086
  links "$2/Contents/MacOS/extcap" ../vamptap $CATCHERS
  data "$2/Contents/Resources/share/vamptap"
  copy_file LICENSE "$2/Contents/Resources/LICENSE"
  copy_file THIRD_PARTY_LICENSES.md "$2/Contents/Resources/THIRD_PARTY_LICENSES.md"
  cp -R LICENSES "$2/Contents/Resources/LICENSES"
  types=$(grep -v '^#' assets/mac/types.txt | awk -F'|' '{
    printf "\t\t<dict><key>CFBundleTypeName</key><string>%s</string><key>CFBundleTypeRole</key><string>Viewer</string><key>CFBundleTypeExtensions</key><array>", $1
    n = split($2, e, " "); for (i = 1; i <= n; i++) printf "<string>%s</string>", e[i]
    print "</array></dict>" }')
  min_os=$(otool -l "$OUT_DIR/vamptap" 2>/dev/null | awk '/cmd LC_BUILD_VERSION/{f=1} f && $1=="minos"{print $2; exit}')
  [ -n "$min_os" ] || min_os=14.4
  TYPES=$types awk -v v="$1" -v m="$min_os" '{ gsub(/VERSION/, v); gsub(/MIN_OS/, m) } /^TYPES/ { print ENVIRON["TYPES"]; sub(/^TYPES/, "") } { print }' assets/mac/Info.plist > "$2/Contents/Info.plist"
  printf 'APPL????' > "$2/Contents/PkgInfo"
  icons "$2/Contents/Resources/vamptap.icns"
  chmodbpf "$2/Contents/Resources/Extras"
  # Signed for no one in particular: macOS wants some signature on every program for Apple's processors.
  if [ -f "$2/Contents/Frameworks/$ENGINE_LIB" ]; then
    codesign --force --sign - "$2/Contents/Frameworks/$ENGINE_LIB" 2> /dev/null || echo "not signed: $2/Contents/Frameworks/$ENGINE_LIB" >&2
  fi
  codesign --force --sign - "$2/Contents/MacOS/vamptap-dumpcap" 2> /dev/null || echo "not signed: $2/Contents/MacOS/vamptap-dumpcap" >&2
  codesign --force --sign - "$2" 2> /dev/null || echo "not signed: $2" >&2
}

chmodbpf() {
  mkdir -p "$1" .dist/.cache
  key=$( (cd assets/mac/ChmodBPF && find . -type f | LC_ALL=C sort | while IFS= read -r f; do printf '%s\n' "$f"; cat "$f"; done) | sha256_stdin )
  cache=".dist/.cache/chmodbpf.$key"
  if [ -f "$cache/Install ChmodBPF.pkg" ] && [ -f "$cache/Uninstall ChmodBPF.pkg" ]; then
    copy_file "$cache/Install ChmodBPF.pkg" "$1/Install ChmodBPF.pkg"
    copy_file "$cache/Uninstall ChmodBPF.pkg" "$1/Uninstall ChmodBPF.pkg"
    return
  fi
  tmp=$(mktemp -d)
  cp -R assets/mac/ChmodBPF "$tmp/ChmodBPF"
  find "$tmp/ChmodBPF/root" -type d -exec chmod 755 {} +
  chmod 644 "$tmp/ChmodBPF/root/Library/LaunchDaemons/io.github.steven-n.vamptap.ChmodBPF.plist"
  chmod 755 "$tmp/ChmodBPF/root/Library/Application Support/Vampire Tap/ChmodBPF/ChmodBPF"
  chmod 755 "$tmp/ChmodBPF/install-scripts/postinstall" "$tmp/ChmodBPF/uninstall-scripts/postinstall"
  pkgbuild --quiet --identifier io.github.steven-n.vamptap.ChmodBPF.pkg --version 1.2 \
    --root "$tmp/ChmodBPF/root" --scripts "$tmp/ChmodBPF/install-scripts" \
    "$tmp/install.ChmodBPF.pkg"
  productbuild --quiet --identifier io.github.steven-n.vamptap.install.ChmodBPF.product --version 1.2 \
    --distribution "$tmp/ChmodBPF/install-distribution.xml" --package-path "$tmp" \
    "$tmp/Install ChmodBPF.pkg"
  pkgbuild --quiet --identifier io.github.steven-n.vamptap.uninstall.ChmodBPF.pkg --version 1.2 \
    --nopayload --scripts "$tmp/ChmodBPF/uninstall-scripts" \
    "$tmp/uninstall.ChmodBPF.pkg"
  productbuild --quiet --identifier io.github.steven-n.vamptap.uninstall.ChmodBPF.product --version 1.2 \
    --distribution "$tmp/ChmodBPF/uninstall-distribution.xml" --package-path "$tmp" \
    "$tmp/Uninstall ChmodBPF.pkg"
  stage=".dist/.cache/tmp.chmodbpf.$$"
  rm -rf "$stage" && mkdir -p "$stage"
  mv "$tmp/Install ChmodBPF.pkg" "$stage/Install ChmodBPF.pkg"
  mv "$tmp/Uninstall ChmodBPF.pkg" "$stage/Uninstall ChmodBPF.pkg"
  rm -rf .dist/.cache/chmodbpf.* 2>/dev/null || true
  mv "$stage" "$cache"
  copy_file "$cache/Install ChmodBPF.pkg" "$1/Install ChmodBPF.pkg"
  copy_file "$cache/Uninstall ChmodBPF.pkg" "$1/Uninstall ChmodBPF.pkg"
  rm -rf "$tmp"
}

icons() {
  mkdir -p .dist/.cache
  key=$(sha256_stdin < assets/icon.svg)
  cache=".dist/.cache/vamptap.icns.$key"
  if [ -f "$cache" ]; then
    copy_file "$cache" "$1"
    return
  fi
  set_=$(mktemp -d)/vamptap.iconset
  mkdir -p "$set_"
  for size in 16 32 128 256 512; do
    for scale in 1 2; do
      px=$((size * scale))
      end=; [ $scale = 1 ] || end=@2x
      sed "1s/width=\"256\" height=\"256\"/width=\"$px\" height=\"$px\"/" assets/icon.svg > "$set_/../icon.svg"
      sips -s format png "$set_/../icon.svg" --out "$set_/icon_${size}x$size$end.png" > /dev/null
    done
  done
  stage=".dist/.cache/tmp.$$.icns"
  iconutil -c icns "$set_" -o "$stage"
  rm -f .dist/.cache/vamptap.icns.* 2>/dev/null || true
  mv "$stage" "$cache"
  copy_file "$cache" "$1"
  rm -rf "$(dirname "$set_")"
}

case ${1:-} in
  '') configure_target; build ;;
  dev) configure_target; build dev ;;
  dumpcap) configure_target; build_engine; build_dumpcap ;;
  engine) configure_target; build_engine ;;
  engine-key) configure_target; engine_key ;;
  stage-engine) configure_target; stage_engine ;;
  pgo-check) configure_target; unpack_pgo && say "[pgo] verified port/profile.profdata with ${BLOOD_CC:-clang}" ;;
  snapshot) configure_target; unpack; make_snapshot ;;
  test) shift; configure_target; build_engine; LIBRARY_PATH="$PWD/$OUT_DIR${LIBRARY_PATH:+:$LIBRARY_PATH}" blood test "$@" ;;
  test-engine) shift; configure_target; stage_engine_test; (cd .dist/.engine-test && blood test "$@") ;;
  dist) configure_target; build; pack ;;
  dist-x86_64) TARGET=macos-x86_64; configure_target; build; pack ;;
  pack) configure_target; pack ;;
  *) sed -n '5,12s/^# *//p' "$0"; exit 2 ;;
esac
