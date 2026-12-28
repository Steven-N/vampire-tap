#!/bin/sh
# Vampire Tap - standalone vamptap-dumpcap split verification
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Verifies that `out/vamptap-dumpcap` is a real separate executable (distinct inode)
# with zero UI/AppKit/CoreAudio/Metal/QuartzCore dynamic linkages and byte-for-byte
# CLI parity with `out/vamptap dumpcap`.
#
# Usage:
#   sh tests/dumpcap_split.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)

VAMPTAP=${VAMPTAP_BIN:-$repo/out/vamptap}
DUMPCAP=${DUMPCAP_BIN:-$repo/out/vamptap-dumpcap}
OS=$(uname -s)

WORK=$(mktemp -d /tmp/vamptap-dumpcap-split.XXXXXX)
trap 'rm -rf "$WORK"' EXIT INT TERM

pass() { printf 'PASS: %s\n' "$*"; }
skip() { printf 'SKIP: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

inode_of() {
  if [ "$OS" = Darwin ]; then
    stat -f '%d:%i' "$1"
  else
    stat -c '%d:%i' "$1"
  fi
}

# 1. Both binaries exist as separate regular executables with distinct inodes.
[ -f "$VAMPTAP" ] && [ -x "$VAMPTAP" ] && [ ! -L "$VAMPTAP" ] || fail "expected regular executable at $VAMPTAP"
[ -f "$DUMPCAP" ] && [ -x "$DUMPCAP" ] && [ ! -L "$DUMPCAP" ] || fail "expected regular executable at $DUMPCAP"

vt_ino=$(inode_of "$VAMPTAP")
dc_ino=$(inode_of "$DUMPCAP")
[ "$vt_ino" != "$dc_ino" ] || fail "vamptap and vamptap-dumpcap share the same inode ($vt_ino)"
pass "separate regular executables with distinct inodes (vamptap=$vt_ino, vamptap-dumpcap=$dc_ino)"

# 2. Zero UI/AppKit/CoreAudio/Metal/QuartzCore dynamic linkages in vamptap-dumpcap.
if [ "$OS" = Darwin ]; then
  otool -L "$DUMPCAP" > "$WORK/libs.txt"
  forbidden='AppKit|CoreAudio|AudioToolbox|Metal|QuartzCore|CoreGraphics|CoreText|Carbon|ImageIO|CoreVideo|IOSurface|UserNotifications|UIKit|Cocoa|Foundation|CoreFoundation|Security|UniformTypeIdentifiers|libobjc'
  if grep -E -i "$forbidden" "$WORK/libs.txt" > "$WORK/bad_libs.txt"; then
    cat "$WORK/bad_libs.txt" >&2
    fail "vamptap-dumpcap links forbidden macOS UI/audio frameworks"
  fi
  pass "otool -L confirms zero UI/AppKit/CoreAudio/Metal/QuartzCore linkages"
elif [ "$OS" = Linux ]; then
  ldd "$DUMPCAP" > "$WORK/libs.txt" 2>&1 || true
  forbidden='libX11|libxcb|libwayland|libGL|libEGL|libvulkan|libgtk|libgdk|libQt|libcairo|libpango|libfontconfig|libfreetype|libpulse|libpipewire|libasound|libSDL|libxkb'
  if grep -E -i "$forbidden" "$WORK/libs.txt" > "$WORK/bad_libs.txt"; then
    cat "$WORK/bad_libs.txt" >&2
    fail "vamptap-dumpcap links forbidden Linux UI/audio shared libraries"
  fi
  pass "ldd confirms zero Linux UI/audio shared library linkages"
else
  skip "dynamic linkage inspection not configured for $OS"
fi

# 3. `out/vamptap-dumpcap -v` matches `out/vamptap dumpcap -v` byte-for-byte.
"$VAMPTAP" dumpcap -v > "$WORK/vt_v.out" 2> "$WORK/vt_v.err"
"$DUMPCAP" -v > "$WORK/dc_v.out" 2> "$WORK/dc_v.err"
if ! cmp -s "$WORK/vt_v.out" "$WORK/dc_v.out"; then
  diff -u "$WORK/vt_v.out" "$WORK/dc_v.out" >&2 || true
  fail "stdout mismatch between 'vamptap dumpcap -v' and 'vamptap-dumpcap -v'"
fi
if ! cmp -s "$WORK/vt_v.err" "$WORK/dc_v.err"; then
  diff -u "$WORK/vt_v.err" "$WORK/dc_v.err" >&2 || true
  fail "stderr mismatch between 'vamptap dumpcap -v' and 'vamptap-dumpcap -v'"
fi
[ -s "$WORK/dc_v.out" ] || fail "'vamptap-dumpcap -v' produced empty output"
pass "'vamptap-dumpcap -v' matches 'vamptap dumpcap -v' byte-for-byte"

# 4. `out/vamptap-dumpcap -D` matches `out/vamptap dumpcap -D`.
set +e
"$VAMPTAP" dumpcap -D > "$WORK/vt_D.out" 2> "$WORK/vt_D.err"
vt_d_rc=$?
"$DUMPCAP" -D > "$WORK/dc_D.out" 2> "$WORK/dc_D.err"
dc_d_rc=$?
set -e
[ "$vt_d_rc" -eq "$dc_d_rc" ] || fail "exit code mismatch on -D (vamptap=$vt_d_rc, vamptap-dumpcap=$dc_d_rc)"
if ! cmp -s "$WORK/vt_D.out" "$WORK/dc_D.out"; then
  diff -u "$WORK/vt_D.out" "$WORK/dc_D.out" >&2 || true
  fail "stdout mismatch between 'vamptap dumpcap -D' and 'vamptap-dumpcap -D'"
fi
if [ "$dc_d_rc" -eq 0 ]; then
  [ -s "$WORK/dc_D.out" ] || fail "'vamptap-dumpcap -D' exited 0 with empty interface list"
fi
pass "'vamptap-dumpcap -D' matches 'vamptap dumpcap -D' (exit=$dc_d_rc, $(wc -l < "$WORK/dc_D.out" | tr -d ' ') interfaces)"

# 5. Depth guard rejects runaway self-spawning cleanly with exit 2.
set +e
VAMPTAP_DEPTH=7 "$DUMPCAP" -v > "$WORK/depth.out" 2> "$WORK/depth.err"
depth_rc=$?
set -e
[ "$depth_rc" -eq 2 ] || fail "expected exit 2 when VAMPTAP_DEPTH=7, got $depth_rc"
pass "VAMPTAP_DEPTH guard exits 2 cleanly"

# 6. On macOS with access_bpf (/dev/bpf* RW), verify 1s live loopback capture exits 0.
if [ "$OS" = Darwin ]; then
  if python3 - <<'PY'
import errno, os, sys
for i in range(256):
    try:
        fd = os.open(f"/dev/bpf{i}", os.O_RDWR)
        os.close(fd)
        sys.exit(0)
    except OSError as e:
        if e.errno == errno.EBUSY:
            continue
        if e.errno in (errno.ENOENT, errno.EACCES, errno.EPERM):
            sys.exit(1)
        sys.exit(1)
sys.exit(1)
PY
  then
    TMPDIR="$WORK" "$DUMPCAP" -i lo0 -a duration:1 -q > "$WORK/cap.out" 2> "$WORK/cap.err" \
      || { cat "$WORK/cap.err" >&2; fail "live capture 'vamptap-dumpcap -i lo0 -a duration:1 -q' failed"; }
    pass "live macOS BPF capture 'vamptap-dumpcap -i lo0 -a duration:1 -q' exited 0"
  else
    skip "macOS /dev/bpf* read/write (access_bpf) unavailable; skipping live lo0 capture"
  fi
else
  skip "macOS access_bpf live lo0 check skipped on $OS"
fi

printf 'ALL DUMPCAP SPLIT CHECKS PASSED\n'
