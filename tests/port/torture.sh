#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Checks that the translator (port/) keeps the meaning of C: small C programs are translated, linked
# into one Blood program, and run one by one. What they print and return is compared with the same
# programs built by clang for macOS.
#
#   torture.sh [PATTERN..]     all programs, or those whose names match a shell pattern
#   torture.sh -l [PATTERN..]  only lists the names
#
#   torture.sh 'own/*'         the programs of tests/port/c, written for what Wireshark uses
#   torture.sh 'gcc/pr*' gcc/20000112-1
#
# The programs:
#   own/NAME    tests/port/c/NAME.c. They print what they calculate
#   gcc/NAME    gcc.c-torture/execute of gcc; ieee/NAME its directory ieee. They abort when wrong
#   cts/NAME    the c-testsuite. Their output is given
#   rnd/NUMBER  random calculations, written by random.awk with this number as the seed
#
# gcc, ieee and cts are not copied into this repository. To fetch them (22 MB):
#
#   . ~/Library/Caches/vampire-tap/env.sh
#   mkdir -p $VT_REF/work/torture/dl/gcc $VT_REF/work/torture/dl/c-testsuite
#   cd $VT_REF/work/torture/dl/gcc
#   git clone --depth 1 --filter=blob:none --sparse https://github.com/gcc-mirror/gcc.git src
#   git -C src sparse-checkout set --no-cone gcc/testsuite/gcc.c-torture/execute/ \
#       /gcc/testsuite/gcc.dg/pr98304-1.c '/gcc/testsuite/gcc.dg/tree-ssa/pr1057*.c' \
#       '/gcc/testsuite/gcc.dg/tree-ssa/pr1099*.c' /gcc/testsuite/gcc.dg/tree-ssa/pr30314.c
#   cd ../c-testsuite
#   git clone --depth 1 https://github.com/c-testsuite/c-testsuite.git src
#
# Nothing of them is run but the C programs themselves.
#
# Programs that use what Wireshark never does are in torture.skip, each with the reason.
# Results: $OUT/set/$SET/results.tsv (name, verdict, reason). Translated code: package/src/ws/UNIT.
#
#   PORT   the translator (default: built from port/ into $OUT/port-bin when it is older than port/src)
#   RT     the directory with Blood's libc (default: src/rt)
#   SET    a name for this run; runs with different names can go on at the same time (default all).
#          Take a new name after a file went away from src/rt
#   JOBS   how many processes at a time (default 5)
#   LIMIT  seconds of processor time for one program (default 10)
#   OPT    how much the Blood compiler optimizes (default 1)
#   RANDOMS  how many of the rnd programs there are (default 40)
set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
if [ -z "${VT_REF:-}" ]; then
	if [ -f "$HOME/Library/Caches/vampire-tap/env.sh" ]; then
		. "$HOME/Library/Caches/vampire-tap/env.sh"
	else
		VT_REF="${TMPDIR:-/tmp}/vampire-tap-ref"
	fi
fi
HOST_OS=$(uname -s)
HOST_ARCH=$(uname -m)
OUT=${OUT:-$VT_REF/work/torture}
SET=${SET:-all}
W=$OUT/set/$SET
PKG=$W/package
RT=${RT:-$repo/src/rt}
JOBS=${JOBS:-5}
LIMIT=${LIMIT:-10}
OPT=${OPT:-1}
RANDOMS=${RANDOMS:-40}
CTS=$OUT/dl/c-testsuite/src/tests/single-exec
GCC=$OUT/dl/gcc/src/gcc/testsuite/gcc.c-torture/execute
export OUT W PKG RT LIMIT VT_REF here repo HOST_OS HOST_ARCH

stage() { echo "$(date +%T) $1" >> "$W/times.txt"; }
only=0
[ "${1:-}" = -l ] && { only=1; shift; }

# name, unit, file, expected output (or -)
programs() {
	for f in "$here"/c/*.c; do [ -f "$f" ] && b=$(basename "$f" .c) && echo "own/$b	o_$b	$f	-"; done
	for f in "$GCC"/*.c; do [ -f "$f" ] && b=$(basename "$f" .c) && echo "gcc/$b	g_$b	$f	-"; done
	for f in "$GCC"/ieee/*.c; do [ -f "$f" ] && b=$(basename "$f" .c) && echo "ieee/$b	i_$b	$f	-"; done
	for f in "$CTS"/*.c; do [ -f "$f" ] && b=$(basename "$f" .c) && echo "cts/$b	s_$b	$f	$f.expected"; done
	i=0; while [ $i -lt "$RANDOMS" ]; do i=$((i + 1)); echo "rnd/$i	r_$i	$OUT/rnd/$i.c	-"; done
}
chosen() {
	programs | while IFS='	' read -r name unit file want; do
		if [ $# -gt 0 ]; then
			hit=0
			for p in "$@"; do case $name in $p) hit=1;; esac; done
			[ $hit = 1 ] || continue
		fi
		echo "$name	$(printf '%s' "$unit" | tr -c 'A-Za-z0-9' _)	$file	$want"
	done
}

mkdir -p "$W/tr" "$OUT/tree" "$OUT/nat" "$W/run" "$PKG/src/app" "$PKG/src/ws" "$PKG/src/rt" "$PKG/image"
: >> "$PKG/image/image.bin"
chosen "$@" > "$W/chosen.tsv"
[ $only = 1 ] && { cut -f1 "$W/chosen.tsv"; exit; }
mkdir -p "$OUT/rnd"
sed -n 's|^rnd/\([0-9]*\)	.*|\1|p' "$W/chosen.tsv" | while read -r i; do
	[ "$OUT/rnd/$i.c" -nt "$here/random.awk" ] || { awk -v seed="$i" -f "$here/random.awk" > "$OUT/rnd/.$i.$$" && mv "$OUT/rnd/.$i.$$" "$OUT/rnd/$i.c"; }
done

if [ -z "${PORT:-}" ] || [ ! -x "$PORT" ] || [ -n "$(find "$repo/port/src" -newer "$PORT" -name '*.blood')" ]; then
	PORT=$OUT/port-bin
	if [ ! -x "$PORT" ] || [ -n "$(find "$repo/port/src" -newer "$PORT" -name '*.blood')" ]; then
		(cd "$repo/port" && blood build port.main --opt 2 -o "$PORT" 2>&1 | tail -5) || exit 1
	fi
fi
export PORT

# Base clang flags for translating into the 32-bit target (works without $VT_REF/cenv).
BASE_RSP="$VT_REF/cenv/flags/base.rsp"
if [ ! -f "$BASE_RSP" ]; then
	BASE_RSP="$W/base.rsp"
	cat > "$BASE_RSP" <<X
-target wasm32-unknown-unknown -fsyntax-only -nostdinc -fno-builtin -ferror-limit=0
'-Dvisibility(x)=' -U__SIZEOF_INT128__
-isystem $repo/port/cenv/include
X
fi
export BASE_RSP

# Standalone TRY/CATCH headers and native reference when the Wireshark source cache is absent (e.g. CI).
if [ ! -f "$VT_REF/cenv/flags/wireshark.rsp" ] || [ ! -f "$VT_REF/src/epan/except.c" ]; then
	mkdir -p "$W/exc-port/epan" "$W/exc-port/wsutil" "$W/exc-nat/epan"
	cp "$repo/port/cenv/overlay/exceptions.h" "$W/exc-port/epan/exceptions.h"
	cat > "$W/exc-port/wsutil/ws_assert.h" <<'X'
#pragma once
#define WS_NORETURN __attribute__((noreturn))
X
	cat > "$W/exc-port/epan/except.h" <<'X'
#pragma once
#include <stdarg.h>
#include <stddef.h>
#define G_STMT_START do
#define G_STMT_END while (0)
#define WS_NORETURN __attribute__((noreturn))
typedef struct {
	unsigned long long except_group;
	unsigned long long except_code;
} except_id_t;
typedef struct {
	except_id_t volatile except_id;
	const char *volatile except_message;
	void *volatile except_dyndata;
} except_t;
struct except_stacknode { int dummy; };
int except_init(void);
WS_NORETURN void except_rethrow(except_t *except);
WS_NORETURN void except_throw(long long group, long long code, const char *msg);
WS_NORETURN void except_throwd(long long group, long long code, const char *msg, void *data);
WS_NORETURN void except_vthrowf(long long group, long long code, const char *fmt, va_list vl);
WS_NORETURN void except_throwf(long long group, long long code, const char *fmt, ...);
#define except_code(E) ((E)->except_id.except_code)
#define except_group(E) ((E)->except_id.except_group)
#define except_message(E) ((E)->except_message)
#define except_data(E) ((E)->except_dyndata)
X
	cat > "$W/exc-nat/epan/exceptions.h" <<'X'
#pragma once
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

#define XCEPT_GROUP_WIRESHARK 1
#define BoundsError             1
#define ContainedBoundsError    2
#define ReportedBoundsError     3
#define FragmentBoundsError     4
#define TypeError               5
#define DissectorError          6
#define ScsiBoundsError         7
#define OutOfMemoryError        8
#define ReassemblyError         9

typedef struct { unsigned long except_group; unsigned long except_code; } except_id_t;
typedef struct { except_id_t volatile except_id; const char *volatile except_message; void *volatile except_dyndata; } except_t;
typedef struct _vt_exc_frame {
	struct _vt_exc_frame *prev;
	int is_cleanup;
	void (*fn)(void *);
	void *ctx;
	jmp_buf jmp;
	except_t exc;
} _vt_exc_frame_t;

int except_init(void);
void _vt_exc_push(_vt_exc_frame_t *f);
void _vt_exc_pop(_vt_exc_frame_t *f);
void _vt_exc_push_clean(_vt_exc_frame_t *f, void (*fn)(void *), void *ctx);
void _vt_exc_pop_clean(int call);
__attribute__((noreturn)) void except_throw(long group, long code, const char *msg);
__attribute__((noreturn)) void except_throwf(long group, long code, const char *fmt, ...);
__attribute__((noreturn)) void _vt_exc_rethrow(except_t *e);
void _vt_exc_free(except_t *e);

#define EXCEPT_CODE ((exc)->except_id.except_code)
#define GET_MESSAGE ((exc)->except_message)

#define TRY { \
	_vt_exc_frame_t _vtf; \
	except_t *volatile exc = &_vtf.exc; \
	volatile int _vt_st = 0; \
	volatile int _vt_armed = 1; \
	_vtf.exc.except_dyndata = NULL; \
	_vt_exc_push(&_vtf); \
	if (setjmp(_vtf.jmp) != 0) { \
		_vt_armed = 0; \
		if (_vt_st == 0) { \
			_vt_st = 1; \
			_vt_armed = 1; \
			_vt_exc_push(&_vtf); \
			if (setjmp(_vtf.jmp) != 0) { _vt_armed = 0; _vt_st = 3; } \
		} else { \
			_vt_st = 3; \
		} \
	} \
	if (_vt_st == 0)

#define _VT_HANDLER(cond) \
	if (_vt_st == 0 && _vt_armed) { _vt_exc_pop(&_vtf); _vt_armed = 0; } \
	if (_vt_st == 1 && (cond) && (_vt_st = 2))

#define CATCH(x) _VT_HANDLER(EXCEPT_CODE == (unsigned long)(x))
#define CATCH2(x, y) _VT_HANDLER(EXCEPT_CODE == (unsigned long)(x) || EXCEPT_CODE == (unsigned long)(y))
#define CATCH3(x, y, z) _VT_HANDLER(EXCEPT_CODE == (unsigned long)(x) || EXCEPT_CODE == (unsigned long)(y) || EXCEPT_CODE == (unsigned long)(z))
#define CATCH4(w, x, y, z) _VT_HANDLER(EXCEPT_CODE == (unsigned long)(w) || EXCEPT_CODE == (unsigned long)(x) || EXCEPT_CODE == (unsigned long)(y) || EXCEPT_CODE == (unsigned long)(z))
#define CATCH5(v, w, x, y, z) _VT_HANDLER(EXCEPT_CODE == (unsigned long)(v) || EXCEPT_CODE == (unsigned long)(w) || EXCEPT_CODE == (unsigned long)(x) || EXCEPT_CODE == (unsigned long)(y) || EXCEPT_CODE == (unsigned long)(z))
#define CATCH_BOUNDS_ERRORS CATCH5(BoundsError, FragmentBoundsError, ReportedBoundsError, ContainedBoundsError, ScsiBoundsError)
#define CATCH_ALL _VT_HANDLER(1)

#define FINALLY \
	if (_vt_armed) { _vt_exc_pop(&_vtf); _vt_armed = 0; } \
	if (1)

#define ENDTRY \
	if (_vt_armed) { _vt_exc_pop(&_vtf); _vt_armed = 0; } \
	if (_vt_st == 1 || _vt_st == 3) { _vt_exc_rethrow(exc); } \
	if (_vt_st == 2) { _vt_exc_free(exc); } \
}

#define THROW(x) except_throw(XCEPT_GROUP_WIRESHARK, (x), NULL)
#define THROW_ON(c, x) do { if ((c)) except_throw(XCEPT_GROUP_WIRESHARK, (x), NULL); } while (0)
#define THROW_MESSAGE(x, y) except_throw(XCEPT_GROUP_WIRESHARK, (x), (y))
#define THROW_MESSAGE_ON(c, x, y) do { if ((c)) except_throw(XCEPT_GROUP_WIRESHARK, (x), (y)); } while (0)
#define THROW_FORMATTED(x, ...) except_throwf(XCEPT_GROUP_WIRESHARK, (x), __VA_ARGS__)
#define RETHROW do { _vt_exc_rethrow(exc); } while (0)

#define CLEANUP_PUSH(f, a) { _vt_exc_frame_t _vtc; _vt_exc_push_clean(&_vtc, (f), (a));
#define CLEANUP_POP _vt_exc_pop_clean(0); }
#define CLEANUP_CALL_AND_POP _vt_exc_pop_clean(1); }
X
	cat > "$W/exc-nat/except.c" <<'X'
#include <epan/exceptions.h>
static _vt_exc_frame_t *top;
int except_init(void) { top = NULL; return 1; }
void _vt_exc_push(_vt_exc_frame_t *f) { f->is_cleanup = 0; f->prev = top; top = f; }
void _vt_exc_pop(_vt_exc_frame_t *f) { if (top == f) top = f->prev; }
void _vt_exc_push_clean(_vt_exc_frame_t *f, void (*fn)(void *), void *ctx) {
	f->is_cleanup = 1; f->fn = fn; f->ctx = ctx; f->prev = top; top = f;
}
void _vt_exc_pop_clean(int call) {
	_vt_exc_frame_t *f = top;
	if (!f) return;
	top = f->prev;
	if (call) f->fn(f->ctx);
}
static __attribute__((noreturn)) void raise_exc(long group, long code, const char *msg, void *dyn) {
	while (top && top->is_cleanup) {
		_vt_exc_frame_t *c = top;
		top = c->prev;
		c->fn(c->ctx);
	}
	if (!top) abort();
	_vt_exc_frame_t *h = top;
	top = h->prev;
	h->exc.except_id.except_group = (unsigned long)group;
	h->exc.except_id.except_code = (unsigned long)code;
	h->exc.except_message = msg;
	h->exc.except_dyndata = dyn;
	longjmp(h->jmp, 1);
}
void except_throw(long group, long code, const char *msg) { raise_exc(group, code, msg, NULL); }
void except_throwf(long group, long code, const char *fmt, ...) {
	char *buf = (char *)malloc(1024);
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(buf, 1024, fmt, ap);
	va_end(ap);
	raise_exc(group, code, buf, buf);
}
void _vt_exc_rethrow(except_t *e) {
	void *dyn = e->except_dyndata;
	e->except_dyndata = NULL;
	raise_exc((long)e->except_id.except_group, (long)e->except_id.except_code, e->except_message, dyn);
}
void _vt_exc_free(except_t *e) {
	if (e->except_dyndata) { free(e->except_dyndata); e->except_dyndata = NULL; }
}
X
fi

# ---------------------------------------------------------------------------
# Blood's side of the program
# ---------------------------------------------------------------------------

p=$PKG
cat > "$p/package.blood" <<'X'
Package {
    name: "torture"
    version: "0.1.0"
    entry: "app.main"
    caps: [.Fs, .Env, .Stdio, .Clock, .Scheduler, .Process, .Net]
    ffi: .Some { value: Ffi {
        symbols: ["vt_win_*", "vt_npcap_*", "getifaddrs", "freeifaddrs", "getaddrinfo", "freeaddrinfo", "getnameinfo", "sysctlbyname", "calloc", "free", "bcopy", "select", "mkfifo", "mmap", "proc_listallpids", "proc_pidinfo", "proc_pidfdinfo", "proc_name", "proc_pidpath", "sysctl", "fork", "posix_spawn_file_actions_addchdir_np", "getrlimit", "setrlimit", "setsockopt", "recvfrom"]
    } }
}
X
for f in "$RT"/*.blood "$repo"/src/rt/ops.blood "$repo"/src/rt/except.blood; do
	cmp -s "$f" "$p/src/rt/$(basename "$f")" || cp "$f" "$p/src/rt/"
done
export VT_RT=$p/src/rt

# ---------------------------------------------------------------------------
# Translate, and build and run with clang
# ---------------------------------------------------------------------------

cat > "$W/one.sh" <<'X'
# one.sh UNIT FILE, any number of times: writes tr/UNIT.* and nat/UNIT.out, .code
old="-Wno-implicit-function-declaration -Wno-implicit-int -Wno-int-conversion -Wno-incompatible-function-pointer-types -Wno-return-type -Wno-return-mismatch"
while [ $# -ge 2 ]; do
	u=$1 f=$2; shift 2
	t=$W/tr/$u j=$OUT/tree/$u n=$OUT/nat/$u
	std=-std=gnu17 more= nat=
	if [ ! -f "$j.done" ] || [ ! -f "$n.code" ] || [ "$f" -nt "$j.done" ]; then
		grep -qE 'fgnu89-inline|std=gnu89' "$f" && std=-std=gnu89
		# TRY and CATCH: use Wireshark's own except.c when cached, else standalone fallback
		if grep -q '<epan/exceptions.h>' "$f"; then
			if [ -f "$VT_REF/cenv/flags/wireshark.rsp" ] && [ -f "$VT_REF/src/epan/except.c" ]; then
				more="@$VT_REF/cenv/flags/wireshark.rsp"
				nat="-I$here/c/native -I$VT_REF/src -I$VT_REF/src/include $VT_REF/src/epan/except.c"
			else
				more="-isystem $W/exc-port"
				nat="-I$W/exc-nat $W/exc-nat/except.c"
			fi
		fi
		# old programs call printf without a declaration: clang's own knowledge of it stands in
		grep -q 'printf *(' "$f" && ! grep -q '<stdio.h>' "$f" && more="$more -fbuiltin"
	fi
	# clang's tree, and what clang refuses
	if [ ! -f "$j.done" ] || [ "$f" -nt "$j.done" ]; then
		rm -f "$j.clang"
		clang -w $old $std "@$BASE_RSP" $more -Xclang -ast-dump=json "$f" > "$j.json" 2> "$j.clang" && rm -f "$j.clang" || rm -f "$j.json"
		: > "$j.done"
	fi
	if [ ! -f "$t.done" ] || [ "$PORT" -nt "$t.done" ] || [ "$j.done" -nt "$t.done" ]; then
		rm -f "$t.blood" "$t.link" "$t.err"
		if [ -f "$j.json" ]; then
			"$PORT" unit "$j.json" "$u" "$f" "$t" alone 2> "$t.err" || echo "translator failed with $?" >> "$t.err"
			[ -s "$t.err" ] || rm -f "$t.err"
		fi
		: > "$t.done"
	fi
	if [ ! -f "$n.code" ] || [ "$f" -nt "$n.code" ]; then
		rm -f "$n.code" "$n.out"
		src_nat=$f
		# Blood lowers float-to-int with llvm.fptosi.sat / fptoui.sat (ARM64 saturating semantics).
		# On non-ARM64 hosts (e.g. Linux x86_64 CI), match saturating casts in the native reference for own/floats.
		if [ "$u" = o_floats ] && [ "$HOST_ARCH" != arm64 ] && [ "$HOST_ARCH" != aarch64 ]; then
			src_nat="$W/nat_floats.c"
			awk '
				BEGIN {
					print "#include <stdint.h>"
					print "#include <math.h>"
					print "static int _vt_i32(double d) { if (isnan(d)) return 0; if (d >= 2147483647.0) return INT32_MAX; if (d <= -2147483648.0) return INT32_MIN; return (int)d; }"
					print "static unsigned _vt_u32(double d) { if (isnan(d) || d <= 0.0) return 0u; if (d >= 4294967295.0) return UINT32_MAX; return (unsigned)d; }"
					print "static long long _vt_i64(double d) { if (isnan(d)) return 0; if (d >= 9223372036854775808.0) return INT64_MAX; if (d <= -9223372036854775808.0) return INT64_MIN; return (long long)d; }"
					print "static unsigned long long _vt_u64(double d) { if (isnan(d) || d <= 0.0) return 0ULL; if (d >= 18446744073709551616.0) return UINT64_MAX; return (unsigned long long)d; }"
				}
				{
					gsub(/\(int\)d/, "_vt_i32(d)")
					gsub(/\(int\)f/, "_vt_i32(f)")
					gsub(/\(unsigned\)d/, "_vt_u32(d)")
					gsub(/\(unsigned\)f/, "_vt_u32(f)")
					gsub(/\(long long\)d/, "_vt_i64(d)")
					gsub(/\(unsigned long long\)d/, "_vt_u64(d)")
					gsub(/\(uint8_t\)d/, "(uint8_t)_vt_u32(d)")
					gsub(/\(int8_t\)d/, "(int8_t)_vt_i32(d)")
					gsub(/\(uint16_t\)d/, "(uint16_t)_vt_u32(d)")
					gsub(/\(int16_t\)d/, "(int16_t)_vt_i32(d)")
					gsub(/\(int\)nan/, "_vt_i32(nan)")
					gsub(/\(unsigned\)inf/, "_vt_u32(inf)")
					gsub(/\(int\)-inf/, "_vt_i32(-inf)")
					print
				}
			' "$f" > "$src_nat"
		fi
		# without fused multiply-add, which gives other last digits
		if clang -w -O0 -fwrapv -ffp-contract=off -fno-strict-aliasing $old $std $nat "$src_nat" -o "$n" -lm 2> "$n.err"; then
			(cd "$W/run" && ulimit -t 10 && exec "$n") > "$n.out" 2>/dev/null < /dev/null
			echo $? > "$n.code"
			# glibc prints "(nil)" for %p of NULL while macOS libc and rt/format.blood print "0x0"
			if [ "$HOST_OS" = Linux ] && [ "$u" = o_variadic ]; then
				sed 's/(nil)/0x0/g' "$n.out" > "$n.out.tmp" && mv "$n.out.tmp" "$n.out"
			fi
			rm -f "$n" "$n.err"
		else echo refused > "$n.code"; : > "$n.out"; fi
	fi
done
X
: > "$W/times.txt"; stage translate
cut -f2,3 "$W/chosen.tsv" | tr '	' '\n' | xargs -P "$JOBS" -n 40 sh "$W/one.sh" 2>/dev/null

# ---------------------------------------------------------------------------
# Link and check; what does not type-check is left out, and counts as a failure
# ---------------------------------------------------------------------------

touch "$here/torture.skip"
: > "$W/bad.tsv"
cut -f2 "$W/chosen.tsv" | while read -r u; do [ -s "$W/tr/$u.link" ] && echo "$u"; done > "$W/units.all"
# skipped ones do not go into the program
awk -F'\t' 'FILENAME ~ /skip$/ { if ($1 !~ /^#/) skip[$1] = 1; next } FILENAME ~ /chosen/ { if ($1 in skip) no[$2] = 1; next } !($1 in no)' \
	"$here/torture.skip" "$W/chosen.tsv" "$W/units.all" > "$W/units.lst"

write_main() {
	{
		cat <<'X'
// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Written by tests/port/torture.sh.

namespace app

/// `torture IMAGE UNIT`: runs one of the C programs.
pub fn main() -> u8 fails { std.sys.IoError } {
    provide { std.sys.Host, rt.System, ws.call.All } {
        let args = std.os.args()
        let c = rt.Cx.new_machine(std.sys.Fs.read(args[0])?)
        let argv = c.malloc(16u32)
        let name = c.malloc(args[1].len().to_u32() + 1u32)
        let s = std.bytes.of_str(args[1])
        for i in 0u64..s.len() { c.set_u8(name + i.to_u32(), s[i]) }
        c.set_u8(name + s.len().to_u32(), 0u8)
        c.set_u32(argv, name)
        c.set_u32(argv + 4u32, 0u32)
        let r = try { program(mut c, args[1], [1u64, argv.to_u64()])? } catch { rt.Thrown { .. } => {
            if c.exc_group == rt.EXIT_GROUP { (c.exc_code & 255u32).to_u64() } else {
                std.sys.Stdio.eprintln("unhandled exception ${c.exc_code}")
                134u64
            }
        } }
        let _ = c.fflush(0)
        if c.fault { std.sys.Stdio.eprintln("memory fault"); return 99u8 }
        r.to_u8()
    }
}

fn program(mut c: rt.Cx, name: str, a: [u64]) -> u64 needs { rt.World } fails { rt.Thrown } {
    match name {
X
		while read -r u; do sed -n "s/^fn ${u}_main /        \"$u\" => /p" "$W/tr/$u.link"; done < "$W/units.lst"
		cat <<'X'
        _ => 97u64
    }
}
X
	} > "$p/src/app/main.blood"
}

stage "link and check"
round=0
while :; do
	round=$((round + 1))
	write_main
	rm -f "$W/tr/linked"/call[0-9]*.blood
	"$PORT" link "$W/tr" "$W/units.lst" "$p" 2> "$W/link.txt" || { cat "$W/link.txt"; exit 1; }
	(cd "$p" && blood check --all-errors > "$W/check.txt" 2>&1) && break
	# the units that the messages are about
	grep -oE "src/ws/[A-Za-z0-9_]+[/.]|ws\.[ogis]_[A-Za-z0-9_]+" "$W/check.txt" | sed 's|src/ws/||; s|^ws\.||; s|[/.]$||' | LC_ALL=C sort -u > "$W/bad.now"
	LC_ALL=C sort "$W/units.lst" > "$W/units.sorted"
	LC_ALL=C comm -12 "$W/bad.now" "$W/units.sorted" > "$W/bad.new"
	[ -s "$W/bad.new" ] || { echo "blood check fails, and not in a test:"; head -30 "$W/check.txt"; exit 1; }
	# the first message about each, with the line it points at
	awk 'FNR == NR { want[$1] = 1; next }
		/^\[/ { u = ""; if (match($0, /src\/ws\/[A-Za-z0-9_]+/)) { u = substr($0, RSTART + 7, RLENGTH - 7); msg = $0; sub(/^\[[a-z]*\] (rejected )?/, "", msg); sub(/ at src.*/, "", msg); gsub(/\t/, " ", msg) } next }
		/^ *[0-9]+ \| / && u != "" && (u in want) && !(u in done) { done[u] = 1; code = $0; sub(/^ *[0-9]+ \| */, "", code); gsub(/\t/, " ", code); print u "\t" substr(code, 1, 220) " -- " substr(msg, 1, 160) }
		END { for (u in want) if (!(u in done)) print u "\tsee check.txt" }' "$W/bad.new" "$W/check.txt" >> "$W/bad.tsv"
	LC_ALL=C sort "$W/units.lst" | LC_ALL=C comm -23 - "$W/bad.new" > "$W/units.next"
	mv "$W/units.next" "$W/units.lst"
	[ $round -gt 12 ] && { echo "blood check still fails after $round rounds"; exit 1; }
done
stage build
(cd "$p" && blood build app.main --opt "$OPT" -o "$W/torture-bin" > "$W/build.txt" 2>&1) || { tail -20 "$W/build.txt"; exit 1; }

# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

cat > "$W/run.sh" <<'X'
# run.sh UNIT FILE WANT, any number of times: writes run/UNIT.code, .out, .err, and .same when the output is right
cd "$W/run" || exit 1
while [ $# -ge 3 ]; do
	u=$1 ref=$3; shift 3
	[ "$ref" = - ] && ref=$OUT/nat/$u.out
	rm -f "$u.code" "$u.same"
	(ulimit -t "$LIMIT"; exec "$W/torture-bin" "$PKG/image/image.bin" "$u") > "$u.out" 2> "$u.err" < /dev/null
	echo $? > "$u.code"
	cmp -s "$u.out" "$ref" && echo same > "$u.same"
done
X
stage run
awk -F'\t' 'FNR == NR { on[$1] = 1; next } $2 in on { print $2; print $3; print $4 }' "$W/units.lst" "$W/chosen.tsv" |
	xargs -P "$JOBS" -n 30 sh "$W/run.sh" 2>/dev/null

# ---------------------------------------------------------------------------
# Verdicts
# ---------------------------------------------------------------------------

stage verdicts
# the first line of each file DIR/*.KIND as KIND, unit, line
firsts() { (cd "$1" && find . -name "*.$2" -size +0 -exec awk -v k="$2" 'FNR == 1 { f = FILENAME; sub(/^\.\//, "", f); sub(/\.[a-z]*$/, "", f); gsub(/\t/, " "); print k "\t" f "\t" substr($0, 1, 160) }' {} +); }
{
	awk -F'\t' '!/^#/ && NF > 1 { print "skip\t" $1 "\t" $2 }' "$here/torture.skip"
	awk -F'\t' '{ print "bad\t" $1 "\t" $2 }' "$W/bad.tsv"
	(cd "$OUT/tree" && find . -name '*.clang' -size +0 -exec awk '
		FNR == 1 { seen = 0 }
		/error: / && !seen { seen = 1; f = FILENAME; sub(/^\.\//, "", f); sub(/\.clang$/, "", f); gsub(/\t/, " "); sub(/.*error: /, ""); print "clang\t" f "\t" $0 }' {} +)
	firsts "$W/tr" err | sed 's/^err/note/'
	firsts "$OUT/nat" code | sed 's/^code/native/'
	sed 's/^/ran	/' "$W/units.lst"
	firsts "$W/run" code; firsts "$W/run" same; firsts "$W/run" err
	sed 's/^/test	/' "$W/chosen.tsv"
} | awk -F'\t' '
	$1 != "test" { is[$1, $2] = $3 == "" ? "yes" : $3; next }
	{
		name = $2; u = $3; want = $5; nat = is["native", u]; code = is["code", u]; split(name, part, "/")
		note = is["note", u]; sub(/.*\//, "", note); if (note != "") note = " [" note "]"
		# a program that is wrong as macOS builds it (64-bit pointers) has to be right here all the same
		right = part[1] == "own" ? nat : 0
		same = is["same", u] != "" || (nat != right && want == "-")
		if (is["skip", name] != "") say("skip", is["skip", name])
		else if (is["clang", u] != "") say("skip", "clang refuses it for this target: " is["clang", u])
		else if (is["bad", u] != "") say("FAIL", "not valid Blood: " is["bad", u])
		else if (is["ran", u] == "") say("FAIL", "not translated" note)
		else if (code != right) say("FAIL", "status " code ", not " right "; " is["err", u] "; clang on macOS: " nat note)
		else if (!same) say("FAIL", "other output" note)
		else if (note != "") say("FAIL", "runs, but the translator complained" note)
		else say("pass", nat == right ? "" : "clang on macOS: " nat)
	}
	function say(v, why) { print name "\t" v "\t" why }' > "$W/results.tsv"

grep '	FAIL	' "$W/results.tsv"
awk -F'\t' '{ split($1, a, "/"); n[a[1] " " $2]++; s[a[1]] = 1; t[$2]++ } END { for (k in s) printf "%s: %d pass, %d fail, %d skipped\n", k, n[k " pass"], n[k " FAIL"], n[k " skip"]; printf "all: %d pass, %d fail, %d skipped\n", t["pass"], t["FAIL"], t["skip"] }' "$W/results.tsv"
stage end
[ -s "$W/results.tsv" ] && ! grep -q '	FAIL	' "$W/results.tsv"
