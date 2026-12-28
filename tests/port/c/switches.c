// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// switch: ranges, falling through, declarations before the first case, Duff's device, `continue` and
// `break` in loops around and inside, cases of every integer type.
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

static const char *range(int c)
{
	switch (c) {
	case '0' ... '9': return "digit";
	case 'a' ... 'f':
	case 'A' ... 'F': return "hex";
	case 'g' ... 'z':
	case 'G' ... 'Z': return "letter";
	case -5 ... -1: return "negative";
	case 1000: return "thousand";
	}
	return "other";
}

static int through(int n)
{
	int r = 0;
	switch (n) {
	case 5: r += 5;
		/* FALLTHROUGH */
	case 4: r += 4;
	case 3: r += 3; break;
	default: r = 100;
	case 1: r += 1;
	case 0: r *= 2; break;
	case 2: ;
	}
	return r;
}

// the declaration is never run, but the name is there
static int before(int n)
{
	switch (n) {
		int t;
	case 1: t = 10; n += t; break;
	case 2: t = 20; n += t;
	default: n += 1;
	}
	return n;
}

static void duff(char *to, const char *from, int count)
{
	int n = (count + 7) / 8;
	switch (count % 8) {
	case 0: do { *to++ = *from++;
	case 7:      *to++ = *from++;
	case 6:      *to++ = *from++;
	case 5:      *to++ = *from++;
	case 4:      *to++ = *from++;
	case 3:      *to++ = *from++;
	case 2:      *to++ = *from++;
	case 1:      *to++ = *from++;
		} while (--n > 0);
	}
}

static int loops(int n)
{
	int sum = 0;
	for (int i = 0; i < n; i++) {
		switch (i % 7) {
		case 0: continue;
		case 1: sum += 1; break;
		case 2:
			if (i > 10) break;
			sum += 2;
			continue;
		case 3: {
			int j = 0;
			while (true) {
				if (++j > 3) break;
				if (j == 2) continue;
				sum += j;
			}
			break;
		}
		case 4: sum += 4;
			if (i > 20) return sum;
		default:
			if (i == 12) break;
			sum += 100;
		}
		sum += 1000;
	}
	return sum;
}

static int nested(int a, int b)
{
	int r = 0;
	switch (a) {
	case 1:
		switch (b) {
		case 1: r = 11; break;
		case 2: r = 12;
		default: r += 5;
		}
		r += 100;
		break;
	case 2:
		if (b == 1) { r = 21; break; }
		if (b == 2) r = 22;
		else { r = 23; }
		r += 200;
		// falls through
	case 3: r += 3;
	}
	return r;
}

static int with_do(int n)
{
	int steps = 0;
	do {
		switch (n & 3) {
		case 0: n -= 1; continue;
		case 1: n -= 3; break;
		case 2: n /= 2; continue;
		default: n -= 2;
		}
		steps += 10;
	} while (steps++ < 40 && n > 0);
	return steps * 1000 + n;
}

enum color { RED, GREEN = 5, BLUE, NONE = -1 };

static int by_enum(enum color c) { switch (c) { case RED: return 1; case GREEN: return 2; case BLUE: return 3; case NONE: return 4; } return 0; }
static int by_u8(uint8_t c) { switch (c) { case 0: return 1; case 200 ... 255: return 2; case 128: return 3; default: return 4; } }
static int by_i8(int8_t c) { switch (c) { case -128: return 1; case -56 ... -1: return 2; case 127: return 3; default: return 4; } }
static int by_u32(uint32_t c) { switch (c) { case 0xffffffffu: return 1; case 0x80000000u: return 2; case 7: return 3; default: return 4; } }
static int by_u64(uint64_t c) { switch (c) { case UINT64_MAX: return 1; case 0x100000000ull: return 2; case 0: return 3; default: return 4; } }
static int by_i64(int64_t c) { switch (c) { case INT64_MIN: return 1; case -1: return 2; case 1ll << 40: return 3; default: return 4; } }
static int by_bool(bool c) { switch (c) { case true: return 1; case false: return 2; } return 3; }

// the value has a side effect, and is there once
static int once(int *p) { switch ((*p)++) { case 0: case 1: return *p; case 2: *p = 50; } return -*p; }

// only a default, an empty one, one without a match
static int odd(int n)
{
	switch (n) { default: n *= 2; }
	switch (n) { }
	switch (n) { case 4: n = 9; }
	switch (n) { case 1: case 2: case 3: default: break; }
	switch (n) case 9: n = 81;
	return n;
}

// goto between cases
static int hops(int n)
{
	int r = 0;
	switch (n) {
	case 1: r = 1; goto two;
	case 2:
	two:
		r += 2; break;
	case 3: r = 3; goto out;
	case 4: r = 4; goto out;
	default: r = 9;
	}
	r += 100;
out:
	return r;
}

int main(void)
{
	const int c[] = { '0', '9', 'a', 'F', 'G', 'z', ' ', -1, -5, -6, 1000, 1001 };
	for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) printf("%d %s\n", c[i], range(c[i]));
	for (int i = -1; i < 7; i++) printf("%d: %d %d\n", i, through(i), before(i));
	const char *text = "The quick brown fox jumps over it";
	for (int n = 1; n < 33; n += 5) { char to[40] = ""; duff(to, text, n); printf("%d <%s>\n", n, to); }
	for (int n = 0; n < 40; n += 6) printf("loops(%d) %d\n", n, loops(n));
	for (int a = 0; a < 5; a++) printf("nested %d %d %d\n", nested(a, 1), nested(a, 2), nested(a, 3));
	for (int n = 0; n < 60; n += 7) printf("with_do(%d) %d\n", n, with_do(n));
	printf("enum %d %d %d %d %d\n", by_enum(RED), by_enum(GREEN), by_enum(BLUE), by_enum(NONE), by_enum((enum color)3));
	printf("u8 %d %d %d %d\n", by_u8(0), by_u8(255), by_u8(128), by_u8((uint8_t)300));
	printf("i8 %d %d %d %d\n", by_i8(-128), by_i8(-1), by_i8((int8_t)127), by_i8((int8_t)200));
	printf("u32 %d %d %d %d\n", by_u32(-1), by_u32(1u << 31), by_u32(7), by_u32(8));
	printf("u64 %d %d %d %d\n", by_u64(-1), by_u64(1ull << 32), by_u64(0), by_u64(0xffffffffu));
	printf("i64 %d %d %d %d\n", by_i64(INT64_MIN), by_i64(-1), by_i64(1ll << 40), by_i64(0));
	printf("bool %d %d\n", by_bool(5), by_bool(0));
	int k = 0;
	for (int i = 0; i < 5; i++) { int r = once(&k); printf("once %d %d\n", r, k); }
	for (int i = 0; i < 4; i++) printf("odd %d hops %d\n", odd(i), hops(i));
	printf("hops %d %d\n", hops(4), hops(5));
	return 0;
}
