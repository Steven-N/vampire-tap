/* Vampire Tap - network capture viewer
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Integers of 8, 16 and 32 bits: promotion, wrapping, signs, comparisons.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>

static const int probes[] = { 0, 1, 2, 3, 7, 15, 100, 127, 128, 129, 200, 254, 255, 256, 257, 32767, 32768, 40000, 65535, 65536,
	0x7fffffff, -1, -2, -100, -127, -128, -129, -255, -256, -32768, -32769, -2147483647 - 1 };
#define N (int)(sizeof probes / sizeof *probes)

static unsigned long long mix(unsigned long long h, long long v) { return (h ^ (unsigned long long)v) * 1099511628211ULL + (h >> 29); }

/* every operator on each pair of types; the sum tells whether one of the 32 * 32 results differs */
#define PAIR(A, B) do { \
	unsigned long long h = 1; \
	for (int i = 0; i < N; i++) for (int j = 0; j < N; j++) { \
		A a = (A)probes[i]; B b = (B)probes[j]; \
		h = mix(h, a + b); h = mix(h, a - b); h = mix(h, a * b); h = mix(h, a & b); h = mix(h, a | b); h = mix(h, a ^ b); \
		if (b != 0 && !((long long)b == -1 && (long long)a < -2147483647)) { h = mix(h, a / b); h = mix(h, a % b); } \
		h = mix(h, a < b); h = mix(h, a > b); h = mix(h, a <= b); h = mix(h, a >= b); h = mix(h, a == b); h = mix(h, a != b); \
		h = mix(h, a << (j % 31)); h = mix(h, a >> (j % 31)); h = mix(h, -a); h = mix(h, ~a); h = mix(h, !a); h = mix(h, +a); \
		h = mix(h, a ? b : a); h = mix(h, a && b); h = mix(h, a || b); \
		{ A x = a; x += b; h = mix(h, x); } { A x = a; x -= b; h = mix(h, x); } { A x = a; x *= b; h = mix(h, x); } \
		{ A x = a; x &= b; h = mix(h, x); } { A x = a; x |= b; h = mix(h, x); } { A x = a; x ^= b; h = mix(h, x); } \
		{ A x = a; x <<= (j & 7); h = mix(h, x); } { A x = a; x >>= (j & 7); h = mix(h, x); } \
		if (b != 0 && !((long long)b == -1 && (long long)a < -2147483647)) { A x = a; x /= b; h = mix(h, x); x = a; x %= b; h = mix(h, x); } \
		{ A x = a; B y = x++ + --b; h = mix(h, x); h = mix(h, y); h = mix(h, b); } \
		h = mix(h, (A)(a + b)); h = mix(h, (B)(a - b)); h = mix(h, (uint8_t)a + (int8_t)b); h = mix(h, (uint16_t)a * (int16_t)b); \
	} \
	printf("%-9s %-9s %016llx\n", #A, #B, h); \
} while (0)

#define ALL(A) PAIR(A, int8_t); PAIR(A, uint8_t); PAIR(A, int16_t); PAIR(A, uint16_t); PAIR(A, int32_t); PAIR(A, uint32_t); PAIR(A, int64_t); PAIR(A, uint64_t); PAIR(A, bool)

static uint8_t sum8(const uint8_t *p, int n) { uint8_t s = 0; while (n--) s += *p++; return s; }
static uint16_t sum16(const uint8_t *p, int n) { uint32_t s = 0; for (int i = 0; i + 1 < n; i += 2) s += p[i] << 8 | p[i + 1]; while (s >> 16) s = (s & 0xffff) + (s >> 16); return ~s; }
static int8_t s8(int v) { return v; }
static uint8_t u8(int v) { return v; }
static int16_t s16(int v) { return v; }
static bool truth(int v) { return v; }

int main(void)
{
	ALL(int8_t); ALL(uint8_t); ALL(int16_t); ALL(uint16_t); ALL(int32_t); ALL(uint32_t); ALL(int64_t); ALL(uint64_t);

	uint8_t a = 200, b = 100;
	int8_t c = -128;
	uint16_t w = 65535;
	printf("%d %d %d %d\n", a + b, (uint8_t)(a + b), a - 2 * b, (a + b) >> 1);
	printf("%d %d %d\n", c - 1, -c, (int8_t)-c);
	printf("%u %d %d\n", w * w, w + 1, (uint16_t)(w + 1));
	printf("%d %d\n", a > c, (unsigned)a > (unsigned)c);
	printf("%d %d\n", ~a, (uint8_t)~a);
	printf("%d %d\n", a << 24 >> 24, (int)((unsigned)a << 24) >> 24);
	printf("%d\n", c >> 1);
	a = -1; b = 256 + 3; c = 255; w = -2;
	printf("%d %d %d %d\n", a, b, c, w);
	a += 10; b -= 5; c *= 3; w <<= 9;
	printf("%d %d %d %d\n", a, b, c, w);
	a = 7; a = a++ + 250; printf("%d\n", a);
	uint8_t bytes[] = { 1, 2, 250, 255, 128, 127, 9, 77 };
	printf("%d %d\n", sum8(bytes, 8), sum16(bytes, 8));
	printf("%d %d %d %d %d\n", s8(200), u8(-3), s16(40000), truth(256), truth(0));
	printf("%d %d\n", s8(200) == 200, u8(-1) == -1);
	bytes[3]++; bytes[0]--; bytes[0]--; bytes[5] += 200; bytes[6] = -bytes[6]; bytes[7] ^= 0xff;
	for (int i = 0; i < 8; i++) printf("%d ", bytes[i]);
	printf("\n");
	bool t = 5; printf("%d ", t); t++; printf("%d ", t); t += 254; printf("%d ", t); t--; printf("%d ", t); t = 0.4; printf("%d ", t); t |= 8; printf("%d\n", t);
	unsigned u = 3; int n = -5;
	printf("%d %u %u %d\n", n < u, n + u, n / u, n / 2);
	printf("%d %d %d %d\n", -7 / 2, -7 % 2, 7 / -2, 7 % -2);
	char ch = 0xe9; printf("%d %d %d\n", ch, ch == 0xe9, (unsigned char)ch == 0xe9);
	printf("%d %d\n", 'a' + 1, '\xff');
	return 0;
}
