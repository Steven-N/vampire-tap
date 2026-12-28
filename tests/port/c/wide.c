/* Vampire Tap - network capture viewer
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * 64-bit integers: shifts, multiplication, division, mixing with smaller ones, built-ins.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>

static uint64_t be(const uint8_t *p, int n) { uint64_t v = 0; while (n--) v = v << 8 | *p++; return v; }
static uint64_t rotl(uint64_t v, unsigned n) { return n ? v << n | v >> (64 - n) : v; }
static uint64_t mulhi(uint64_t a, uint64_t b)
{
	uint64_t al = (uint32_t)a, ah = a >> 32, bl = (uint32_t)b, bh = b >> 32;
	uint64_t mid = ah * bl + (al * bl >> 32);
	return ah * bh + (mid >> 32) + ((al * bh + (uint32_t)mid) >> 32);
}
static int64_t extend(uint64_t v, int bits) { return (int64_t)(v << (64 - bits)) >> (64 - bits); }

int main(void)
{
	static const uint8_t bytes[] = { 0x80, 1, 2, 3, 4, 5, 6, 0xff };
	for (int n = 0; n <= 8; n++) printf("%llx %lld\n", (unsigned long long)be(bytes, n), (long long)extend(be(bytes, 8), n ? n * 8 : 1));
	uint64_t x = 0x123456789abcdefULL;
	int64_t s = -0x123456789abcdefLL;
	for (unsigned i = 0; i < 64; i += 7) printf("%u %llx %llx %llx %lld %lld\n", i, x << i, x >> i, rotl(x, i), s >> i, (long long)((uint64_t)s << i));
	printf("%llx %llx\n", x * 0x9e3779b97f4a7c15ULL, mulhi(x << 7, 0x9e3779b97f4a7c15ULL));
	printf("%lld %lld %llu %llu\n", s / 1000003, s % 1000003, x / 1000003, x % 1000003);
	printf("%lld %lld\n", s / -7, s % -7);
	uint32_t a = 4000000000u, b = 4000000000u; int i = -3; uint8_t c = 255; int16_t h = -2;
	printf("%u %llu %llu\n", a * b, (uint64_t)a * b, (unsigned long long)(a * b));
	printf("%lld %llu %lld\n", (long long)a + i, (unsigned long long)i, (long long)(a + i));
	printf("%lld %lld\n", x + i, s * h);
	printf("%d %d %d\n", (int64_t)i < (int64_t)a, i < a, x > i);
	printf("%llx %llx %llx\n", (uint64_t)c << 56, (unsigned long long)(c << 24), (unsigned long long)((uint32_t)c << 24));
	printf("%llx %llx\n", 1ULL << 63, ~0ULL >> 1);
	printf("%d %d\n", (int)x, (int)(x >> 32));
	x += c; x -= h; x *= i; x ^= a; x |= 1ULL << 40; x &= ~0xffULL; x <<= 3; x >>= 1; x %= 1000000007; x /= 3;
	printf("%llu\n", (unsigned long long)x);
	s += a; s -= c; s *= h; s >>= 5; s /= i; s %= 100000;
	printf("%lld\n", (long long)s);
	a += x; a -= s; a >>= x & 31; a = a << 5 | a >> 27; i += s; i <<= 3; h += x; c -= s;
	printf("%u %d %d %d\n", a, i, h, c);
	printf("%d %d %d %d\n", __builtin_clz(1), __builtin_clzll(1ULL << 40), __builtin_ctz(8), __builtin_ctzll(1ULL << 40));
	printf("%d %d %x %llx %x\n", __builtin_popcount(0xf0f0), __builtin_popcountll(~0ULL), __builtin_bswap32(0x12345678), (unsigned long long)__builtin_bswap64(0x123456789abcdef0ULL), __builtin_bswap16(0x1234));
	int r; unsigned ur; uint64_t ul; int64_t sl; uint8_t ub; size_t z;
	bool o = __builtin_add_overflow(2147483647, 1, &r); printf("%d %d\n", o, r);
	o = __builtin_sub_overflow(3u, 5u, &ur); printf("%d %u\n", o, ur);
	o = __builtin_mul_overflow(1ULL << 33, 1ULL << 31, &ul); printf("%d %llu\n", o, (unsigned long long)ul);
	o = __builtin_mul_overflow(-4000000000LL, 2, &sl); printf("%d %lld\n", o, (long long)sl);
	o = __builtin_mul_overflow(INT64_MIN, -1, &sl); printf("%d %lld\n", o, (long long)sl);
	o = __builtin_add_overflow(200, 55, &ub); printf("%d %d\n", o, ub);
	o = __builtin_add_overflow(200, 56, &ub); printf("%d %d\n", o, ub);
	o = __builtin_mul_overflow((size_t)5, (size_t)7, &z); printf("%d %d\n", o, (int)z);
	uint64_t v = 0; for (int k = 0; k < 70; k++) v = v * 31 + (v >> 60) + k; printf("%llx\n", (unsigned long long)v);
	for (uint64_t k = 1; k; k *= 1000) printf("%llu ", (unsigned long long)k), k > 1000000000000000ULL ? k = 0 : 0;
	printf("\n");
	return 0;
}
