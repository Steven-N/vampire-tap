/* Vampire Tap - network capture viewer
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * float and double: conversions to and from integers, also out of range, rounding, comparisons, NaN.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <math.h>

static const double probes[] = { 0.0, -0.0, 0.4, 0.5, 0.999, -0.4, -0.999, 1.5, -1.5, 127.9, 128.0, 255.0, 255.9, -128.9, 32767.5, 65535.9,
	16777217.0, 2147483647.0, 2147483646.5, 4294967295.0, 9007199254740993.0, 1e15, -2147483648.0, 9.2e18, 1.8e19 };
/* C leaves these open; what the Mac's processor does is what Wireshark users see */
static const double wild[] = { 2147483648.0, 3e9, 4294967296.0, 1e10, -1.0, -5.5, -2147483649.0, -1e10, 1e19, 1e20, -1e19, 1e300, -1e300 };
static volatile double zero = 0;

static float half(float f) { return f / 2; }
static double grow(float f, int i, double d) { return f * i + d; }
static unsigned bits(float f) { unsigned u; memcpy(&u, &f, 4); return u; }
static unsigned long long dbits(double f) { unsigned long long u; memcpy(&u, &f, 8); return u; }
static int order(double a, double b) { return (a < b) | (a > b) << 1 | (a <= b) << 2 | (a >= b) << 3 | (a == b) << 4 | (a != b) << 5 | !(a < b) << 6 | !(a > b) << 7 | !(a == b) << 8; }

int main(void)
{
	for (unsigned i = 0; i < sizeof probes / sizeof *probes; i++) {
		double d = probes[i]; float f = d;
		printf("%.17g %.9g %lld %llu", d, f, (long long)d, d < 0 ? 0ULL : (unsigned long long)d);
		if (fabs(d) < 2147483648.0) printf(" %d %d", (int)d, (int)f);
		if (d >= 0 && d < 4294967296.0) printf(" %u", (unsigned)d);
		if (fabs(d) < 128) printf(" %d", (int8_t)d);
		if (d >= 0 && d < 256) printf(" %d", (uint8_t)d);
		if (fabs(d) < 32768) printf(" %d", (int16_t)f);
		printf(" %d %d\n", (bool)d, d ? 1 : 0);
	}
	for (unsigned i = 0; i < sizeof wild / sizeof *wild; i++) {
		double d = wild[i]; float f = d;
		printf("%g: %d %u %lld %llu %d %u\n", d, (int)d, (unsigned)d, (long long)d, (unsigned long long)d, (int)f, (unsigned)f);
	}
	for (unsigned i = 0; i < sizeof wild / sizeof *wild; i++) {
		double d = wild[i];
		printf("%g: %d %d %d %d\n", d, (uint8_t)d, (int8_t)d, (uint16_t)d, (int16_t)d);
	}
	static const long long whole[] = { 0, 1, -1, 16777217, -16777217, 2147483647, 9007199254740993LL, INT64_MAX, INT64_MIN, 0x7fffffffffffff80LL };
	for (unsigned i = 0; i < sizeof whole / sizeof *whole; i++)
		printf("%x %llx %x %llx %x %x %x\n", bits(whole[i]), dbits(whole[i]), bits((unsigned long long)whole[i]), dbits((unsigned long long)whole[i]), bits((int)whole[i]), bits((unsigned)whole[i]), bits((uint8_t)whole[i]));

	double nan = zero / zero, inf = 1 / zero;
	double v[] = { 1, 2, nan, inf, -inf, -0.0 };
	for (int i = 0; i < 6; i++) { for (int j = 0; j < 6; j++) printf("%x ", order(v[i], v[j])); printf("\n"); }
	printf("%d %d %d %d %d\n", !nan, nan ? 1 : 2, nan && 1, !(nan > 1), (bool)nan);
	printf("%d %u %d\n", (int)nan, (unsigned)inf, (int)-inf);

	float f = 0.1f; double d = 0.1;
	printf("%d %d %d\n", f == d, f == (float)d, f == 0.1f);
	printf("%.9g %.17g %.17g\n", f + f + f, f * 3.0, d * 3);
	f += 0.2; f *= 3; f -= 1; f /= 7;
	printf("%.9g\n", f);
	int i = 10; i *= 1.55; printf("%d ", i); i += 0.9; printf("%d ", i); i -= 0.5; printf("%d ", i); i /= 0.3f; printf("%d\n", i);
	uint8_t b = 250; b += 3.7; printf("%d ", b); b *= 0.5; printf("%d ", b); b++; printf("%d\n", b);
	long long l = 1LL << 60; l += 0.5; printf("%lld ", l); l *= 1.5f; printf("%lld\n", l);
	printf("%.9g %.17g\n", half(3), grow(1.1f, 3, 0.25));
	printf("%.17g %.17g\n", 1 / 3.0, 1.0f / 3);
	printf("%d %d\n", 7 / 2 * 2.0 == 6, (int)(0.1 + 0.7) * 10);
	f = 1e10f; f++; printf("%.9g ", f); d = 1.5; d--; --d; printf("%g ", d); printf("%g %g\n", d++, ++d);
	printf("%g %g %g\n", -d, -(double)0, 0.0 * -1);
	printf("%d %d\n", signbit(-0.0) != 0, isnan(nan) != 0);
	unsigned u = 3000000000u; f = u; d = u; printf("%.9g %.17g %.9g\n", f, d, (float)-(double)u);
	printf("%s\n", 0.5 ? "yes" : "no");
	static const float table[] = { 1, 2.5, 1.0 / 3, 3e-40, 1e39, -7 };
	static const double dtable[] = { 1.0f / 3, 5 / 2, 5 / 2., 1e-310, 'a', -(1 << 3) };
	for (int k = 0; k < 6; k++) printf("%x %llx\n", bits(table[k]), dbits(dtable[k]));
	return 0;
}
