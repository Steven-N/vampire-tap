/* Vampire Tap - network capture viewer
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Calls through pointers: tables of functions with 0 to 9 arguments of mixed types, call-backs, structs.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

typedef struct { int a; double b; char c; } triple;
static int calls;
static int f0(void) { return ++calls; }
static bool f1(bool b) { return !b; }
static uint8_t f2(uint8_t a, int8_t b) { return a + b; }
static int64_t f3(int64_t a, uint8_t b, int c) { return a * b - c; }
static double f4(double a, float b, int c, bool d) { return d ? a * b : a - c; }
static float f5(float a, double b, uint16_t c, int64_t d, char e) { return a + b + c + d + e; }
static const char *f6(const char *s, int n, bool up, char *to, size_t max, uint8_t pad)
{
	size_t i = 0;
	for (; i < max - 1 && n--; i++) to[i] = *s ? up && *s >= 'a' && *s <= 'z' ? *s - 32 : *s : pad, *s ? s++ : s;
	to[i] = 0;
	return to;
}
static uint64_t f7(uint64_t a, uint32_t b, uint16_t c, uint8_t d, int8_t e, int16_t f, int32_t g) { return a + b * 2ULL + c * 3 + d * 5 + e * 7 + f * 11 + (int64_t)g * 13; }
static triple f8(triple t, int a, triple *u, double b, bool c, uint8_t d, int64_t e, char f) { t.a += a + u->a + c + d + e; t.b += b; t.c = f; u->a = 0; return t; }
static void f9(int *r, uint8_t a, double b, bool c, int64_t d, float e, uint16_t f, char g, uint64_t h) { *r = a + b + c + d + e + f + g + h; }
static int16_t neg16(int16_t v) { return -v; }
static uint16_t un16(int v) { return v; }

struct ops { const char *name; int (*init)(void); int64_t (*mul)(int64_t, uint8_t, int); double (*num)(double, float, int, bool); void (*many)(int *, uint8_t, double, bool, int64_t, float, uint16_t, char, uint64_t); };
static const struct ops ops[] = { { "first", f0, f3, f4, f9 }, { "second", .num = f4, .init = &f0 } };

typedef int (*binary)(int, int);
static int add(int a, int b) { return a + b; }
static int sub(int a, int b) { return a - b; }
static int apply(binary f, int a, int b) { return f(a, b); }
static binary choose(char c) { switch (c) { case '+': return add; case '-': return sub; default: return NULL; } }
static binary (*chooser)(char) = choose;
static int compare(const void *a, const void *b) { int x = *(const int *)a, y = *(const int *)b; return x < y ? -1 : x > y; }
static int compare_names(const void *a, const void *b) { return strcmp(*(const char *const *)a, *(const char *const *)b); }
static void each(int n, void (*f)(int, void *), void *user) { for (int i = 0; i < n; i++) f(i, user); }
static void total(int i, void *user) { *(int *)user += i * i; }
static int fact(int (*self)(), int n) { return n < 2 ? 1 : n * self(self, n - 1); }

int main(void)
{
	int (*p0)(void) = f0; bool (*p1)(bool) = f1; uint8_t (*p2)(uint8_t, int8_t) = f2; float (*p5)(float, double, uint16_t, int64_t, char) = f5;
	const char *(*p6)(const char *, int, bool, char *, size_t, uint8_t) = f6; uint64_t (*p7)(uint64_t, uint32_t, uint16_t, uint8_t, int8_t, int16_t, int32_t) = f7;
	triple (*p8)(triple, int, triple *, double, bool, uint8_t, int64_t, char) = f8;
	printf("%d %d %d\n", p0(), (*p0)(), (**p0)());
	printf("%d %d %d\n", p1(false), p1(true), p1(256));
	printf("%d %d %d\n", p2(250, 10), p2(3, -4), p2(511, 200));
	printf("%lld %lld\n", (long long)ops[0].mul(-5000000000LL, 200, -7), (long long)ops[0].mul(3, -1, 1));
	printf("%g %g\n", ops[1].num(1.5, 2.25f, 3, true), ops[0].num(1.5, 2, 3, 0));
	printf("%g\n", p5(0.5f, 0.25, 65535, -3, 'a'));
	char buf[20]; printf("%s %s\n", p6("hello there", 5, true, buf, sizeof buf, '.'), "|");
	printf("%s\n", p6("hi", 30, false, buf, 8, '.'));
	printf("%llu\n", (unsigned long long)p7(1ULL << 40, 4000000000u, 65535, 255, -128, -32768, INT32_MIN));
	triple t = { 1, 2.5, 'x' }, u = { 100, 0, 0 }, v = p8(t, 2, &u, 0.5, 3 > 2, 200, -1000000, 'z');
	printf("%d %g %c %d %d %c\n", v.a, v.b, v.c, u.a, t.a, t.c);
	int r; ops[0].many(&r, 1, 2.9, true, 1000, 0.2f, 5, 'a', 7); printf("%d\n", r);
	printf("%d %d\n", ops[1].mul == NULL, ops[1].many != NULL);
	for (unsigned i = 0; i < 2; i++) printf("%s %d\n", ops[i].name, ops[i].init());
	printf("%d %d %d\n", apply(add, 3, 4), apply(choose('-'), 3, 4), chooser('+')(5, 6));
	printf("%d %d\n", choose('?') == NULL, choose('+') == add);
	int nums[] = { 5, -3, 99, 0, 7, -3 }; qsort(nums, 6, sizeof *nums, compare);
	for (int i = 0; i < 6; i++) printf("%d ", nums[i]);
	const char *names[] = { "tcp", "arp", "udp", "dns" }; qsort(names, 4, sizeof *names, compare_names);
	for (int i = 0; i < 4; i++) printf("%s ", names[i]);
	printf("\n");
	int sum = 0; each(10, total, &sum); printf("%d %d\n", sum, fact(fact, 6));
	binary both[2][2] = { { add, sub }, { sub, add } }; printf("%d %d\n", both[1][0](9, 1), (*both[0][0])(9, 1));
	int16_t (*q)(int16_t) = neg16; uint16_t (*q2)(int) = un16; printf("%d %d %d\n", q(-32768), q(40000), q2(-1));
	const struct ops *o = ops; int (*got)(void) = (o + 1)->init; printf("%d %d\n", got(), (calls++, got)());
	return 0;
}
