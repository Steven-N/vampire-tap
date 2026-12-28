/* Vampire Tap - network capture viewer
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Variadic functions: every kind of argument, lists passed on through several levels, copied, read twice.
 */
#include <stdio.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

typedef struct { int a, b; char c; } pair;
enum e { ONE = 1, BIG = 0x7fffffff };

static int sum(int n, ...) { va_list ap; int s = 0; va_start(ap, n); while (n--) s = s * 2 + va_arg(ap, int); va_end(ap); return s; }
/* d int, u unsigned, l 64 bits, f double, s text, c char, p pair, e enum, * pointer to int */
static void vshow(const char *f, va_list ap)
{
	for (; *f; f++) switch (*f) {
	case 'd': printf("%d ", va_arg(ap, int)); break;
	case 'u': printf("%u ", va_arg(ap, unsigned)); break;
	case 'l': printf("%lld ", va_arg(ap, long long)); break;
	case 'f': printf("%g ", va_arg(ap, double)); break;
	case 's': printf("%s ", va_arg(ap, const char *)); break;
	case 'c': printf("%c ", va_arg(ap, int)); break;
	case 'p': { pair p = va_arg(ap, pair); printf("{%d %d %c} ", p.a, p.b, p.c); break; }
	case 'e': printf("%d ", va_arg(ap, enum e)); break;
	case '*': ++*va_arg(ap, int *); break;
	}
	printf("\n");
}
static void show(const char *f, ...) { va_list ap; va_start(ap, f); vshow(f, ap); va_end(ap); }
static void twice(const char *f, ...) { va_list ap, again; va_start(ap, f); va_copy(again, ap); vshow(f, ap); vshow(f, again); va_end(again); va_end(ap); }
static int vformat(char *to, size_t n, const char *f, va_list ap) { return vsnprintf(to, n, f, ap); }
static int format(char *to, size_t n, const char *f, ...) { va_list ap; int r; va_start(ap, f); r = vformat(to, n, f, ap); va_end(ap); return r; }
static const char *proto(int depth, const char *f, ...)
{
	static char buf[4][100]; char here[100]; va_list ap;
	va_start(ap, f); vsnprintf(here, sizeof here, f, ap); va_end(ap);
	if (depth) return proto(depth - 1, "[%d %s %s]", depth, here, proto(0, "<%s>", here));
	static int k; k = (k + 1) & 3; strcpy(buf[k], here); return buf[k];
}
static int next(va_list *ap) { return va_arg(*ap, int); }
static int by_pointer(int n, ...) { va_list ap; int s = 0; va_start(ap, n); while (n-- > 0) { s = s * 10 + next(&ap); if (n) { s += va_arg(ap, int); n--; } } va_end(ap); return s; }
static double average(int n, ...) { va_list ap; double s = 0; int i; va_start(ap, n); for (i = 0; i < n; i++) s += i & 1 ? va_arg(ap, double) : (double)va_arg(ap, int); va_end(ap); return s / n; }
static pair make(int n, ...) { va_list ap; pair p; va_start(ap, n); p.a = va_arg(ap, int); p.b = n > 1 ? va_arg(ap, int) : -1; p.c = 'm'; va_end(ap); return p; }

int main(void)
{
	pair p = { 3, 4, 'p' }; int counter = 5; uint8_t b = 200; int8_t s = -5; uint16_t w = 65535; float f = 1.25f; bool t = true; char ch = 'q'; int64_t l = -1LL << 40;
	printf("%d %d %d\n", sum(0), sum(3, 1, 2, 3), sum(5, b, s, w, t, ch));
	show("dulfscpe", -1, 4000000000u, l, 2.5, "text", 'x', p, BIG);
	show("ddddfc", b, s, w, t, f, ch);
	show("*d*p", &counter, counter, &counter, make(2, 7, 8)); printf("%d\n", counter);
	twice("pfld", p, 0.5, 1LL << 50, 9);
	char buf[40]; int n = format(buf, sizeof buf, "%s-%05d|%-4s|%x|%.2f", "ab", 42, "c", 255, f); printf("%d %s\n", n, buf);
	n = format(buf, 8, "%s", "too long for it"); printf("%d %s\n", n, buf);
	printf("%s\n", proto(2, "%d-%s", 1, "x"));
	printf("%s %s\n", proto(0, "a%d", sum(2, 1, 1)), proto(1, "b"));
	printf("%d %g\n", by_pointer(4, 1, 2, 3, 4), average(4, 1, 2.5, 3, 4.5));
	printf("%d %d %d\n", make(1, 6).a, make(1, 6).b, make(2, 6, sum(2, 3, 4)).b);
	void (*through)(const char *, ...) = show; through("sdfl", "through", 1, 2.0, 3LL);
	int (*plain)(int, ...) = sum; printf("%d\n", plain(3, plain(2, 1, 1), sum(1, 5), 1));
	printf("%s %c %5.1f %lld %% %u %p\n", "all", 'z', 3.14159, (long long)l, 7u, (void *)0);
	return 0;
}
