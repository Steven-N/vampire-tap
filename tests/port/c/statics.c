// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Static locals, locals and tags of the same name in several places, differences and comparisons of
// pointers, tables that point into other tables.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int next_id(void) { static int id = 100; return ++id; }
static int other_id(void) { static int id; id -= 2; return id; }

static const char *keep(const char *s)
{
	static char buf[4][16];
	static unsigned at;
	char *p = buf[at++ % 4];
	strncpy(p, s, 15);
	p[15] = 0;
	return p;
}

// two statics of one name in one function
static int blocks(int which)
{
	if (which) { static int n = 10; return n++; }
	else { static int n = 20; return n--; }
}

static int inits(void)
{
	static const char *const names[] = { "zero", "one", "two", NULL };
	static const struct { const char *const *list; int n; } all[] = { { names, 3 }, { names + 1, 2 }, { &names[2], 1 } };
	static int *self = NULL, first = 7;
	if (!self) self = &first;
	(*self)++;
	int sum = 0;
	for (int i = 0; i < 3; i++) sum = sum * 10 + (int)strlen(all[i].list[0]);
	return sum * 100 + first;
}

// a tag, a typedef and an enum of one name mean something else in each function
struct pair { int a, b; };
typedef int32_t value;
static int one(void)
{
	struct pair { int8_t x; int64_t y; } p = { 1, 2 };
	typedef uint8_t value;
	enum { SIZE = 3, LAST };
	value v = 300;
	return (int)(sizeof p * 1000 + v + SIZE * LAST + p.y);
}
static int two(void)
{
	struct pair p = { 1, 2 };
	enum { SIZE = 30, LAST };
	value v = 300;
	{
		struct pair { char c[3]; } q = { "ab" };
		typedef struct pair value;
		value w = q;
		v += (int)sizeof w * 1000 + w.c[1];
	}
	{
		struct pair q = { 5, 6 };
		v += q.b;
	}
	return (int)sizeof p * 100000 + v + LAST - SIZE;
}
static int shadows(int x)
{
	int r = x;
	{ int x = r + 1; r += x; { int x = 1000; r += x; } r += x; }
	for (int x = 0; x < 3; x++) { int r2 = x; { int x = r2 * 2; r += x; } }
	return r + x;
}

static void pointers(void)
{
	int32_t a[10];
	int64_t w[5];
	struct { char c[7]; } odd[6];
	int32_t *p = &a[2], *q = &a[9];
	printf("differ %d %d %d %d\n", (int)(q - p), (int)(p - q), (int)(&w[4] - w), (int)(&odd[5] - &odd[1]));
	printf("bytes %d %d\n", (int)((char *)q - (char *)p), (int)((uint8_t *)&w[1] - (uint8_t *)&w[3]));
	printf("compare %d %d %d %d %d %d\n", p < q, p > q, p <= p, p >= q, p == a + 2, p != &2[a]);
	printf("null %d %d %d\n", p == NULL, !p, p && q);
	ptrdiff_t d = p - q;
	printf("signed %d %d\n", d < 0, (int)(d / 2));
	size_t n = (size_t)(q - p) * sizeof *p;
	printf("size %d\n", (int)n);
	p += 3; p -= 1; --p; q = p + -2;
	printf("moved %d %d\n", (int)(p - a), (int)(q - a));
	const char *s = "key=value", *eq = strchr(s, '='), *end = s + strlen(s);
	printf("%.*s %.*s\n", (int)(eq - s), s, (int)(end - eq - 1), eq + 1);
	int m[3][4] = { { 0 } }, (*row)[4] = m;
	row++;
	(*row)[2] = 5; row[1][3] = 6;
	printf("rows %d %d %d %d\n", m[1][2], m[2][3], (int)(&m[2][1] - &m[0][0]), (int)(&m[2] - m));
	uintptr_t u = (uintptr_t)p;
	printf("as a number %d %d\n", (int32_t *)(u + 4) == p + 1, (int)(u & 3));
	char *z = (char *)a; void *v = z + 6;
	printf("void %d\n", (int)((char *)v - z));
}

// data that points at data before and after it
struct link { const struct link *next; const int *value; const char *name; };
static const int numbers[] = { 10, 20, 30 };
extern const struct link last;
static const struct link chain[] = { { &chain[1], &numbers[2], "a" }, { &last, numbers, "b" } };
const struct link last = { NULL, numbers + 1, &"xyz"[1] };

static int counter;
static int *const where = &counter;
static int bump(int by) { *where += by; return counter; }

int main(void)
{
	for (int i = 0; i < 3; i++) printf("%d %d %d %d\n", next_id(), other_id(), blocks(0), blocks(1));
	const char *a = keep("first"), *b = keep("second");
	printf("%s %s %s\n", a, b, keep("a text that is much too long"));
	printf("%d %d\n", inits(), inits());
	printf("%d %d %d\n", one(), two(), shadows(4));
	pointers();
	for (const struct link *l = chain; l; l = l->next) printf("%s %d\n", l->name, *l->value);
	printf("%d %d %d\n", bump(5), bump(-7), counter);
	return 0;
}
