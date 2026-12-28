// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Side effects: comma, conditional operator, order of && and ||, compound assignment with a left side
// that does something, values of assignments. Only what C defines, or what every compiler does alike.
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int calls;
static int trace(int id, int v) { calls = calls * 10 + id; return v; }
static void show(const char *what, long long v) { printf("%s = %lld, calls %d\n", what, v, calls); calls = 0; }

static int table[8];
static int *slot(int i) { calls = calls * 10 + 9; return &table[i]; }

struct node { struct node *next; int n; uint8_t small; unsigned bits : 5; int8_t s; };

static void logic(void)
{
	show("and 00", trace(1, 0) && trace(2, 0));
	show("and 10", trace(1, 1) && trace(2, 0));
	show("and 11", trace(1, 5) && trace(2, 7));
	show("or 00", trace(1, 0) || trace(2, 0));
	show("or 10", trace(1, 3) || trace(2, 0));
	show("mix", (trace(1, 0) || trace(2, 1)) && (trace(3, 1) || trace(4, 1)));
	show("mix 2", (trace(1, 0) && trace(2, 1)) || (trace(3, 1) && trace(4, 0)));
	show("not", !(trace(1, 1) && !trace(2, 0)));
	int i = 0;
	if (i++ == 0 && i++ == 1 && i++ == 5 && i++) i = 100;
	show("steps", i);
	bool b = trace(1, 256);
	show("bool", b);
	show("sum of tests", (trace(1, 2) > 1) + (trace(2, 2) == 2) * 4);
}

static void commas(void)
{
	int a = 1, b;
	b = (a += 2, a * 3);
	show("comma", b);
	for (int i = 0, j = 10; i < j; i++, j -= 2) b += i * j;
	show("comma in for", b);
	b = (trace(1, 1), trace(2, 2), trace(3, 3));
	show("comma of calls", b);
	(void)(a++, b++);
	show("comma as a statement", a * 1000 + b);
	if (a = 0, b) a = 7;
	show("comma in if", a);
	while (a--, a > 3) b++;
	show("comma in while", a * 1000 + b);
}

static void conditional(void)
{
	int x = 5, y = 0;
	show("cond", trace(1, 1) ? trace(2, 20) : trace(3, 30));
	show("cond 0", trace(1, 0) ? trace(2, 20) : trace(3, 30));
	x > 3 ? y++ : y--;
	show("cond as a statement", y);
	(x < 3 ? &x : &y)[0] = 77;
	show("cond of addresses", x * 1000 + y);
	show("nested", x == 1 ? 1 : x == 5 ? y == 77 ? 577 : 5 : 0);
	show("without a middle", trace(4, 0) ?: trace(5, 6));
	show("without a middle 2", trace(4, 3) ?: trace(5, 6));
	const char *s = y ? "yes" : NULL;
	show("cond of strings", (int)strlen(s ? s : "none"));
	// the two sides meet in one type
	show("unsigned wins", (x ? -1 : 0u) > 0);
	show("long wins", x ? -1 : 0ll);
	show("double wins", (long long)((x ? 7 : 0.5) / 2 * 10));
	unsigned char uc = 200; signed char sc = -56;
	show("promoted", x ? uc : sc);
}

static void left_sides(void)
{
	int v[6] = { 1, 2, 3, 4, 5, 6 }, *p = v, i = 0;
	*p++ += 10;
	*p++ = 20;
	*++p -= 100;
	show("p moved", p - v);
	show("v0", v[0]); show("v1", v[1]); show("v3", v[3]);
	v[i++] *= 2;
	v[++i] <<= 3;
	show("i", i); show("v0", v[0]); show("v2", v[2]);
	*slot(3) += 5;
	*slot(3) -= 2;
	(*slot(3))++;
	show("slot", table[3]);
	int k = ++*slot(4) + 10;
	show("k", k);
	k = (*slot(4))--;
	show("k 2", k * 10 + table[4]);
	*slot(trace(1, 5)) = 9;
	show("slot 5", table[5]);
	p = v;
	*p++;
	show("p only", p - v);
	uint8_t bytes[4] = { 250, 1, 2, 3 }, *q = bytes;
	*q++ += 10;
	*q++ -= 3;
	*q |= 0x80;
	show("bytes", bytes[0] * 1000000 + bytes[1] * 1000 + bytes[2]);
	struct node a = { 0 }, b = { &a, 1, 2, 3, 4 }, *n = &b;
	n->n++, n->next->n = 40, (n = n->next)->n += 2;
	show("node", b.n * 1000 + a.n);
	n = &b;
	n->small += 255; n->bits += 30; n->s -= 133;
	show("small", n->small); show("bits", n->bits); show("s", n->s);
}

static void values(void)
{
	int a, b, c;
	uint8_t u;
	int8_t s;
	float f;
	bool t;
	struct node n;
	a = b = c = 4;
	show("chain", a + b + c);
	a = u = 300;
	show("through uint8_t", a);
	a = s = 200;
	show("through int8_t", a);
	a = n.bits = 39;
	show("through a field", a);
	double d = f = 0.1;
	show("through float", d == 0.1);
	a = t = 12;
	show("through bool", a);
	a = (b += 3) * (c -= 1);
	show("of +=", a);
	show("of a test", (a = 0) || (a = 5));
	show("while kept", a);
	show("of ++", (a = 5, a++ * 10));
	show("a after it", a);
	int i = 0, sum = 0;
	while ((i = i * 2 + 1) < 100) sum += i;
	show("in while", sum);
	char buf[8], *w = buf;
	const char *r = "abc";
	while ((*w++ = *r++)) ;
	show("copy", (w - buf) * 1000 + buf[2]);
	u = 255;
	show("u++", u++); show("u", u); show("--u", --u); show("u--", u--); show("-u", -u); show("~u", ~u);
	unsigned z = 0;
	show("z--", z--); show("z", z);
}

// a call on the right may change what the left side goes through
static int *way;
static int first[2], second[2];
static int turn(void) { way = second; return 6; }

static void order(void)
{
	static int v[4];
	way = first;
	int n = turn();
	way[0] = n;
	show("first", first[0]); show("second", second[0]);
	v[trace(1, 1)] = trace(2, 3);
	show("one slot", v[1]);
}

int main(void)
{
	logic(); commas(); conditional(); left_sides(); values(); order();
	return 0;
}
