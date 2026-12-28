/* Vampire Tap - network capture viewer
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Bit-fields: signed, unsigned, bool, in units of every size, in unions, packed.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

struct flags { unsigned a : 1; unsigned b : 3; unsigned c : 4; unsigned d : 24; };
struct sign { int a : 1; int b : 3; int c : 12; int d : 16; };
struct tiny { uint8_t lo : 4; uint8_t hi : 4; uint8_t all; };
struct mixed { uint8_t x : 3; uint16_t y : 9; uint32_t z : 17; bool t : 1; char end; };
struct wide { uint64_t a : 5; uint64_t b : 40; uint64_t c : 19; int64_t d : 33; int64_t e : 31; };
struct gaps { unsigned a : 5; unsigned : 3; unsigned b : 8; unsigned : 0; unsigned c : 2; short s; unsigned d : 7; };
struct __attribute__((packed)) tight { uint8_t a; unsigned b : 3; unsigned c : 15; unsigned d : 14; uint16_t e; };
struct big { char name[40]; struct flags f[3]; double v; struct sign s; };
union both { struct { uint32_t low : 8, mid : 16, high : 8; } p; uint32_t whole; uint8_t bytes[4]; };
union header { uint16_t raw; struct { uint16_t len : 12; uint16_t kind : 3; uint16_t last : 1; }; };
enum colour { RED, GREEN, BLUE };
struct coloured { enum colour c : 2; unsigned n : 6; };

static void dump(const char *what, const void *p, size_t n)
{
	const uint8_t *b = p;
	printf("%s:", what);
	while (n--) printf(" %02x", *b++);
	printf("\n");
}

#define SHOW(v) dump(#v, &v, sizeof v)

static struct flags table[] = { { 1, 2, 3, 4 }, { .d = 0xabcdef, .b = 7 }, { .c = 9 } };
static const struct sign constant = { -1, -4, -2048, -32768 };
static struct wide big_one = { 31, 0xfedcba9876ULL, 0x7ffff, -4000000000LL, -1 };

static unsigned sum(struct flags f) { return f.a + f.b + f.c + f.d; }
static struct flags make(unsigned n) { struct flags f = { n, n, n, n }; return f; }

int main(void)
{
	struct flags f;
	memset(&f, 0, sizeof f);
	f.a = 3; f.b = 9; f.c = 0x1f; f.d = 0x1234567;
	printf("%u %u %u %x\n", f.a, f.b, f.c, f.d);
	SHOW(f);
	/* the value of an assignment is what the field holds */
	printf("%u %u\n", f.b = 13, f.d = 0xffffffff);
	f.b++; f.c--; ++f.d; f.a ^= 1;
	printf("%u %u %u %u\n", f.a, f.b, f.c, f.d);
	printf("%u %u\n", f.b++, ++f.b);
	f.b += 6; f.c <<= 2; f.d |= 0x800001; f.d >>= 1; f.b *= 3;
	printf("%u %u %u %u\n", f.a, f.b, f.c, f.d);

	struct sign s;
	memset(&s, 0, sizeof s);
	s.a = 1; s.b = 5; s.c = 0x800; s.d = 0x8001;
	printf("%d %d %d %d\n", s.a, s.b, s.c, s.d);
	printf("%d %d\n", s.b = 7, s.c = 4095);
	s.b--; s.d -= 0x7fff; s.c /= 2;
	printf("%d %d %d %d\n", s.a, s.b, s.c, s.d);
	SHOW(s);
	printf("%d %d\n", s.b < 0, s.b < 1u);

	/* small unsigned fields become int before they are used */
	struct tiny t = { 3, 12, 200 };
	printf("%d %d %d\n", t.lo - t.hi, (t.lo - t.hi) < 0, ~t.lo);
	t.hi = t.lo + 14; t.lo = t.all >> 3;
	SHOW(t);

	struct mixed m;
	memset(&m, 0, sizeof m);
	m.x = 5; m.y = 300; m.z = 100000; m.t = 7; m.end = 'e';
	printf("%d %d %d %d %c\n", m.x, m.y, m.z, m.t, m.end);
	m.t = 0; m.y = ~m.x; m.t |= 4; m.z -= 100001;
	printf("%d %d %d %d\n", m.x, m.y, m.z, m.t);
	SHOW(m);

	struct wide w = big_one;
	printf("%d %llx %d %lld %d\n", (int)w.a, (unsigned long long)w.b, (int)w.c, (long long)w.d, (int)w.e);
	w.b += 0x1000000000ULL; w.d = 1LL << 32; w.e = 1LL << 30; w.a <<= 1; w.c = w.b;
	printf("%d %llx %x %lld %lld\n", (int)w.a, (unsigned long long)w.b, (int)w.c, (long long)w.d, (long long)w.e);
	SHOW(w);
	SHOW(big_one);

	struct gaps g;
	memset(&g, 0xff, sizeof g);
	g.a = 1; g.b = 2; g.c = 1; g.s = 5; g.d = 6;
	SHOW(g);

	struct tight k;
	memset(&k, 0, sizeof k);
	k.a = 1; k.b = 5; k.c = 0x5a5a; k.d = 0x3001; k.e = 0xbeef;
	printf("%d %d %x %x %x %d\n", k.a, k.b, k.c, k.d, k.e, (int)sizeof k);
	SHOW(k);

	union both u;
	u.whole = 0x12345678;
	printf("%x %x %x\n", u.p.low, u.p.mid, u.p.high);
	u.p.mid = 0xabcd; u.bytes[0] = 1;
	printf("%x\n", u.whole);
	union header h = { .raw = 0xd123 };
	printf("%x %d %d\n", h.len, h.kind, h.last);
	h.kind = 2; h.last = 0; h.len++;
	printf("%x\n", h.raw);
	union header h2 = { .len = 5, .last = 1 };
	printf("%x\n", h2.raw);

	struct coloured c = { BLUE, 40 };
	printf("%d %d %d\n", c.c, c.n, c.c == BLUE);
	switch (c.c) { case RED: printf("red\n"); break; case BLUE: printf("blue\n"); break; default: printf("?\n"); }

	for (int i = 0; i < 3; i++) printf("%u ", sum(table[i]));
	printf("%d %d %d %d\n", constant.a, constant.b, constant.c, constant.d);
	printf("%u %u\n", sum(make(5)), make(0x1ffffff).d);

	struct big b = { "name", { { 1, 1, 1, 1 }, { 0 }, { .d = 77 } }, 2.5, { .c = -3 } };
	struct big *p = &b;
	p->f[1].d = p->f[2].d + p->s.c; p->f[1].b = p->f[2].d; p->s.d = p->v * 3;
	printf("%u %u %d %d\n", p->f[1].d, p->f[1].b, p->s.c, p->s.d);
	dump("big.f", p->f, sizeof p->f);
	for (unsigned i = 0; i < 10; i++) { p->f[0].b = i; p->s.b = i; printf("%d:%d ", p->f[0].b, p->s.b); }
	printf("\n");
	return 0;
}
