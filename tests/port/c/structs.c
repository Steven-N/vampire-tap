/* Vampire Tap - network capture viewer
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Structs and unions as values: assigned, passed, returned, compared by member, inside arrays.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

typedef struct { int32_t secs; int32_t nsecs; } nstime;
typedef struct { uint8_t type; int len; const uint8_t *data; void *priv; } address;
typedef struct { uint8_t b[3]; } three;
typedef struct { double x, y; three t; char c; } mixed;
typedef struct { address src, dst; nstime when; union { int i; float f; uint8_t raw[16]; } u; } packet;
struct empty { };
struct node { int v; struct node *next; };
struct one { int only; };

static nstime add(nstime a, nstime b)
{
	a.secs += b.secs; a.nsecs += b.nsecs;
	if (a.nsecs >= 1000000000) { a.nsecs -= 1000000000; a.secs++; }
	return a;
}
static nstime twice(nstime a) { return add(a, a); }
static nstime pick(bool first, nstime a, nstime b) { return first ? a : b; }
static three shift(three t, int by) { for (int i = 0; i < 3; i++) t.b[i] += by; return t; }
static mixed blend(mixed a, int i, mixed b, uint8_t k) { mixed r = { a.x + b.x * i, a.y - b.y, shift(a.t, k), b.c + 1 }; return r; }
static packet swap(packet p) { address t = p.src; p.src = p.dst; p.dst = t; return p; }
static void change(packet p) { p.u.i = 99; p.when.secs = 1; }
static void change_there(packet *p) { p->u.i++; p->when = twice(p->when); }
static struct node *list(struct node *n, int count) { for (int i = 0; i < count; i++) n[i] = (struct node){ i * i, i + 1 < count ? &n[i + 1] : NULL }; return n; }
static struct one single(int i) { return (struct one){ i }; }
static mixed deep(int n, mixed m) { if (n == 0) return m; m = deep(n - 1, m); m.x += n; m.t.b[n % 3]++; return m; }
static int by_address(const nstime *a, const nstime *b) { return a->secs - b->secs; }

static nstime global = { 1, 2 };
static nstime *where(void) { global.secs++; return &global; }

int main(void)
{
	nstime a = { 1, 600000000 }, b = { 2, 700000000 }, c;
	c = add(a, b); printf("%d %d; %d %d\n", c.secs, c.nsecs, a.secs, a.nsecs);
	c = a = b; printf("%d %d\n", c.secs, a.nsecs);
	c = add(add(a, b), twice(add(b, c))); printf("%d %d\n", c.secs, c.nsecs);
	printf("%d %d\n", add(a, b).nsecs, pick(a.secs > 5, a, twice(b)).secs);
	a = add(a, a); printf("%d %d\n", a.secs, a.nsecs);
	*where() = a; printf("%d %d\n", global.secs, global.nsecs);
	where()->nsecs = 5; printf("%d %d\n", global.secs, global.nsecs);
	(b.secs > 1 ? &a : &b)->secs = 40; printf("%d %d\n", a.secs, b.secs);

	three t = { { 1, 2, 3 } }, u[4] = { { { 9 } } };
	u[1] = t; u[2] = shift(u[1], 254); u[3] = u[2] = shift(u[2], 1);
	for (int i = 0; i < 4; i++) printf("%d.%d.%d ", u[i].b[0], u[i].b[1], u[i].b[2]);
	printf("%d\n", shift(t, 5).b[2]);

	mixed m = { 1.5, -2, { { 7, 8, 9 } }, 'a' }, n = blend(m, 3, m, 10);
	printf("%g %g %d %d %d %c\n", n.x, n.y, n.t.b[0], n.t.b[1], n.t.b[2], n.c);
	n = deep(10, n); printf("%g %d %d %d\n", n.x, n.t.b[0], n.t.b[1], n.t.b[2]);
	n = blend(n, 2, blend(m, 1, m, 1), 1); printf("%g %g %d %c\n", n.x, n.y, n.t.b[0], n.c);

	static const uint8_t mac[] = { 1, 2, 3, 4, 5, 6 };
	packet p = { { 1, 6, mac, NULL }, { 2, 4, mac + 1, NULL }, { 10, 20 }, { .i = 7 } }, q;
	q = swap(p); change(q); change_there(&q);
	printf("%d %d %d %d %d %d\n", q.src.type, q.src.data[0], q.dst.len, q.u.i, q.when.secs, p.u.i);
	p.src = q.src; p.dst.data = &q.u.raw[2]; q.u.raw[2] = 77; printf("%d %d %d\n", p.src.len, *p.dst.data, p.src.data == mac + 1);
	packet many[3]; for (int i = 0; i < 3; i++) { many[i] = i ? many[i - 1] : p; many[i].when.nsecs += i; many[i].u.f = i + 0.5f; }
	printf("%d %d %g %x\n", many[2].when.nsecs, many[2].src.type, many[1].u.f, many[1].u.i);
	memcpy(&many[0], &many[2], sizeof many[0]); printf("%g %d\n", many[0].u.f, memcmp(&many[0], &many[2], sizeof many[0]));

	struct node nodes[5]; int sum = 0;
	for (struct node *k = list(nodes, 5); k; k = k->next) sum = sum * 10 + k->v;
	printf("%d %d\n", sum, single(6).only);
	struct empty e1, e2 = {}; e1 = e2; (void)e1;
	struct { int a; struct { int b[2]; } in; } un = { 1, { { 2, 3 } } }, un2 = un; un2.in.b[1]++; printf("%d %d\n", un.in.b[1], un2.in.b[1]);
	struct { struct one o[2]; } w; w.o[0] = single(3); w.o[1] = w.o[0]; w.o[0].only--; printf("%d %d\n", w.o[0].only, w.o[1].only);
	nstime *ap = &a, *bp = &b; *ap = *bp; bp->secs = 0; printf("%d %d %d\n", a.secs, by_address(&a, &b), ap == bp);
	int i = 0; nstime row[3] = { { 1, 1 }, { 2, 2 }, { 3, 3 } }; row[i++] = row[i + 1]; printf("%d %d\n", i, row[0].secs > 1);
	return 0;
}
