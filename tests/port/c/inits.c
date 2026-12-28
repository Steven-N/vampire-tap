/* Vampire Tap - network capture viewer
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Initializers: designated, nested, unnamed unions, in static data and in locals, tables as dissectors have them.
 */
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

typedef struct { uint32_t value; const char *strptr; } value_string;
typedef struct { const char *name; int type; int display; const void *strings; uint64_t bitmask; int id; struct { int parent, ref; } more; } info;
typedef struct { int *p_id; info hf; } reg;
enum { TCP = 6, UDP = 17, LAST = 40 };
struct shape {
	int kind;
	union { struct { int r; } circle; struct { int w, h; }; double any; };
	struct { char tag[4]; union { uint8_t u8; uint16_t u16[2]; }; };
	int after;
};

static int hf_a = -1, hf_b = -1;
static const value_string names[] = { { TCP, "tcp" }, { UDP, "udp" }, { 0, NULL } };
static reg fields[] = {
	{ &hf_a, { "A", 1, 10, names, 0xff00ff00ff00ULL, .more = { 1 } } },
	{ &hf_b, { .name = "B", .strings = &names[1], .bitmask = 1u << 31, .more.ref = -7 } },
};
static const char *const by_number[LAST + 1] = { [TCP] = "tcp", [UDP] = "udp", [LAST] = "last", [1] = "icmp" };
static struct shape shapes[] = {
	{ 1, { { 5 } }, { "abc", { 200 } }, 9 },
	[2] = { .kind = 2, .w = 3, .h = 4, .tag = "xyzw", .u16 = { 1, 0xffff }, .after = 1 },
	{ .any = 2.5, .after = 3, .kind = 7 },
};
static int grid[3][4] = { { 1, 2 }, [2] = { [1] = 5, 6 }, };
static int flat[2][2][2] = { 1, 2, 3, 4, 5 };
static uint8_t bytes[16] = "text", *middle = &bytes[2], exact[4] = "four", rest[] = "more" "of" "it";
static const char *strings[] = { "one", "two" "\0" "three", 0, "" };
static int (*const no_function)(int) = NULL;
static const int *const third = &grid[2][1];
static ptrdiff_t far = &grid[2][0] - &grid[0][0];
static struct { const char *s; int n; } counted[] = { { "abc", sizeof "abc" }, { "", sizeof(fields) / sizeof(fields[0]) } };
static struct shape *link[] = { shapes, shapes + 2, &shapes[3] };
static const struct { uint8_t len; uint8_t v[7]; } keys[] = { { 2, { 1, 2 } }, { 3, "\x01\x02\x03" } };
static float ratio = 3, third_part = 1 / 3.f;
static bool on = 7, off = 0;
static char letters[] = { 'a', 'b', [5] = 'f' };
static int64_t big = -5, bigger = 1LL << 40; static uint8_t small = 300 & 0xff; static int neg = -(int)sizeof(int);
static int first_wins[] = { [0] = 1, [1] = 2, [0] = 3 };

static void dump(const char *w, const void *p, int n) { const uint8_t *b = p; printf("%s:", w); while (n--) printf(" %x", *b++); printf("\n"); }

static int total(const int *v, int n) { int s = 0; while (n--) s = s * 3 + *v++; return s; }

static void locals(int n, const char *name)
{
	int a[5] = { n, [3] = n * 2, n * 3 };
	value_string v[] = { { n, name }, { n + 1 }, [3] = { .strptr = "end" } };
	struct shape s = { .kind = n, .h = n + 1, .tag = { name[0], 'q' }, .u16[1] = n << 8 };
	struct shape k[2] = { s, { .after = n } };
	reg r = { .p_id = a, .hf = { name, .more = { n, n } } };
	uint8_t text[10] = "abc", zeros[6] = { 0 }, some[] = { n, n + 1, [6] = 255 };
	const char *inside[] = { name, "fixed", name + 1 };
	info lone = { .bitmask = (uint64_t)n << 40 };
	printf("%d %d %d %d %d\n", a[0], a[1], a[2], a[3], a[4]);
	printf("%d %s %d %d %d %s %d\n", v[0].value, v[0].strptr, v[1].value, v[1].strptr == NULL, v[2].value, v[3].strptr, (int)(sizeof v / sizeof *v));
	printf("%d %d %d %s %d %d\n", s.kind, s.w, s.h, s.tag, s.u16[1], s.after);
	printf("%d %d %d %d\n", k[0].h, k[1].kind, k[1].after, k[0].u16[1]);
	printf("%d %s %d %d\n", *r.p_id, r.hf.name, r.hf.type, r.hf.more.ref);
	dump("text", text, 10); dump("zeros", zeros, 6); dump("some", some, sizeof some);
	printf("%s %s %s %llx\n", inside[0], inside[1], inside[2], (unsigned long long)lone.bitmask);
	printf("%d\n", total((int[]){ n, 2, n + 3 }, 3));
	const value_string *lit = &(value_string){ n * 7, "literal" };
	printf("%d %s\n", lit->value, lit->strptr);
	for (int i = 0; i < 3; i++) { int fresh[3] = { i }; fresh[1] += i; fresh[2]++; printf("%d%d%d ", fresh[0], fresh[1], fresh[2]); }
	printf("\n");
}

int main(void)
{
	for (int i = 0; names[i].strptr; i++) printf("%u=%s ", names[i].value, names[i].strptr);
	printf("\n");
	*fields[0].p_id = 5; *fields[1].p_id = 6;
	for (int i = 0; i < 2; i++) {
		info *h = &fields[i].hf;
		printf("%s %d %d %s %llx %d %d %d\n", h->name, h->type, h->display, ((const value_string *)h->strings)->strptr, (unsigned long long)h->bitmask, h->id, h->more.parent, h->more.ref);
	}
	printf("%d %d\n", hf_a, hf_b);
	for (int i = 0; i <= LAST; i++) if (by_number[i]) printf("%d:%s ", i, by_number[i]);
	printf("\n");
	for (unsigned i = 0; i < sizeof shapes / sizeof *shapes; i++) printf("%d %d %d %.4s %d %d %g\n", shapes[i].kind, shapes[i].w, shapes[i].h, shapes[i].tag, shapes[i].u16[1], shapes[i].after, i == 3 ? shapes[i].any : 0);
	printf("%d %d %d\n", total(grid[0], 12), total(flat[0][0], 8), (int)(sizeof shapes / sizeof *shapes));
	dump("bytes", bytes, 16); dump("exact", exact, 4); dump("rest", rest, sizeof rest); dump("letters", letters, sizeof letters);
	printf("%c %s %d %d %d %d\n", *middle, strings[1], strings[2] == 0, strings[3][0], strings[1][4], no_function == NULL);
	printf("%d %d\n", *third, (int)far);
	printf("%d %d\n", counted[0].n, counted[1].n);
	printf("%d %d %d\n", link[1]->kind, link[2]->after, link[0] == shapes);
	dump("keys", keys, sizeof keys);
	printf("%g %.9g %d %d %lld %lld %d %d %d %d\n", ratio, third_part, on, off, (long long)big, (long long)bigger, small, neg, first_wins[0], first_wins[1]);
	locals(3, "name"); locals(-1, "other");
	return 0;
}
