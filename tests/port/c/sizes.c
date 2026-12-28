// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// sizeof, _Alignof and offsetof. The translator lays structs out itself, so every size is compared with
// the one that clang calculated for the same target: an enum constant is clang's own number. Only
// what differs is printed, and the number of comparisons.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

static int checks;
static void same(const char *what, long ours, long clangs) { checks++; if (ours != clangs) printf("%s: %ld, clang says %ld\n", what, ours, clangs); }

// the size of an object is not constant for the translator's own arithmetic, the enum is clang's
#define SIZE(T) do { enum { C = sizeof(T), A = _Alignof(T) }; static T v[2]; \
	same("size of " #T, (long)((char *)&v[1] - (char *)&v[0]), C); same("sizeof " #T, (long)sizeof v[0], C); same("align of " #T, (long)_Alignof(T), A); } while (0)
#define AT(T, M) do { enum { C = __builtin_offsetof(T, M) }; static T v; \
	same("place of " #T "." #M, (long)((char *)&v.M - (char *)&v), C); } while (0)

struct simple { char a; short b; char c; int d; char e; };
struct wide { char a; int64_t b; char c; double d; float f; };
struct pointers { char a; void *p; char b; int (*f)(int); const char *names[3]; };
struct inner { char tag; struct { short x; char y; } in; union { char c; int64_t w; } u; char end; };
struct __attribute__((packed)) packed { char a; int b; int64_t c; short d; };
struct part_packed { char a; int b __attribute__((packed)); short c; };
struct __attribute__((packed)) packed_in { char a; struct simple s; char b; };
struct aligned { char a; int b __attribute__((aligned(16))); char c; };
struct __attribute__((aligned(32))) whole { int a; };
struct bits { unsigned a : 3, b : 7; int c : 20; unsigned d : 5; uint8_t e : 4; uint8_t f : 5; uint16_t g : 9; };
struct bits64 { uint64_t a : 40; uint64_t b : 30; uint32_t c : 1; };
struct bits_zero { unsigned a : 3; unsigned : 0; unsigned b : 4; unsigned : 5; unsigned c : 25; };
struct bits_mixed { char x; unsigned a : 4; short y; unsigned b : 12; char z; bool t : 1; bool u : 1; };
struct __attribute__((packed)) bits_packed { unsigned a : 3; uint64_t b : 42; uint16_t c : 11; char d; };
struct open { int n; char data[]; };
struct open_aligned { char n; int64_t data[]; };
struct old_open { short n; uint16_t data[1]; };
struct empty_end { int n; char none[0]; char after; };
struct holds { struct bits b[3]; struct wide w; union { struct simple s; char raw[17]; } u; };
struct enums { enum { E1, E2 } e; enum { N1 = -1 } n; char c; };
struct anon { int kind; union { struct { char a, b; int c; }; int64_t whole; }; short tail; };
union mixed { char c; short s[5]; int i; };
union bits_and { struct { uint8_t lo : 4, hi : 4; }; uint8_t both; uint32_t more; };
typedef struct { uint8_t addr[6]; } mac;
typedef struct { mac from, to; uint16_t type; } ether;
#pragma pack(push, 1)
struct pragma1 { char a; int b; short c; };
#pragma pack(pop)
struct after_pragma { char a; int b; };
typedef int grid[3][5];
typedef char text[7];

// tables of places, as preferences and the like have them
struct setting { const char *name; size_t at; int size; };
static const struct setting settings[] = {
	{ "b", offsetof(struct simple, b), sizeof(short) },
	{ "d", offsetof(struct wide, d), sizeof(((struct wide *)0)->d) },
	{ "tail", offsetof(struct anon, tail) + 1, offsetof(struct anon, whole) / 2 },
};
enum { WHERE = offsetof(struct inner, u), AFTER };
static char as_long_as[offsetof(struct wide, f)];

int main(void)
{
	SIZE(char); SIZE(short); SIZE(int); SIZE(long); SIZE(long long); SIZE(float); SIZE(double); SIZE(bool);
	SIZE(size_t); SIZE(ptrdiff_t); SIZE(wchar_t); SIZE(void *); SIZE(uint64_t); SIZE(grid); SIZE(text);
	SIZE(struct simple); SIZE(struct wide); SIZE(struct pointers); SIZE(struct inner); SIZE(struct packed);
	SIZE(struct part_packed); SIZE(struct packed_in); SIZE(struct aligned); SIZE(struct whole);
	SIZE(struct bits); SIZE(struct bits64); SIZE(struct bits_zero); SIZE(struct bits_mixed); SIZE(struct bits_packed);
	SIZE(struct old_open); SIZE(struct empty_end); SIZE(struct holds); SIZE(struct enums); SIZE(struct anon);
	SIZE(union mixed); SIZE(union bits_and); SIZE(mac); SIZE(ether); SIZE(struct after_pragma); SIZE(struct pragma1);
	same("open", sizeof(struct open), 4); same("open aligned", sizeof(struct open_aligned), 8);
	AT(struct simple, b); AT(struct simple, d); AT(struct simple, e);
	AT(struct wide, b); AT(struct wide, c); AT(struct wide, d); AT(struct wide, f);
	AT(struct pointers, p); AT(struct pointers, f); AT(struct pointers, names[2]);
	AT(struct inner, in.y); AT(struct inner, u); AT(struct inner, u.w); AT(struct inner, end);
	AT(struct packed, b); AT(struct packed, c); AT(struct packed, d);
	AT(struct part_packed, b); AT(struct part_packed, c); AT(struct packed_in, s.d); AT(struct packed_in, b);
	AT(struct aligned, b); AT(struct aligned, c); AT(struct bits_mixed, y); AT(struct bits_mixed, z); AT(struct bits_packed, d);
	AT(struct empty_end, after); AT(struct holds, w.d); AT(struct holds, u.raw[3]); AT(struct enums, c);
	AT(struct anon, b); AT(struct anon, c); AT(struct anon, whole); AT(struct anon, tail);
	AT(ether, to); AT(ether, type); AT(struct pragma1, b); AT(struct pragma1, c);
	enum { P0 = __builtin_offsetof(struct simple, b), P1 = __builtin_offsetof(struct wide, d), P2 = __builtin_offsetof(struct anon, tail), P3 = __builtin_offsetof(struct anon, whole) };
	same("table b", settings[0].at, P0); same("table d", settings[1].at, P1); same("table tail", settings[2].at, P2 + 1); same("half", settings[2].size, P3 / 2);
	static const char *const inner = "0123456789"; same("after", inner[AFTER] - '0', WHERE + 1); same("array", sizeof as_long_as, offsetof(struct wide, f));
	// sizeof of expressions; nothing in it is run
	int n = 1; char buf[20]; short s = 2; struct simple v, *p = &v; uint8_t b = 1;
	enum {
		A1 = sizeof(n++), A2 = sizeof buf, A3 = sizeof(s + s), A4 = sizeof *p, A5 = sizeof p->b, A6 = sizeof(b << 1), A7 = sizeof(1 ? n : 1.0),
		A8 = sizeof "text", A9 = sizeof(buf + 1), A10 = sizeof 'c', A11 = sizeof(n ? b : s), A12 = sizeof((char)1), A13 = sizeof(0ull + n), A14 = sizeof(int[4]), A15 = sizeof(&buf)
	};
	same("n++", sizeof(n++), A1); same("buf", sizeof buf, A2); same("s + s", sizeof(s + s), A3); same("*p", sizeof *p, A4); same("p->b", sizeof p->b, A5);
	same("b << 1", sizeof(b << 1), A6); same("?:", sizeof(1 ? n : 1.0), A7); same("text", sizeof "text", A8); same("buf + 1", sizeof(buf + 1), A9);
	same("'c'", sizeof 'c', A10); same("? b : s", sizeof(n ? b : s), A11); same("(char)", sizeof((char)1), A12); same("0ull", sizeof(0ull + n), A13);
	same("int[4]", sizeof(int[4]), A14); same("&buf", sizeof(&buf), A15); same("n", n, 1);
	printf("%d comparisons\n", checks);
	// an unsigned size in a comparison with something below 0
	int minus = -1;
	printf("%d %d\n", minus < (int)sizeof n, (unsigned)minus > sizeof n);
	for (size_t i = 0; i < sizeof buf / sizeof buf[0]; i++) buf[i] = (char)i;
	printf("%d\n", buf[19]);
	return 0;
}
