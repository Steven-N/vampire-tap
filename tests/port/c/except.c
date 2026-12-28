// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// TRY, CATCH, FINALLY and the clean-up macros of Wireshark's epan/exceptions.h. On macOS they are
// built with Wireshark's own epan/except.c, on setjmp.
#include <epan/exceptions.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void raise_it(int code) { if (code) THROW(code); }

// through several functions with frames of their own
static int down(int n, int code)
{
	char room[40];
	snprintf(room, sizeof room, "level %d", n);
	if (n == 0) raise_it(code);
	else return down(n - 1, code) + (int)strlen(room);
	return 0;
}

static void which(int code)
{
	volatile int seen = 0;
	TRY {
		seen = 1;
		printf("body %d", down(3, code));
		seen = 2;
	}
	CATCH(BoundsError) { printf("bounds"); }
	CATCH2(ReportedBoundsError, ScsiBoundsError) { printf("one of two"); }
	CATCH3(TypeError, OutOfMemoryError, ReassemblyError) printf("one of three");
	CATCH_ALL { printf("any, code %lu", EXCEPT_CODE); }
	ENDTRY;
	printf(" [%d]\n", seen);
}

static int finally(int code, int again)
{
	volatile int r = 1;
	TRY {
		TRY {
			r *= 2;
			raise_it(code);
			r *= 3;
		}
		CATCH(BoundsError) {
			r *= 5;
			if (again == 1) RETHROW;
			if (again == 2) THROW(TypeError);
			r *= 7;
		}
		FINALLY {
			r *= 11;
			if (again == 3) THROW(DissectorError);
		}
		ENDTRY;
		r *= 13;
	}
	CATCH_ALL { printf("outside: %lu; ", EXCEPT_CODE); r = -r; }
	ENDTRY;
	return r;
}

static void only_finally(int code)
{
	volatile int done = 0;
	TRY {
		TRY { raise_it(code); done += 1; }
		FINALLY { done += 10; }
		ENDTRY;
		done += 100;
	}
	CATCH(DissectorError) { done += 1000; }
	ENDTRY;
	printf("only finally: %d\n", done);
}

// what no handler takes goes on
static void not_mine(int code)
{
	TRY { raise_it(code); printf("nothing thrown; "); }
	CATCH_BOUNDS_ERRORS { printf("bounds of some kind; "); }
	ENDTRY;
	printf("went on\n");
}

static void messages(int n)
{
	TRY {
		TRY {
			if (n == 0) THROW_MESSAGE(DissectorError, "a plain message");
			if (n == 1) THROW_FORMATTED(DissectorError, "%s number %d of %5.2f", "message", n, 2.5);
			if (n == 2) THROW_MESSAGE_ON(n > 1, TypeError, "on a condition");
			THROW_ON(n == 3, OutOfMemoryError);
		}
		CATCH(DissectorError) { printf("%lu \"%s\"", EXCEPT_CODE, GET_MESSAGE); RETHROW; }
		CATCH_ALL { printf("%lu %s", EXCEPT_CODE, GET_MESSAGE ? GET_MESSAGE : "(no message)"); }
		ENDTRY;
	}
	CATCH_ALL { printf(" and again \"%s\"", GET_MESSAGE); }
	ENDTRY;
	printf("\n");
}

struct item { int id; struct item *next; };
static int freed;
static void drop(void *p) { freed = freed * 10 + ((struct item *)p)->id; }

static void clean(int code, int at)
{
	struct item a = { 1, NULL }, b = { 2, &a };
	freed = 0;
	TRY {
		CLEANUP_PUSH(drop, &a);
		if (at == 1) raise_it(code);
		CLEANUP_PUSH(drop, &b);
		if (at == 2) raise_it(code);
		CLEANUP_CALL_AND_POP;
		if (at == 3) raise_it(code);
		CLEANUP_POP;
		if (at == 4) raise_it(code);
	}
	CATCH_ALL { printf("caught %lu, ", EXCEPT_CODE); }
	ENDTRY;
	printf("freed %d\n", freed);
}

// in a loop and in the arm of a switch, as dissectors have them
static int records(const uint8_t *p, int len)
{
	volatile int sum = 0;
	for (volatile int i = 0; i < len; i++) {
		switch (p[i]) {
		case 1:
			TRY { sum += down(1, p[i + 1]); sum += 100; }
			CATCH(BoundsError) { sum += 1; }
			CATCH(ReportedBoundsError) { sum += 2; }
			ENDTRY;
			break;
		case 2:
			sum += 1000;
			break;
		default:
			continue;
		}
		sum *= 2;
	}
	return sum;
}

// a value that a register would lose, and a struct that the body fills
struct seen { int n; char text[12]; double d; };
static struct seen fill(int code)
{
	volatile struct seen s = { 0, "", 0 };
	volatile int64_t wide = 1;
	TRY {
		s.n = 5;
		s.text[0] = 'x';
		wide <<= 40;
		s.d = 1.5;
		raise_it(code);
		s.n = 6;
	}
	CATCH_ALL { s.n += 100; }
	ENDTRY;
	struct seen r = { s.n + (int)(wide >> 38), { s.text[0], '!' }, s.d };
	return r;
}

// a throw out of a function that is called through a pointer, by a library function
static int compare(const void *a, const void *b)
{
	int x = *(const int *)a, y = *(const int *)b;
	if (x == 13 || y == 13) THROW(DissectorError);
	return x - y;
}

static void sorted(int bad)
{
	int v[] = { 5, 2, bad, 1 };
	TRY { qsort(v, 4, sizeof v[0], compare); printf("sorted %d %d %d %d\n", v[0], v[1], v[2], v[3]); }
	CATCH(DissectorError) { printf("not sorted\n"); }
	ENDTRY;
}

static void skipped(int n)
{
	TRY {
		if (n) goto end;
		printf("not skipped, ");
end:
		printf("end of body\n");
	}
	CATCH_ALL { printf("no\n"); }
	ENDTRY;
}

// `break` in a body leaves the loop around it
static int leaves(void)
{
	int n = 0;
	while (1) {
		TRY { n++; if (n == 1) break; n += 100; }
		CATCH_ALL { n += 1000; }
		ENDTRY;
		n += 10000;
	}
	return n;
}

int main(void)
{
	except_init();
	for (int i = 0; i < 10; i++) which(i);
	for (int i = 0; i < 4; i++) printf("finally %d %d %d\n", finally(0, i), finally(BoundsError, i), finally(TypeError, i));
	only_finally(0); only_finally(DissectorError);
	TRY { not_mine(0); not_mine(FragmentBoundsError); not_mine(TypeError); }
	CATCH(TypeError) { printf("reached main\n"); }
	ENDTRY;
	for (int i = 0; i < 4; i++) messages(i);
	for (int i = 0; i < 5; i++) { clean(TypeError, i); }
	static const uint8_t p[] = { 1, 0, 2, 1, 1, 3, 2, 1, 3, 0, 0 };
	printf("records %d\n", records(p, 10));
	struct seen a = fill(0), b = fill(BoundsError);
	printf("fill %d %s %g, %d %s %g\n", a.n, a.text, a.d, b.n, b.text, b.d);
	sorted(3); sorted(13);
	skipped(0); skipped(1);
	// the stack is given back each time
	volatile int caught = 0;
	for (volatile int i = 0; i < 100000; i++) {
		TRY { down(5, BoundsError); }
		CATCH(BoundsError) { caught++; }
		ENDTRY;
	}
	printf("caught %d\n", caught);
	// the last one: on setjmp it leaves its entry behind
	printf("leaves %d\n", leaves());
	return 0;
}
