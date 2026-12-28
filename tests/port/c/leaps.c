// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// setjmp and longjmp as libpcap and epan/ftypes/ftype-time.c use them: `if (setjmp(buf)) A` and then
// the rest of the block.
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct state { int errors; jmp_buf top; const char *last; void *chunk; };

static void give_up(struct state *st, const char *why)
{
	st->errors++;
	st->last = why;
	longjmp(st->top, 1);
}

static int half(struct state *st, int n)
{
	if (n % 2)
		give_up(st, "odd");
	return n / 2;
}

// ends in the leap or in a return
static int quarter(struct state *st, int n)
{
	int h;

	if (setjmp(st->top))
		return -1;
	h = half(st, n);
	return half(st, h);
}

// the leap leads to clean-up
static char *copy(struct state *st, const char *s, size_t most)
{
	volatile size_t at = 0;
	char *volatile p = malloc(most + 1);

	if (setjmp(st->top) != 0) {
		printf("stopped at %d with %s\n", (int)at, st->last);
		free(p);
		return NULL;
	}
	for (;;) {
		if (at > most)
			give_up(st, "too long");
		p[at] = s[at];
		if (s[at] == '\0')
			break;
		at++;
	}
	return p;
}

// in an inner block, with a goto out of it, and code after it
static int compile(struct state *st, int n)
{
	int rc = 0;
	volatile int steps = 0;

	if (n > 0) {
		if (setjmp(st->top)) {
			rc = -1;
			goto quit;
		}
		steps = 1;
		n = half(st, n);
		steps = 2;
	}
	rc = n;
quit:
	printf("compile: %d after %d steps\n", rc, steps);
	return rc;
}

// the buffer is a local array, handed on through several calls
static void down(int n, jmp_buf env)
{
	int room[8];
	memset(room, n, sizeof room);
	if (n == 0)
		longjmp(env, 5);
	down(n - 1, env);
	printf("not reached %d\n", room[0]);
}

static int deep(int n, int *out)
{
	jmp_buf env;
	if (setjmp(env) != 0) {
		*out += 100;
		return 1;
	}
	*out = n;
	if (n > 3)
		down(n, env);
	*out += 10;
	return 0;
}

// two buffers at once: a leap to the outer one goes through the inner function
static void inner(struct state *in, struct state *out, int which)
{
	if (setjmp(in->top)) {
		printf("inner caught %s\n", in->last);
		return;
	}
	if (which == 0)
		give_up(in, "for inner");
	if (which == 1)
		give_up(out, "for outer");
	printf("inner ends\n");
}

static void outer(int which)
{
	struct state in, out;
	memset(&in, 0, sizeof in);
	memset(&out, 0, sizeof out);
	if (setjmp(out.top)) {
		printf("outer caught %s\n", out.last);
		return;
	}
	inner(&in, &out, which);
	printf("outer ends, %d %d\n", in.errors, out.errors);
}

// inside a loop: `continue` and `break` leave the protected part
static int many(struct state *st, const int *v, int n)
{
	volatile int sum = 0;
	for (volatile int i = 0; i < n; i++) {
		if (setjmp(st->top)) {
			sum -= 1000;
			continue;
		}
		if (v[i] == 0)
			break;
		if (v[i] < 0)
			continue;
		sum += half(st, v[i]);
	}
	return sum;
}

int main(void)
{
	struct state st;
	memset(&st, 0, sizeof st);
	for (int i = 0; i < 9; i++)
		printf("quarter(%d) = %d\n", i, quarter(&st, i));
	printf("errors %d\n", st.errors);
	char *p = copy(&st, "short", 8);
	printf("copy %s\n", p ? p : "(none)");
	free(p);
	p = copy(&st, "much too long", 8);
	printf("copy %s\n", p ? p : "(none)");
	printf("%d %d %d\n", compile(&st, 8), compile(&st, 7), compile(&st, -3));
	for (int i = 2; i < 7; i++) {
		int out = 0;
		int r = deep(i, &out);
		printf("deep(%d) = %d, %d\n", i, r, out);
	}
	for (int i = 0; i < 3; i++)
		outer(i);
	static const int v[] = { 2, 4, 3, -8, 10, 5, 6, 0, 100 };
	printf("many %d, errors %d\n", many(&st, v, 9), st.errors);
	// the stack is given back each time: this would run out of it otherwise
	int caught = 0;
	for (int i = 0; i < 200000; i++) { int out; caught += deep(5, &out); }
	printf("caught %d\n", caught);
	return 0;
}
