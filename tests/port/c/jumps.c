// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// goto: out of loops, back, into blocks and loops, over declarations, to an end that cleans up.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int out_of_loops(int want)
{
	int i, j, k, seen = 0;
	for (i = 0; i < 5; i++)
		for (j = 0; j < 5; j++) {
			k = 0;
			while (k < 5) {
				seen++;
				if (i * 25 + j * 5 + k == want)
					goto found;
				k++;
			}
		}
	return -seen;
found:
	return seen * 1000 + i * 100 + j * 10 + k;
}

static int back(int n)
{
	int r = 0;
again:
	if (n <= 0)
		goto done;
	r += n;
	n -= 3;
	goto again;
done:
	return r;
}

static int into_loop(int start)
{
	int i = 0, sum = 0;
	if (start) {
		i = start;
		goto middle;
	}
	while (i < 10) {
		sum += 100;
middle:
		sum += i;
		i++;
	}
	return sum;
}

static int into_for(int start)
{
	int i, sum = 0;
	i = start;
	if (start > 5)
		goto body;
	for (i = 1; i < 10; i += 2) {
		sum += 1000;
body:
		if (i == 7) continue;
		if (i > 8) break;
		sum += i;
	}
	return sum * 10 + i;
}

static int into_branch(int n)
{
	int r = 0;
	if (n == 1)
		goto other;
	if (n == 2) {
		r = 2;
inside:
		r += 20;
	} else {
		r = 3;
other:
		r += 30;
		if (n == 4) { n = 5; goto inside; }
	}
	return r;
}

// the usual way of C to give back what was taken
static int clean(int fail_at)
{
	int r = -1;
	char *a = NULL, *b = NULL;
	a = malloc(10);
	strcpy(a, "a");
	if (fail_at == 1)
		goto end;
	{
		char *t = malloc(20);
		b = t;
		strcpy(b, "bb");
		if (fail_at == 2)
			goto free_b;
	}
	strcat(a, b);
	r = (int)strlen(a);
	if (fail_at == 3) { r = -3; goto free_b; }
	r *= 10;
free_b:
	free(b);
end:
	free(a);
	return r;
}

// a small machine of states
static int machine(const char *s)
{
	int words = 0, digits = 0;
start:
	switch (*s) {
	case '\0': goto finish;
	case ' ': s++; goto start;
	case '0' ... '9': goto number;
	default: words++; goto word;
	}
number:
	digits++;
	s++;
	if (*s >= '0' && *s <= '9') goto number;
	goto start;
word:
	s++;
	if (*s && *s != ' ') goto word;
	goto start;
finish:
	return words * 100 + digits;
}

// several labels at one place, and one that nobody goes to
static int labels(int n)
{
	int r = 0;
	if (n & 1) goto a;
	if (n & 2) goto b;
	r += 1;
unused:
	r += 2;
a:
b:
	r += 4;
	if (n & 4) { n -= 4; goto a; }
	return r;
}

// out of a switch in a loop, and on with the loop
static int skip(const int *v, int n)
{
	int sum = 0;
	for (int i = 0; i < n; i++) {
		switch (v[i]) {
		case 0: goto next;
		case 1: sum += 1; break;
		case 2: goto stop;
		default: sum += 10;
		}
		sum += 100;
next:	;
	}
stop:
	return sum;
}

// a variable of a loop's block keeps its place, and gets its value each time
static int fresh(void)
{
	int sum = 0, n = 0;
again:
	{
		int x = 5, y[2] = { 1 };
		x += n;
		y[1] += x;
		sum = sum * 10 + x + y[0] + y[1];
	}
	if (++n < 3) goto again;
	return sum;
}

int main(void)
{
	printf("%d %d %d %d\n", out_of_loops(0), out_of_loops(37), out_of_loops(124), out_of_loops(125));
	for (int i = 0; i < 12; i += 3) printf("back %d into %d %d\n", back(i), into_loop(i), into_for(i));
	for (int i = 0; i < 5; i++) printf("branch %d clean %d\n", into_branch(i), clean(i));
	printf("machine %d %d %d\n", machine(""), machine("one 23 four 5"), machine("  12 34x y"));
	for (int i = 0; i < 8; i++) printf("labels %d\n", labels(i));
	static const int v[] = { 1, 0, 3, 1, 2, 5 };
	printf("skip %d %d\n", skip(v, 6), skip(v, 3));
	printf("fresh %d\n", fresh());
	return 0;
}
