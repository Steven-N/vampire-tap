// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// String and character literals: escapes, zeros inside, pieces that are joined, arrays filled from
// strings, wide ones, literals as data that is not text.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static void hex(const char *what, const void *data, size_t n)
{
	const unsigned char *p = data;
	printf("%s (%d):", what, (int)n);
	for (size_t i = 0; i < n; i++) printf(" %02x", p[i]);
	printf("\n");
}
#define HEX(s) hex(#s, s, sizeof(s))

static const char plain[] = "plain";
static const char braces[] = { "braces" };
static char room[12] = "room";
static char full[4] = "full";
static const char zeros[] = "a\0b\0\0c";
static const char list[][6] = { "one", "three", "", { "br" }, { 'x', 0, 'y' } };
static const char *const table[] = { "same", "same", "sa" "me", "\x73\x61me", 0 };
static const uint8_t magic[8] = "\x89PNG\r\n\x1a\n";
struct rec { int n; char name[8]; const char *text; char last[3]; };
static const struct rec recs[] = { { 1, "first", "pointer", "ab" }, { 2, { "second" }, "", { 'c' } }, { .last = "zz", .text = "t\tt" } };
static const wchar_t wide[] = L"w\u00e9\x1F600!";
static const wchar_t *wides[] = { L"", L"two" };

int main(void)
{
	HEX("\a\b\t\n\v\f\r\e\\\'\"\?");
	HEX("\0\1\12\123\1234\x1\x7f\xff");
	HEX("\x41" "B" "\x43" "D");
	HEX("abc\0def");
	HEX("\u00e4\u20ac\U0001F600 ä€");
	HEX("%d%%\\n");
	HEX("tab\there, a // and a /* in it */ and \"quotes\"");
	HEX(plain); HEX(braces); HEX(room); HEX(full); HEX(zeros); HEX(list); HEX(magic);
	printf("%zu %zu %zu\n", strlen(zeros), strlen("abc\0def"), sizeof("abc\0def"));
	for (int i = 0; table[i]; i++) printf("%s%d ", table[i], strcmp(table[i], "same"));
	printf("\n");
	for (int i = 0; i < 3; i++) printf("%d <%s> <%s> <%.3s>\n", recs[i].n, recs[i].name, recs[i].text ? recs[i].text : "-", recs[i].last);
	char local[10] = "local", brace[] = { "local too" }, copy[] = "a\0b", chars[] = { 'c', 'h', '\0' };
	HEX(local); HEX(brace); HEX(copy); HEX(chars);
	local[0] = 'L';
	printf("%s %s %c%c\n", local, brace, "xyz"[1], *("xyz" + 2));
	// characters are numbers, signed ones
	printf("%d %d %d %d %d\n", 'A', '\0', '\377', '\x80', '\'');
	printf("%d %d %d\n", 'ab', (unsigned char)'\xe4', "\xe4"[0]);
	printf("%d %d %d %d %d\n", (int)(sizeof wide / sizeof wide[0]), wide[0], wide[1], wide[2], wide[3]);
	printf("%d %d %d %d\n", wides[0][0], wides[1][0], wides[1][2], wides[1][3]);
	printf("%d %d\n", L'\u20ac', L'x');
	const char *line = __func__;
	printf("%s %d\n", line, (int)sizeof __func__);
	const char *long_one = "a string that goes on "
		"for several lines, "	/* with a comment between */
		"as help texts do\n"
		"   and has a line of its own";
	printf("%s\n%d\n", long_one, (int)strlen(long_one));
	printf("%s\n", "$dollar {braces} ${both} #hash");
	return 0;
}
