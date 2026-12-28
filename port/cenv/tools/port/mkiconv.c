/* mkiconv.c: prints port/iconv_tables.h. It asks the iconv of the Mac it runs on, so the port converts as the official app does.
   cc -o mkiconv mkiconv.c -liconv; iconv -l > names; ./mkiconv names > iconv_tables.h */
#include <errno.h>
#include <iconv.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static iconv_t c;
static unsigned get(const unsigned char *in, size_t n) { /* the character, or 0 if there is none */
  unsigned o[4]; char *ip = (char *)in, *op = (char *)o; size_t il = n, ol = sizeof o;
  iconv(c, 0, 0, 0, 0);
  if (iconv(c, &ip, &il, &op, &ol) == (size_t)-1) return 0;
  if ((size_t)(op - (char *)o) != 4 || o[0] > 0xffff) { fprintf(stderr, "odd result for %02x\n", in[0]); exit(1); }
  return o[0];
}
static int col; static void put(unsigned v) { col += printf("%u,", v); if (col > 130) { printf("\n"); col = 0; } }
int main(int ac, char **av) {
  static const char *sets[] = {"ISO-8859-2", "ISO-8859-3", "ISO-8859-4", "ISO-8859-5", "ISO-8859-6", "ISO-8859-7", "ISO-8859-8", "ISO-8859-9", "ISO-8859-10",
    "ISO-8859-11", "ISO-8859-13", "ISO-8859-14", "ISO-8859-15", "ISO-8859-16", "CP1250", "CP1251", "CP1252", "CP1253", "CP1254", "CP1255", "CP1256", "CP1257", "CP1258",
    "CP437", "CP737", "CP775", "CP850", "CP852", "CP855", "CP857", "CP858", "CP860", "CP861", "CP862", "CP863", "CP865", "CP866", "CP869", "CP874", "KOI8-R", "KOI8-U"};
  enum { N = sizeof sets / sizeof *sets }; unsigned char b[4]; char line[4000]; static char names[N][4000]; FILE *f = fopen(av[ac - 1], "r");
  if (!f) return 1;
  while (fgets(line, sizeof line, f)) { char all[4000] = "", *t; int k = -1; line[strcspn(line, "\n")] = 0;
    for (t = strtok(line, " "); t; t = strtok(0, " ")) { for (int i = 0; i < N; i++) if (!strcmp(t, sets[i])) { k = i; all[0] = 0; }
      /* iconv -l puts several encodings of a family on one line: a new one starts at each canonical name */
      if (strstr(t, "923")) k = 12; /* CP923 is ISO-8859-15 but is listed in front of it */
      if (!strcmp(t, "KOI8-RU")) k = -1; /* an encoding of its own */
      if (k >= 0) { char *e = strchr(names[k], 0); snprintf(e, sizeof names[k] - (size_t)(e - names[k]), "%s ", t); } } }
  printf("/* cenv/tools/port/iconv_tables.h: made by tools/port/mkiconv.c from the iconv of macOS. Do not edit. */\n");
  printf("enum { SETS = %d };\n/* bytes 128 to 255 of each 8-bit set; 0: no character */\nstatic const uint16_t set_ucs[SETS][128] = {\n", N);
  for (int i = 0; i < N; i++) { c = iconv_open("UTF-32LE", sets[i]); if (c == (iconv_t)-1) { fprintf(stderr, "no %s\n", sets[i]); return 1; }
    for (int a = 1; a < 128; a++) { b[0] = (unsigned char)a; if (get(b, 1) != (unsigned)a) { fprintf(stderr, "%s: %02x is not ASCII\n", sets[i], a); } }
    printf("{ /* %s */ ", sets[i]); col = 0; for (int a = 128; a < 256; a++) { b[0] = (unsigned char)a; put(get(b, 1)); } printf("},\n"); iconv_close(c); }
  printf("};\nstatic const char *const set_names[SETS] = {\n"); for (int i = 0; i < N; i++) printf("  \" %s\",\n", names[i]);
  c = iconv_open("UTF-32LE", "EUC-KR"); printf("};\n/* EUC-KR: [first byte - 0xa1][second byte - 0xa1] */\nstatic const uint16_t euckr_ucs[93][94] = {\n");
  for (int a = 0xa1; a < 0xfe; a++) { printf("{"); col = 0; for (int t = 0xa1; t < 0xff; t++) { b[0] = (unsigned char)a; b[1] = (unsigned char)t; unsigned u = get(b, 2);
      b[1] &= 0x7f; if (get(b, 2) != u) { fprintf(stderr, "EUC-KR: %02x %02x\n", a, t); return 1; } put(u); } printf("},\n"); }
  iconv_close(c); c = iconv_open("UTF-32LE", "GB18030"); printf("};\n/* GB18030, two bytes: [first byte - 0x81][second byte - 0x40] */\nstatic const uint16_t gb_ucs[126][191] = {\n");
  for (int a = 0x81; a < 0xff; a++) { printf("{"); col = 0; for (int t = 0x40; t < 0xff; t++) { b[0] = (unsigned char)a; b[1] = (unsigned char)t; put(get(b, 2)); } printf("},\n"); }
  printf("};\n/* GB18030, four bytes: first number, last number, first character */\nstatic const uint16_t gb_runs[][3] = {\n"); col = 0;
  unsigned s = 0, v = 0, pv = 0; int in = 0;
  for (unsigned i = 0; i <= 126 * 12600; i++) { unsigned u = 0;
    if (i < 126 * 12600) { b[0] = (unsigned char)(0x81 + i / 12600); b[1] = (unsigned char)(0x30 + i / 1260 % 10); b[2] = (unsigned char)(0x81 + i / 10 % 126); b[3] = (unsigned char)(0x30 + i % 10); u = get(b, 4); }
    if (in && u != pv + 1) { if (i > 65535) { fprintf(stderr, "GB18030: %u\n", i); return 1; } col += printf("{%u,%u,%u},", s, i - 1, v); if (col > 130) { printf("\n"); col = 0; } in = 0; }
    if (u && !in) { in = 1; s = i; v = u; } pv = u; }
  printf("\n};\n"); return 0;
}
