/* test-iconv.c: compares iconv.c here with the iconv of macOS. For GBK, GB2312 and CP874 only input that
   macOS accepts is compared (there the port reads a little more, such as private-use characters). Left out: malformed UTF-8, UTF-16 with a byte
   order mark in the middle, UTF-32 above 10FFFF, writing CP874, and characters that an 8-bit set does not have.
   cc -DP='"./iconv.c"' -o t test-iconv.c -liconv; ./t */
#include <errno.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define iconv_t sys_iconv_t
#define iconv_open sys_open_
#define iconv sys_iconv_
#define iconv_close sys_close_
#define __iconv sys__iconv
#include <langinfo.h>
typedef void *sys_t; extern sys_t s_open(const char *, const char *) __asm("_iconv_open"); extern size_t s_iconv(sys_t, char **, size_t *, char **, size_t *) __asm("_iconv"); extern int s_close(sys_t) __asm("_iconv_close");
#undef iconv_t
#undef iconv_open
#undef iconv
#undef iconv_close
#undef __iconv
#define _ICONV_H_ 1
#define __ICONV_H__ 1
typedef struct p_iconv *iconv_t;
#define __iconv p_iconv
#define iconv_open p_open
#define iconv p_conv
#define iconv_close p_close
#include P
static long bad, n; static int lax; /* 1: compare only what macOS accepts */ static uint32_t seed = 1; static uint32_t rnd(void) { seed = seed * 1103515245u + 12345u; return seed >> 8; }
struct r { size_t ret, used, out; int e; char o[256]; };
static void run(int sys, void *c, const uint8_t *in, size_t len, size_t room, struct r *r) { char *ip = (char *)in, *op = r->o; size_t il = len, ol = room; errno = 0;
  if (sys) { s_iconv(c, 0, 0, 0, 0); errno = 0; r->ret = s_iconv(c, &ip, &il, &op, &ol); } else { p_conv(c, 0, 0, 0, 0); r->ret = p_conv(c, &ip, &il, &op, &ol); }
  r->e = r->ret == (size_t)-1 ? errno : 0; r->used = len - il; r->out = room - ol; }
static void cmp(void *a, void *b, const char *w, const uint8_t *in, size_t len, size_t room) { struct r x, y; run(1, a, in, len, room, &x); run(0, b, in, len, room, &y); n++;
  if ((!lax || x.ret == 0) && (x.ret != y.ret || x.used != y.used || x.out != y.out || x.e != y.e || memcmp(x.o, y.o, x.out))) { static const char *lw; static int ln; if (lw != w) { lw = w; ln = 0; } bad++; if (ln++ < 5) { printf("%s:", w); for (size_t i = 0; i < len; i++) printf(" %02x", in[i]);
    printf(" | mac ret %zd used %zu out %zu errno %d | port ret %zd used %zu out %zu errno %d\n", (ssize_t)x.ret, x.used, x.out, x.e, (ssize_t)y.ret, y.used, y.out, y.e); } } }
int main(void) { uint8_t b[64]; char nm[300];
  static const char *from[] = {"EUC-KR", "GB18030", "UTF-16LE", "UTF-16BE", "US-ASCII", "ISO-8859-1", "GBK", "GB2312", "CP874"};
  for (unsigned i = 0; i < sizeof from / sizeof *from; i++) { lax = i > 5; void *a = s_open("UTF-8", from[i]), *p = p_open("UTF-8", from[i]); if (a == (void *)-1 || p == (void *)-1) { printf("no %s\n", from[i]); bad++; continue; }
    for (int x = 0; x < 256; x++) { b[0] = x; cmp(a, p, from[i], b, 1, 200); for (int y = 0; y < 256; y++) { b[1] = y; cmp(a, p, from[i], b, 2, 200); b[2] = 'z'; b[3] = 0; cmp(a, p, from[i], b, 4, 200); } }
    if (i == 1) for (unsigned k = 0; k < 126 * 12600; k++) { b[0] = 0x81 + k / 12600; b[1] = 0x30 + k / 1260 % 10; b[2] = 0x81 + k / 10 % 126; b[3] = 0x30 + k % 10; cmp(a, p, from[i], b, 4, 200); }
    for (int k = 0; k < 300000; k++) { size_t len = 1 + rnd() % 14; for (size_t j = 0; j < len; j++) { uint32_t r = rnd(); b[j] = r % 5 == 0 ? r >> 4 & 0x7f : r % 5 == 1 ? 0x30 + (r >> 4) % 10 : i >= 2 && i < 4 && r % 5 == 2 ? 0 : 0x80 | (r >> 4 & 0x7f); }
      cmp(a, p, from[i], b, len, rnd() % 4 ? 200 : rnd() % 20); } }
  lax = 0;
  /* UTF-8 to every set, every character; every name of every set */
  for (int s = 0; s < KINDS; s++) { char names[4000]; strcpy(names, s < SETS ? set_names[s] : more_names[s - SETS]); int first = 1;
    for (char *t = strtok(names, " "); t; t = strtok(0, " ")) { void *a = s_open("UTF-8", t), *p = p_open("UTF-8", t); if (a == (void *)-1 || p == (void *)-1) { printf("name %s: mac %s, port %s\n", t, a == (void *)-1 ? "no" : "yes", p == (void *)-1 ? "no" : "yes"); if (p == (void *)-1) bad++; continue; }
      snprintf(nm, sizeof nm, "from %s", t); if (s < SETS || s <= LATIN1) for (int x = 1; x < 256; x++) { b[0] = x; b[1] = 'a'; cmp(a, p, nm, b, 2, 200); } else if (s == EUCKR || s == GB18030 || s == UTF16LE || s == UTF16BE) for (int k = 0; k < 2000; k++) { for (int j = 0; j < 8; j++) b[j] = rnd() % 3 ? 0x80 | rnd() : rnd() & 0x7f; cmp(a, p, nm, b, 8, 200); }
      s_close(a); p_close(p); if (!first) continue; first = 0; if (!strcmp(t, "CP874")) continue; a = s_open(t, "UTF-8"); p = p_open(t, "UTF-8"); snprintf(nm, sizeof nm, "to %s", t);
      for (uint32_t u = 1; u < 0x10ffff; u += u < 0x10000 ? 1 : 997) { if (u >= 0xd800 && u < 0xe000) continue; int l = encode(UTF8, u, b); uint8_t q[8]; if (s < SETS && !encode(s, u, q)) continue; cmp(a, p, nm, b, l, 200); } } }
  printf("%ld conversions compared, %ld differ\n", n, bad); return bad != 0; }
