/* cenv/tools/port/iconv.c: iconv for the port. Encodings: UTF-8, UTF-16, UTF-32, US-ASCII, ISO-8859-1, the 8-bit sets of iconv_tables.h, EUC-KR and
   GB18030 (GBK and GB2312 are parts of it). Behaves like the iconv of macOS 15, oddities included: EUC-KR ignores the high bit of the second
   byte, and GB18030 has no characters above U+FFFF. Nothing is transliterated (macOS does that for some 8-bit sets when
   it converts from UTF-8); such a character is an error, EILSEQ. */
#include <errno.h>
#include <iconv.h>
#include <langinfo.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "iconv_tables.h"

enum { ASCII = SETS, LATIN1, UTF8, UTF16BE, UTF16LE, UTF16, UTF32BE, UTF32LE, UTF32, EUCKR, GB18030, GBK, GB2312, KINDS };
struct __iconv { int from, to, from_now, started; };
static const char *const more_names[KINDS - SETS] = {
  " US-ASCII ASCII ANSI_X3.4-1968 ANSI_X3.4-1986 ISO-IR-6 ISO646-US ISO_646.IRV:1991 US CP367 IBM367 646 CSASCII ",
  " ISO-8859-1 CP819 CSISOLATIN1 IBM819 ISO-IR-100 ISO8859-1 ISO_8859-1 ISO_8859-1:1987 L1 LATIN1 ",
  " UTF-8 UTF8 ", " UTF-16BE UTF16BE UCS-2BE UNICODE-1-1 UNICODEBIG CSUNICODE11 ", " UTF-16LE UTF16LE UCS-2LE UNICODELITTLE ",
  " UTF-16 UTF16 UCS-2 UNICODE CSUNICODE ISO-10646-UCS-2 ", " UTF-32BE UTF32BE UCS-4BE ", " UTF-32LE UTF32LE UCS-4LE ", " UTF-32 UCS-4 CSUCS4 ISO-10646-UCS-4 ",
  " EUC-KR CSEUCKR CSKSC56011987 EUCKR ISO-IR-149 KOREAN KSC_5601 KS_C_5601-1987 KS_C_5601-1989 ", " GB18030 ", " GBK CP936 MS936 WINDOWS-936 936 ",
  " EUC-CN CSGB2312 EUCCN GB2312 CN-GB "};

static int find(const char *name) {
  char want[64]; size_t n = 1;
  if (!*name) name = nl_langinfo(CODESET);
  want[0] = ' ';
  for (; *name && !(name[0] == '/' && name[1] == '/'); name++) {
    if (n > sizeof want - 3 || *name == ' ') return -1;
    want[n++] = (char)(*name >= 'a' && *name <= 'z' ? *name - 32 : *name);
  }
  want[n] = ' '; want[n + 1] = 0;
  for (int i = 0; i < KINDS; i++) if (strstr(i < SETS ? set_names[i] : more_names[i - SETS], want)) return i;
  return -1;
}

/* One character from in[0..n): returns its length and stores it in *u, or returns 0 if it is cut off, or -1 if it is not valid. */
static int decode(int k, const uint8_t *in, size_t n, uint32_t *u) {
  uint32_t a = in[0], b;
  if (k >= UTF16BE && k <= UTF32) {
    int le = k == UTF16LE || k == UTF32LE;
    if (k <= UTF16) {
      if (n < 2) return 0;
      a = le ? a | (uint32_t)in[1] << 8 : a << 8 | in[1];
      if ((a & 0xfc00) == 0xdc00) return -1;
      if ((a & 0xfc00) != 0xd800) { *u = a; return 2; }
      if (n < 4) return 0;
      b = le ? in[2] | (uint32_t)in[3] << 8 : (uint32_t)in[2] << 8 | in[3];
      if ((b & 0xfc00) != 0xdc00) return -1;
      *u = 0x10000 + ((a & 0x3ff) << 10 | (b & 0x3ff)); return 4;
    }
    if (n < 4) return 0;
    a = le ? a | (uint32_t)in[1] << 8 | (uint32_t)in[2] << 16 | (uint32_t)in[3] << 24 : a << 24 | (uint32_t)in[1] << 16 | (uint32_t)in[2] << 8 | in[3];
    if (a > 0x10ffff || (a & 0xfffff800) == 0xd800) return -1;
    *u = a; return 4;
  }
  if (a < 0x80) { *u = a; return 1; }
  if (k < SETS) { *u = set_ucs[k][a - 128]; return *u ? 1 : -1; }
  switch (k) {
  case LATIN1: *u = a; return 1;
  case UTF8: {
    static const uint32_t least[5] = {0, 0, 0x80, 0x800, 0x10000};
    int len = a < 0xc2 ? 0 : a < 0xe0 ? 2 : a < 0xf0 ? 3 : a < 0xf8 ? 4 : 0;
    if (!len) return -1;
    a &= 0x7fu >> len;
    for (int i = 1; i < len; i++) { if ((size_t)i >= n) return 0; if ((in[i] & 0xc0) != 0x80) return -1; a = a << 6 | (in[i] & 0x3f); }
    if (a < least[len] || (a & 0xfffff800) == 0xd800) return -1;
    *u = a; return len; }
  case EUCKR:
    if (a == 0x8f) return n < 3 ? 0 : -1;
    if (n < 2) return 0;
    b = in[1] & 0x7f; if (a < 0xa1 || a > 0xfd || b < 0x21 || b > 0x7e) return -1;
    *u = euckr_ucs[a - 0xa1][b - 0x21]; return *u ? 2 : -1;
  case GB18030: case GBK: case GB2312:
    if (a < 0x81 || a > 0xfe) return -1;
    if (n < 2) return 0;
    b = in[1]; if (k == GB2312) b |= 0x80;
    if (k == GB18030 && b >= 0x30 && b <= 0x39) {
      if (n < 3) return 0;
      if (in[2] < 0x81 || in[2] > 0xfe) return -1;
      if (n < 4) return 0;
      if (in[3] < 0x30 || in[3] > 0x39) return -1;
      a = (((a - 0x81) * 10 + b - 0x30) * 126 + in[2] - 0x81) * 10 + in[3] - 0x30;
      for (size_t i = 0; i < sizeof gb_runs / sizeof *gb_runs; i++) if (a >= gb_runs[i][0] && a <= gb_runs[i][1]) { *u = gb_runs[i][2] + a - gb_runs[i][0]; return 4; }
      return -1;
    }
    if (b < 0x40 || b == 0xff || (k == GB2312 && (a < 0xa1 || b < 0xa1))) return -1;
    *u = gb_ucs[a - 0x81][b - 0x40];
    if (k == GB2312 && a == 0xa1) { if (b == 0xa4) *u = 0x30fb; if (b == 0xaa) *u = 0x2015; } /* macOS reads these two in its own way */
    return *u ? 2 : -1;
  }
  return -1;
}

/* The bytes of one character: returns how many, or 0 if the encoding does not have it. */
static int encode(int k, uint32_t u, uint8_t *o) {
  if (k >= UTF16BE && k <= UTF16) {
    int le = k == UTF16LE, n = 0; uint32_t w[2] = {u, 0}, c = 1;
    if (u > 0xffff) { w[0] = 0xd800 + ((u - 0x10000) >> 10); w[1] = 0xdc00 + (u & 0x3ff); c = 2; }
    for (uint32_t i = 0; i < c; i++) { o[n++] = (uint8_t)(le ? w[i] : w[i] >> 8); o[n++] = (uint8_t)(le ? w[i] >> 8 : w[i]); }
    return n;
  }
  if (k >= UTF32BE && k <= UTF32) { for (int i = 0; i < 4; i++) o[i] = (uint8_t)(u >> (k == UTF32LE ? i * 8 : 24 - i * 8)); return 4; }
  if (u < 0x80) { o[0] = (uint8_t)u; return 1; }
  if (k == UTF8) {
    if (u < 0x800) { o[0] = (uint8_t)(0xc0 | u >> 6); o[1] = (uint8_t)(0x80 | (u & 0x3f)); return 2; }
    if (u < 0x10000) { o[0] = (uint8_t)(0xe0 | u >> 12); o[1] = (uint8_t)(0x80 | (u >> 6 & 0x3f)); o[2] = (uint8_t)(0x80 | (u & 0x3f)); return 3; }
    o[0] = (uint8_t)(0xf0 | u >> 18); o[1] = (uint8_t)(0x80 | (u >> 12 & 0x3f)); o[2] = (uint8_t)(0x80 | (u >> 6 & 0x3f)); o[3] = (uint8_t)(0x80 | (u & 0x3f)); return 4;
  }
  if (k == LATIN1) { o[0] = (uint8_t)u; return u < 0x100; }
  if (k == ASCII || u > 0xffff) return 0;
  if (k < SETS) { for (int i = 0; i < 128; i++) if (set_ucs[k][i] == u) { o[0] = (uint8_t)(128 + i); return 1; } return 0; }
  if (k == EUCKR) {
    for (int i = 0; i < 93; i++) for (int j = 0; j < 94; j++) if (euckr_ucs[i][j] == u) { o[0] = (uint8_t)(0xa1 + i); o[1] = (uint8_t)(0xa1 + j); return 2; }
    return 0;
  }
  if (k == GB2312 && (u == 0x30fb || u == 0x2015)) { o[0] = 0xa1; o[1] = u == 0x30fb ? 0xa4 : 0xaa; return 2; }
  for (int i = k == GB2312 ? 32 : 0; i < 126; i++) for (int j = k == GB2312 ? 97 : 0; j < 191; j++) if (gb_ucs[i][j] == u) { o[0] = (uint8_t)(0x81 + i); o[1] = (uint8_t)(0x40 + j); return 2; }
  if (k == GB18030) for (size_t i = 0; i < sizeof gb_runs / sizeof *gb_runs; i++) if (u >= gb_runs[i][2] && u - gb_runs[i][2] <= (uint32_t)(gb_runs[i][1] - gb_runs[i][0])) {
    u = u - gb_runs[i][2] + gb_runs[i][0];
    o[0] = (uint8_t)(0x81 + u / 12600); o[1] = (uint8_t)(0x30 + u / 1260 % 10); o[2] = (uint8_t)(0x81 + u / 10 % 126); o[3] = (uint8_t)(0x30 + u % 10); return 4;
  }
  return 0;
}

iconv_t iconv_open(const char *to, const char *from) {
  int t = find(to), f = find(from); iconv_t c;
  if (t < 0 || f < 0) { errno = EINVAL; return (iconv_t)-1; }
  c = malloc(sizeof *c); if (!c) return (iconv_t)-1;
  c->to = t; c->from = c->from_now = f; c->started = 0;
  return c;
}

int iconv_close(iconv_t c) { free(c); return 0; }

size_t iconv(iconv_t c, char **in, size_t *inleft, char **out, size_t *outleft) {
  if (!in || !*in) { c->from_now = c->from; c->started = 0; return 0; }
  while (*inleft) {
    uint32_t u; uint8_t o[8]; int n, m = 0, e;
    if (c->from == UTF32 && !(c->started & 1) && *inleft >= 4 && !memcmp(*in, "\xff\xfe\0", 4)) { c->started |= 1; c->from_now = UTF32LE; *in += 4; *inleft -= 4; continue; }
    n = decode(c->from_now, (const uint8_t *)*in, *inleft, &u);
    if (n <= 0) { errno = n ? EILSEQ : EINVAL; return (size_t)-1; }
    if (!(c->started & 1) && (c->from == UTF16 || c->from == UTF32)) { /* a byte order mark; without one the order is big-endian */
      c->started |= 1;
      if (u == 0xfeff || (u == 0xfffe && c->from == UTF16)) { if (u == 0xfffe) c->from_now = UTF16LE; *in += n; *inleft -= (size_t)n; continue; }
    }
    if (!(c->started & 2) && (c->to == UTF16 || c->to == UTF32)) m = encode(c->to, 0xfeff, o);
    e = encode(c->to, u, o + m); if (!e) { errno = EILSEQ; return (size_t)-1; }
    m += e;
    if ((size_t)m > *outleft) { errno = E2BIG; return (size_t)-1; }
    memcpy(*out, o, (size_t)m); *out += m; *outleft -= (size_t)m; *in += n; *inleft -= (size_t)n; c->started |= 2;
  }
  return 0;
}
