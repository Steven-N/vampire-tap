/* cenv/tools/port/gnutls.c: the 39 GnuTLS names that Wireshark uses, on top of libgcrypt. Wireshark loads RSA private keys with them (PEM, or
   PKCS#12 with a password), makes key ids and decrypts the pre-master secret. Keys of other kinds are recognised, so that Wireshark can
   refuse them. PKCS#11 (keys in hardware) needs libraries loaded at run time; those calls say that there is no token. */
#include <gcrypt.h>
#include <gnutls/abstract.h>
#include <gnutls/gnutls.h>
#include <gnutls/pkcs11.h>
#include <gnutls/pkcs12.h>
#include <gnutls/x509.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

gnutls_free_function gnutls_free = free;
int gnutls_global_init(void) { return 0; }
void gnutls_global_deinit(void) {}
unsigned gnutls_fips140_mode_enabled(void) { return 0; }
void gnutls_fips140_set_mode(gnutls_fips_mode_t mode, unsigned flags) { (void)mode; (void)flags; }

const char *gnutls_check_version(const char *want) {
  int a[3] = {0, 0, 0}, have[3] = {3, 8, 14}, i = 0;
  if (want) {
    for (; *want && i < 3; want++) if (*want >= '0' && *want <= '9') a[i] = a[i] * 10 + *want - '0'; else if (*want == '.') i++; else break;
    for (i = 0; i < 3 && a[i] == have[i]; i++) ;
    if (i < 3 && a[i] > have[i]) return 0;
  }
  return "3.8.14";
}

const char *gnutls_strerror(int e) {
  static const struct { int n; const char *text; } all[] = {
#include "gnutls_errors.h"
  };
  for (size_t i = 0; i < sizeof all / sizeof *all; i++) if (all[i].n == e) return all[i].text;
  return "(unknown error code)";
}

static void explicit_zero(void *p, size_t n) {
  volatile unsigned char *vp = (volatile unsigned char *)p;
  while (n--) *vp++ = 0;
}

/* Constant-time helpers using branchless uint32_t bitwise arithmetic */
static uint32_t ct_is_zero_u32(uint32_t x) {
  uint32_t nz = (x | (0u - x)) >> 31;
  return nz - 1u; /* 0xffffffffu if x == 0, else 0 */
}
static uint32_t ct_eq_u8(uint8_t a, uint8_t b) { return ct_is_zero_u32((uint32_t)(a ^ b)); }
static uint32_t ct_ge_u32(uint32_t a, uint32_t b) {
  uint32_t lt = ((~a & b) | (~(a ^ b) & (a - b))) >> 31;
  return lt - 1u; /* 0xffffffffu if a >= b, else 0 */
}
static uint32_t ct_select_u32(uint32_t mask, uint32_t a, uint32_t b) { return (mask & a) | (~mask & b); }

/* ---- DER */
struct der { const uint8_t *p, *end; int loose; }; /* loose: BER, that is, lengths may be left open and strings may come in pieces */

static int skip(struct der *d, int depth);
/* Reads one element: its tag, and its contents in *in. */
static int next(struct der *d, int *tag, struct der *in, int depth) {
  size_t n; const uint8_t *p = d->p; int t;
  if (d->end - p < 2 || depth > 32) return -1;
  t = *p++; if ((t & 31) == 31) return -1;
  n = *p++;
  in->loose = d->loose;
  if (n == 0x80) { /* open length: up to two zero bytes */
    if (!d->loose || !(t & 0x20)) return -1;
    d->p = in->p = p;
    while (d->end - d->p >= 2 && (d->p[0] || d->p[1])) if (skip(d, depth + 1)) return -1;
    if (d->end - d->p < 2) return -1;
    in->end = d->p; d->p += 2; *tag = t;
    return 0;
  }
  if (n > 0x80) {
    unsigned k = (unsigned)n & 0x7f; n = 0;
    if (k > 4 || d->end - p < (long)k) return -1;
    while (k--) n = n << 8 | *p++;
  }
  if ((size_t)(d->end - p) < n) return -1;
  in->p = p; in->end = d->p = p + n; *tag = t;
  return 0;
}
static int skip(struct der *d, int depth) { struct der in; int t; return next(d, &t, &in, depth); }
static int want(struct der *d, int tag, struct der *in) { struct der s = *d; int t; if (next(d, &t, in, 0) || t != tag) { *d = s; return -1; } return 0; }
static int whole(const uint8_t *p, size_t n, int loose, int tag, struct der *in) { struct der d = {p, p + n, loose}; return want(&d, tag, in) || d.p != d.end ? -1 : 0; }
/* An octet string, copied. In BER it can be made of several. tag is 4, or 0x80 for [0] IMPLICIT. */
static int octets(struct der *d, int tag, uint8_t **out, size_t *len) {
  struct der in, one; size_t n = 0; uint8_t *o; int t; struct der s = *d;
  if (next(d, &t, &in, 0) || (t & ~0x20) != tag) { *d = s; return -1; }
  if (!(o = malloc((size_t)(in.end - in.p) + 1))) return -1;
  if (t & 0x20) { while (in.p < in.end) { if (want(&in, 4, &one)) { free(o); return -1; } memcpy(o + n, one.p, (size_t)(one.end - one.p)); n += (size_t)(one.end - one.p); } }
  else { n = (size_t)(in.end - in.p); memcpy(o, in.p, n); }
  *out = o; *len = n;
  return 0;
}
static int number(struct der *d, unsigned *v) {
  struct der in;
  if (want(d, 2, &in) || in.p == in.end || in.end - in.p > 5) return -1;
  *v = 0; while (in.p < in.end) *v = *v << 8 | *in.p++;
  return 0;
}
#define IS(d, s) ((size_t)((d).end - (d).p) == sizeof(s) - 1 && !memcmp((d).p, s, sizeof(s) - 1))
/* AlgorithmIdentifier: *oid, and the rest in *params */
static int algorithm(struct der *d, struct der *oid, struct der *params) { return want(d, 0x30, params) || want(params, 6, oid) ? -1 : 0; }

/* ---- keys */
enum { N, E, D, P, Q, U, DP, DQ, VALUES };
struct key { int algo; gcry_mpi_t v[VALUES]; };
struct gnutls_x509_privkey_int { struct key k; };
struct gnutls_privkey_st { struct key k; };
struct gnutls_pubkey_st { struct key k; };
static void clear(struct key *k) { for (int i = 0; i < VALUES; i++) { gcry_mpi_release(k->v[i]); k->v[i] = 0; } explicit_zero(k, sizeof *k); k->algo = GNUTLS_PK_UNKNOWN; }
static void copy(struct key *to, const struct key *from) { clear(to); to->algo = from->algo; for (int i = 0; i < VALUES; i++) to->v[i] = from->v[i] ? gcry_mpi_copy(from->v[i]) : 0; }

static int integer(struct der *d, gcry_mpi_t *v) {
  struct der in;
  if (want(d, 2, &in) || in.p == in.end) return -1;
  return gcry_mpi_scan(v, GCRYMPI_FMT_USG, in.p, (size_t)(in.end - in.p), 0) ? -1 : 0;
}

/* RSAPrivateKey of PKCS#1 */
static int rsa_key(const uint8_t *p, size_t n, struct key *k) {
  struct der d; unsigned version; int bad;
  clear(k); k->algo = GNUTLS_PK_RSA;
  bad = whole(p, n, 0, 0x30, &d) || number(&d, &version);
  for (int i = N; i <= Q && !bad; i++) bad = integer(&d, &k->v[i]);
  if (!bad) bad = integer(&d, &k->v[DP]);
  if (!bad) bad = integer(&d, &k->v[DQ]);
  if (!bad) bad = integer(&d, &k->v[U]);
  if (!bad && d.p < d.end) bad = skip(&d, 0) || d.p < d.end; /* otherPrimeInfos */
  if (bad) { clear(k); return -1; }
  return 0;
}
/* The sanity checks that GnuTLS makes when it has read a key. CRT exponents and q^-1 mod p are verified/computed from d, p, q. */
static int fixup(struct key *k) {
  if (k->algo != GNUTLS_PK_RSA) return 0;
  gcry_mpi_release(k->v[U]);
  k->v[U] = gcry_mpi_snew(0);
  if (!k->v[U]) return GNUTLS_E_MEMORY_ERROR;
  if (!gcry_mpi_cmp_ui(k->v[P], 0) || !gcry_mpi_test_bit(k->v[P], 0) || !gcry_mpi_test_bit(k->v[Q], 0) || !gcry_mpi_invm(k->v[U], k->v[Q], k->v[P])) return GNUTLS_E_PK_INVALID_PRIVKEY;
  if (gcry_mpi_cmp_ui(k->v[P], 1) > 0 && gcry_mpi_cmp_ui(k->v[Q], 1) > 0) {
    gcry_mpi_t pm1 = gcry_mpi_snew(0), qm1 = gcry_mpi_snew(0), dp = gcry_mpi_snew(0), dq = gcry_mpi_snew(0);
    if (!pm1 || !qm1 || !dp || !dq) { gcry_mpi_release(pm1); gcry_mpi_release(qm1); gcry_mpi_release(dp); gcry_mpi_release(dq); return GNUTLS_E_MEMORY_ERROR; }
    gcry_mpi_sub_ui(pm1, k->v[P], 1); gcry_mpi_mod(dp, k->v[D], pm1);
    gcry_mpi_sub_ui(qm1, k->v[Q], 1); gcry_mpi_mod(dq, k->v[D], qm1);
    gcry_mpi_release(pm1); gcry_mpi_release(qm1);
    gcry_mpi_release(k->v[DP]); k->v[DP] = dp;
    gcry_mpi_release(k->v[DQ]); k->v[DQ] = dq;
  } else {
    gcry_mpi_release(k->v[DP]); k->v[DP] = 0;
    gcry_mpi_release(k->v[DQ]); k->v[DQ] = 0;
  }
  return 0;
}

static const struct { const char *oid; int len, algo; } algorithms[] = {
  {"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01", 9, GNUTLS_PK_RSA}, {"\x55\x08\x01\x01", 4, GNUTLS_PK_RSA}, {"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a", 9, GNUTLS_PK_RSA_PSS},
  {"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x07", 9, GNUTLS_PK_RSA_OAEP}, {"\x2a\x86\x48\xce\x38\x04\x01", 7, GNUTLS_PK_DSA}, {"\x2a\x86\x48\xce\x3d\x02\x01", 7, GNUTLS_PK_ECDSA},
  {"\x2b\x65\x6e", 3, GNUTLS_PK_ECDH_X25519}, {"\x2b\x65\x6f", 3, GNUTLS_PK_ECDH_X448}, {"\x2b\x65\x70", 3, GNUTLS_PK_EDDSA_ED25519}, {"\x2b\x65\x71", 3, GNUTLS_PK_EDDSA_ED448}};
static int which(const struct der *oid) {
  for (size_t i = 0; i < sizeof algorithms / sizeof *algorithms; i++) if (oid->end - oid->p == algorithms[i].len && !memcmp(oid->p, algorithms[i].oid, (size_t)algorithms[i].len)) return algorithms[i].algo;
  return GNUTLS_PK_UNKNOWN;
}

/* PrivateKeyInfo of PKCS#8 */
static int plain_key(const uint8_t *p, size_t n, struct key *k) {
  struct der d, oid, par, in; unsigned version;
  clear(k);
  if (whole(p, n, 0, 0x30, &d)) return GNUTLS_E_ASN1_TAG_ERROR;
  if (number(&d, &version) || algorithm(&d, &oid, &par) || want(&d, 4, &in)) return GNUTLS_E_ASN1_TAG_ERROR;
  k->algo = which(&oid);
  if (k->algo == GNUTLS_PK_UNKNOWN) return GNUTLS_E_UNKNOWN_PK_ALGORITHM;
  if (k->algo == GNUTLS_PK_RSA && rsa_key(in.p, (size_t)(in.end - in.p), k)) return GNUTLS_E_PK_INVALID_PRIVKEY;
  return fixup(k);
}

/* ---- encryption with a password: PBES2, and the older ways of PKCS#12 and PKCS#5 */
static int utf16(const char *s, uint8_t *o, size_t room) { /* big-endian, with a zero at the end; returns the length */
  size_t n = 0;
  while (*s) {
    uint32_t c = (uint8_t)*s++; int more = c < 0x80 ? 0 : c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
    if (more) c &= 0x3fu >> more;
    while (more-- && (*s & 0xc0) == 0x80) c = c << 6 | ((uint8_t)*s++ & 0x3f);
    if (n + 6 > room) return -1;
    if (c > 0xffff) { uint32_t h = 0xd800 + ((c - 0x10000) >> 10); o[n++] = (uint8_t)(h >> 8); o[n++] = (uint8_t)h; c = 0xdc00 + (c & 0x3ff); }
    o[n++] = (uint8_t)(c >> 8); o[n++] = (uint8_t)c;
  }
  o[n++] = 0; o[n++] = 0;
  return (int)n;
}

/* RFC 7292, appendix B, with SHA-1: id 1 makes a key, 2 an IV */
static int pkcs12_kdf(int id, const uint8_t *salt, size_t nsalt, unsigned iter, const char *pw, uint8_t *out, size_t need) {
  uint8_t text[600], *buf, d[64], h[20], b[64]; size_t ns = (nsalt + 63) / 64 * 64, np, n; int len = utf16(pw, text, sizeof text); gcry_md_hd_t md;
  if (len < 0 || !nsalt || gcry_md_open(&md, GCRY_MD_SHA1, 0)) { explicit_zero(text, sizeof text); return -1; }
  np = ((size_t)len + 63) / 64 * 64; n = ns + np;
  buf = malloc(n); if (!buf) { gcry_md_close(md); explicit_zero(text, sizeof text); return -1; }
  for (size_t i = 0; i < ns; i++) buf[i] = salt[i % nsalt];
  for (size_t i = 0; i < np; i++) buf[ns + i] = text[i % (size_t)len];
  explicit_zero(text, sizeof text);
  memset(d, id, 64);
  for (;;) {
    size_t take = need < 20 ? need : 20;
    gcry_md_reset(md); gcry_md_write(md, d, 64); gcry_md_write(md, buf, n); memcpy(h, gcry_md_read(md, GCRY_MD_SHA1), 20);
    for (unsigned i = 1; i < iter; i++) gcry_md_hash_buffer(GCRY_MD_SHA1, h, h, 20);
    memcpy(out, h, take); out += take; need -= take;
    if (!need) break;
    for (int i = 0; i < 64; i++) b[i] = h[i % 20];
    for (size_t at = 0; at < n; at += 64) { unsigned c = 1; for (int i = 63; i >= 0; i--) { c += buf[at + (size_t)i] + b[i]; buf[at + (size_t)i] = (uint8_t)c; c >>= 8; } }
  }
  explicit_zero(buf, n); explicit_zero(d, sizeof d); explicit_zero(h, sizeof h); explicit_zero(b, sizeof b);
  free(buf); gcry_md_close(md);
  return 0;
}

/* Decrypts data that comes with an AlgorithmIdentifier. *out is new memory. */
static int with_password(struct der *alg, const char *pw, const uint8_t *in, size_t n, uint8_t **out, size_t *len) {
  static const struct { const char *oid; int len, algo, key, iv; } ciphers[] = {
    {"\x60\x86\x48\x01\x65\x03\x04\x01\x02", 9, GCRY_CIPHER_AES128, 16, 16}, {"\x60\x86\x48\x01\x65\x03\x04\x01\x16", 9, GCRY_CIPHER_AES192, 24, 16},
    {"\x60\x86\x48\x01\x65\x03\x04\x01\x2a", 9, GCRY_CIPHER_AES256, 32, 16}, {"\x2a\x86\x48\x86\xf7\x0d\x03\x07", 8, GCRY_CIPHER_3DES, 24, 8}, {"\x2b\x0e\x03\x02\x07", 5, GCRY_CIPHER_DES, 8, 8}};
  struct der oid, par, d, s; int algo, mode = GCRY_CIPHER_MODE_CBC, nkey, niv, bad; uint8_t key[32], iv[16], *o = 0; unsigned iter; gcry_cipher_hd_t h; gcry_error_t e;
  memset(key, 0, sizeof key); memset(iv, 0, sizeof iv);
  if (algorithm(alg, &oid, &par)) return GNUTLS_E_ASN1_TAG_ERROR;
  if (IS(oid, "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0d")) { /* PBES2 */
    struct der kdf, kpar, enc, epar; int prf = GCRY_MD_SHA1; size_t i;
    if (want(&par, 0x30, &d) || algorithm(&d, &kdf, &kpar) || algorithm(&d, &enc, &epar)) return GNUTLS_E_ASN1_TAG_ERROR;
    if (!IS(kdf, "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0c")) return GNUTLS_E_UNKNOWN_CIPHER_TYPE;
    for (i = 0; i < 5 && (enc.end - enc.p != ciphers[i].len || memcmp(enc.p, ciphers[i].oid, (size_t)ciphers[i].len)); i++) ;
    if (i == 5) return GNUTLS_E_UNKNOWN_CIPHER_TYPE;
    algo = ciphers[i].algo; nkey = ciphers[i].key; niv = ciphers[i].iv;
    if (want(&kpar, 0x30, &d) || want(&d, 4, &s) || number(&d, &iter)) return GNUTLS_E_ASN1_TAG_ERROR;
    if (d.p < d.end && *d.p == 2) { unsigned k; if (number(&d, &k)) return GNUTLS_E_ASN1_TAG_ERROR; if ((int)k != nkey) return GNUTLS_E_ILLEGAL_PARAMETER; }
    if (d.p < d.end) {
      static const int prfs[] = {GCRY_MD_SHA1, GCRY_MD_SHA224, GCRY_MD_SHA256, GCRY_MD_SHA384, GCRY_MD_SHA512}; struct der po, pp;
      if (algorithm(&d, &po, &pp)) return GNUTLS_E_ASN1_TAG_ERROR;
      if (po.end - po.p != 8 || memcmp(po.p, "\x2a\x86\x48\x86\xf7\x0d\x02", 7) || po.p[7] < 7 || po.p[7] > 11) return GNUTLS_E_UNKNOWN_HASH_ALGORITHM;
      prf = prfs[po.p[7] - 7];
    }
    if (!iter || iter >= 10000000) return GNUTLS_E_ILLEGAL_PARAMETER;
    if (want(&epar, 4, &d) || d.end - d.p != niv) return GNUTLS_E_DECRYPTION_FAILED;
    memcpy(iv, d.p, (size_t)niv);
    bad = gcry_kdf_derive(pw, strlen(pw), GCRY_KDF_PBKDF2, prf, s.p, (size_t)(s.end - s.p), iter, (size_t)nkey, key) != 0;
  } else {
    int pkcs12 = oid.end - oid.p == 10 && !memcmp(oid.p, "\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01", 9), md5 = IS(oid, "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x03"), sha = IS(oid, "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0a");
    if (pkcs12 && oid.p[9] == 3) { algo = GCRY_CIPHER_3DES; nkey = 24; niv = 8; }
    else if (pkcs12 && oid.p[9] == 6) { algo = GCRY_CIPHER_RFC2268_40; nkey = 5; niv = 8; }
    else if (pkcs12 && oid.p[9] == 1) { algo = GCRY_CIPHER_ARCFOUR; mode = GCRY_CIPHER_MODE_STREAM; nkey = 16; niv = 0; }
    else if (md5 || sha) { algo = GCRY_CIPHER_DES; nkey = 8; niv = 8; }
    else return GNUTLS_E_UNKNOWN_CIPHER_TYPE;
    if (want(&par, 0x30, &d) || want(&d, 4, &s) || number(&d, &iter)) return GNUTLS_E_ASN1_TAG_ERROR;
    if (!iter || iter >= 10000000) return GNUTLS_E_ILLEGAL_PARAMETER;
    if (pkcs12) bad = pkcs12_kdf(1, s.p, (size_t)(s.end - s.p), iter, pw, key, (size_t)nkey) || (niv && pkcs12_kdf(2, s.p, (size_t)(s.end - s.p), iter, pw, iv, (size_t)niv));
    else { /* PBKDF1 */
      gcry_md_hd_t md; uint8_t t[20]; int a = md5 ? GCRY_MD_MD5 : GCRY_MD_SHA1; size_t l = md5 ? 16 : 20;
      if (gcry_md_open(&md, a, 0)) return GNUTLS_E_DECRYPTION_FAILED;
      gcry_md_write(md, pw, strlen(pw)); gcry_md_write(md, s.p, (size_t)(s.end - s.p)); memcpy(t, gcry_md_read(md, a), l); gcry_md_close(md);
      for (unsigned i = 1; i < iter; i++) gcry_md_hash_buffer(a, t, t, l);
      memcpy(key, t, 8); memcpy(iv, t + 8, 8); explicit_zero(t, sizeof t); bad = 0;
    }
  }
  if (bad || !n || (niv && n % (size_t)niv) || !(o = malloc(n))) { explicit_zero(key, sizeof key); explicit_zero(iv, sizeof iv); return GNUTLS_E_DECRYPTION_FAILED; }
  memcpy(o, in, n);
  if (gcry_cipher_open(&h, algo, mode, 0)) { explicit_zero(key, sizeof key); explicit_zero(iv, sizeof iv); explicit_zero(o, n); free(o); return GNUTLS_E_DECRYPTION_FAILED; }
  gcry_cipher_ctl(h, GCRYCTL_SET_ALLOW_WEAK_KEY, 0, 1);
  e = gcry_cipher_setkey(h, key, (size_t)nkey);
  bad = (e && gcry_err_code(e) != GPG_ERR_WEAK_KEY) || (niv && gcry_cipher_setiv(h, iv, (size_t)niv)) || gcry_cipher_decrypt(h, o, n, 0, 0);
  gcry_cipher_close(h);
  explicit_zero(key, sizeof key); explicit_zero(iv, sizeof iv);
  if (!bad && niv) {
    uint8_t pad = o[n - 1];
    uint32_t ok = ct_ge_u32((uint32_t)pad, 1u) & ct_ge_u32((uint32_t)niv, (uint32_t)pad) & ct_ge_u32((uint32_t)n, (uint32_t)pad + 1u);
    size_t lim = n < (size_t)niv ? n : (size_t)niv;
    for (size_t i = 0; i < lim; i++) {
      uint32_t in_pad = ~ct_ge_u32((uint32_t)i, (uint32_t)pad);
      ok &= (~in_pad) | ct_eq_u8(o[n - 1 - i], pad);
    }
    bad = !ok;
    if (!bad) { explicit_zero(o + n - pad, pad); n -= pad; }
  }
  if (bad) { explicit_zero(o, n); free(o); return GNUTLS_E_DECRYPTION_FAILED; }
  *out = o; *len = n;
  return 0;
}

/* EncryptedPrivateKeyInfo of PKCS#8. Without a password it is only checked for its form. */
static int locked_key(const uint8_t *p, size_t n, const char *pw, struct key *k) {
  struct der d, alg, oid, par, s; uint8_t *o; size_t len; int r;
  if (whole(p, n, 0, 0x30, &d)) return GNUTLS_E_ASN1_TAG_ERROR;
  alg = d;
  if (algorithm(&d, &oid, &par) || want(&d, 4, &s) || d.p < d.end) return GNUTLS_E_ASN1_TAG_ERROR;
  if (!pw) return 0;
  r = with_password(&alg, pw, s.p, (size_t)(s.end - s.p), &o, &len);
  if (r) return r;
  r = plain_key(o, len, k);
  explicit_zero(o, len);
  free(o);
  return r == GNUTLS_E_ASN1_TAG_ERROR ? GNUTLS_E_DECRYPTION_FAILED : r;
}

/* ---- PEM */
static const uint8_t *find(const uint8_t *p, size_t n, const char *s) { size_t l = strlen(s); for (size_t i = 0; i + l <= n; i++) if (!memcmp(p + i, s, l)) return p + i; return 0; }
static int unpem(const char *head, const uint8_t *p, size_t n, uint8_t **out, size_t *len) {
  char want_[64]; const uint8_t *end = p + n, *q, *stop; uint8_t *o; uint32_t v = 0; int bits = 0, pad = 0; size_t k = 0, digits = 0;
  strcpy(want_, "-----BEGIN "); strcat(want_, head);
  if (!(p = find(p, n, want_))) return GNUTLS_E_BASE64_UNEXPECTED_HEADER_ERROR;
  if (!(q = find(p + 1, (size_t)(end - p) - 1, "-----"))) return GNUTLS_E_BASE64_DECODING_ERROR;
  q += 5;
  if (!(stop = find(q, (size_t)(end - q), "-----END ")) || stop - q < 4 || !(o = malloc((size_t)(stop - q)))) return GNUTLS_E_BASE64_DECODING_ERROR;
  for (; q < stop; q++) {
    int c = *q, d = c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26 : c >= '0' && c <= '9' ? c - '0' + 52 : c == '+' ? 62 : c == '/' ? 63 : -1;
    if (c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == '\f' || c == '\v') continue;
    if (c == '=') { pad++; continue; }
    if (d < 0 || pad) { explicit_zero(o, k); free(o); return GNUTLS_E_BASE64_DECODING_ERROR; }
    v = v << 6 | (uint32_t)d; bits += 6; digits++;
    if (bits >= 8) { bits -= 8; o[k++] = (uint8_t)(v >> bits); v &= (1u << bits) - 1; }
  }
  if (!k || v || pad > 2 || (digits + (size_t)pad) % 4) { explicit_zero(o, k); free(o); return GNUTLS_E_BASE64_DECODING_ERROR; }
  *out = o; *len = k;
  return 0;
}

int gnutls_x509_privkey_init(gnutls_x509_privkey_t *k) { *k = calloc(1, sizeof **k); return *k ? 0 : GNUTLS_E_MEMORY_ERROR; }
void gnutls_x509_privkey_deinit(gnutls_x509_privkey_t k) { if (k) { clear(&k->k); free(k); } }
int gnutls_x509_privkey_get_pk_algorithm(gnutls_x509_privkey_t k) { return k->k.algo; }

int gnutls_x509_privkey_import(gnutls_x509_privkey_t key, const gnutls_datum_t *data, gnutls_x509_crt_fmt_t format) {
  const uint8_t *p = data->data, *q, *b; size_t n = data->size, len; uint8_t *o; int r; struct der d;
  clear(&key->k);
  if (format != GNUTLS_X509_FMT_PEM) {
    if (!rsa_key(p, n, &key->k)) return fixup(&key->k);
    r = plain_key(p, n, &key->k);
    if (r && !locked_key(p, n, 0, 0)) r = GNUTLS_E_DECRYPTION_FAILED;
    return r;
  }
  q = find(p, n, "PRIVATE KEY-----"); if (!q) return GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE;
  b = q - p > 25 ? q - 25 : p;
  b = find(b, (size_t)(p + n - b), "-----BEGIN "); if (!b) return GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE;
  n -= (size_t)(b - p); q = b + 11; len = n - 11;
#define HEAD(s) (len > sizeof(s) - 1 && !memcmp(q, s, sizeof(s) - 1))
  if (HEAD("RSA PRIVATE KEY")) {
    if ((r = unpem("RSA PRIVATE KEY", b, n, &o, &len))) return r;
    r = rsa_key(o, len, &key->k) ? GNUTLS_E_ASN1_DER_ERROR : fixup(&key->k);
  } else if (HEAD("EC PRIVATE KEY") || HEAD("DSA PRIVATE KEY")) {
    int ec = *q == 'E';
    if ((r = unpem(ec ? "EC PRIVATE KEY" : "DSA PRIVATE KEY", b, n, &o, &len))) return r;
    r = whole(o, len, 0, 0x30, &d) ? GNUTLS_E_ASN1_DER_ERROR : 0;
    if (!r) key->k.algo = ec ? GNUTLS_PK_ECDSA : GNUTLS_PK_DSA;
  } else if (HEAD("PRIVATE KEY")) {
    if ((r = unpem("PRIVATE KEY", p, data->size, &o, &len))) return r;
    r = plain_key(o, len, &key->k);
    if (r && !locked_key(o, len, 0, 0)) r = GNUTLS_E_DECRYPTION_FAILED;
  } else return GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE;
  explicit_zero(o, len);
  free(o);
  return r;
}

/* ---- PKCS#12 */
struct gnutls_pkcs12_int { uint8_t *p; size_t n; };
int gnutls_pkcs12_init(gnutls_pkcs12_t *k) { *k = calloc(1, sizeof **k); return *k ? 0 : GNUTLS_E_MEMORY_ERROR; }
void gnutls_pkcs12_deinit(gnutls_pkcs12_t k) { if (k) { if (k->p) { explicit_zero(k->p, k->n); free(k->p); } free(k); } }
int gnutls_pkcs12_import(gnutls_pkcs12_t k, const gnutls_datum_t *data, gnutls_x509_crt_fmt_t format, unsigned flags) {
  uint8_t *o; size_t n = data->size; int r; struct der d, c; unsigned version;
  (void)flags;
  if (format == GNUTLS_X509_FMT_PEM) { if ((r = unpem("PKCS12", data->data, data->size, &o, &n))) return r; }
  else { if (!(o = malloc(n + 1))) return GNUTLS_E_MEMORY_ERROR; memcpy(o, data->data, n); }
  if (whole(o, n, 1, 0x30, &d) || number(&d, &version) || want(&d, 0x30, &c)) { explicit_zero(o, n); free(o); return GNUTLS_E_ASN1_TAG_ERROR; }
  if (k->p) { explicit_zero(k->p, k->n); free(k->p); }
  k->p = o; k->n = n;
  return 0;
}
/* ContentInfo: *oid, and what is in [0] in *in */
static int content(struct der *d, struct der *oid, struct der *in) { struct der c; return want(d, 0x30, &c) || want(&c, 6, oid) || want(&c, 0xa0, in) ? -1 : 0; }
#define PKCS7 "\x2a\x86\x48\x86\xf7\x0d\x01\x07"

/* SafeContents: takes the first key in it. Returns 1 if it had one. */
static int key_in(const uint8_t *p, size_t n, const char *pw, struct key *k) {
  struct der d, bag, oid, v; int found = 0, r;
  if (whole(p, n, 1, 0x30, &d)) return GNUTLS_E_ASN1_TAG_ERROR;
  while (d.p < d.end) {
    if (want(&d, 0x30, &bag) || want(&bag, 6, &oid) || want(&bag, 0xa0, &v)) return GNUTLS_E_ASN1_TAG_ERROR;
    if (found || oid.end - oid.p != 11 || memcmp(oid.p, "\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01", 10) || (oid.p[10] != 1 && oid.p[10] != 2)) continue;
    r = oid.p[10] == 1 ? plain_key(v.p, (size_t)(v.end - v.p), k) : locked_key(v.p, (size_t)(v.end - v.p), pw, k);
    if (r == GNUTLS_E_ASN1_TAG_ERROR && oid.p[10] == 1 && !locked_key(v.p, (size_t)(v.end - v.p), 0, 0)) r = GNUTLS_E_DECRYPTION_FAILED;
    if (r) return r;
    found = 1;
  }
  return found;
}

/* The bags that come after the key are only decrypted, as the original does when it looks for certificates: a failure there counts. */
int gnutls_pkcs12_simple_parse(gnutls_pkcs12_t p12, const char *pw, gnutls_x509_privkey_t *key, gnutls_x509_crt_t **chain, unsigned *nchain,
                               gnutls_x509_crt_t **extra, unsigned *nextra, gnutls_x509_crl_t *crl, unsigned flags) {
  struct der d, oid, in, list; unsigned version; uint8_t *safe = 0, *o = 0; size_t nsafe, n; int r = 0, found = 0; gnutls_x509_privkey_t k;
  (void)chain; (void)nchain; (void)extra; (void)nextra; (void)crl; (void)flags;
  *key = 0;
  if (whole(p12->p, p12->n, 1, 0x30, &d) || number(&d, &version) || content(&d, &oid, &in)) return GNUTLS_E_ASN1_TAG_ERROR;
  if (!IS(oid, PKCS7 "\x01")) return GNUTLS_E_UNKNOWN_PKCS_CONTENT_TYPE;
  if (octets(&in, 4, &safe, &nsafe)) return GNUTLS_E_ASN1_TAG_ERROR;
  if ((r = gnutls_x509_privkey_init(&k))) { explicit_zero(safe, nsafe); free(safe); return r; }
  if (whole(safe, nsafe, 1, 0x30, &list)) r = GNUTLS_E_ASN1_TAG_ERROR;
  while (!r && list.p < list.end) {
    int got;
    if (content(&list, &oid, &in)) { r = GNUTLS_E_ASN1_TAG_ERROR; break; }
    o = 0; n = 0;
    if (IS(oid, PKCS7 "\x01")) { if (octets(&in, 4, &o, &n)) r = GNUTLS_E_ASN1_TAG_ERROR; }
    else { /* EncryptedData */
      struct der e, info, type, alg, x, y; uint8_t *raw; size_t nraw;
      if (!pw) r = GNUTLS_E_DECRYPTION_FAILED;
      else if (want(&in, 0x30, &e) || number(&e, &version) || want(&e, 0x30, &info) || want(&info, 6, &type)) r = GNUTLS_E_ASN1_TAG_ERROR;
      else if (alg = info, algorithm(&info, &x, &y) || octets(&info, 0x80, &raw, &nraw)) r = GNUTLS_E_ASN1_TAG_ERROR;
      else { r = with_password(&alg, pw, raw, nraw, &o, &n); explicit_zero(raw, nraw); free(raw); }
    }
    if (r) break;
    { struct key other = {0, {0}}; got = key_in(o, n, pw, found ? &other : &k->k); clear(&other); }
    explicit_zero(o, n); free(o);
    if (got < 0) r = got; else if (got && !found) found = 1;
  }
  explicit_zero(safe, nsafe); free(safe);
  if (!r && !found) r = GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE;
  if (r) { gnutls_x509_privkey_deinit(k); return r; }
  *key = k;
  return 0;
}

/* ---- abstract keys, exports and key ids */
int gnutls_privkey_init(gnutls_privkey_t *k) { *k = calloc(1, sizeof **k); return *k ? 0 : GNUTLS_E_MEMORY_ERROR; }
void gnutls_privkey_deinit(gnutls_privkey_t k) { if (k) { clear(&k->k); free(k); } }
int gnutls_privkey_get_pk_algorithm(gnutls_privkey_t k, unsigned *bits) { if (bits) *bits = k->k.v[N] ? gcry_mpi_get_nbits(k->k.v[N]) : 0; return k->k.algo; }
int gnutls_privkey_import_x509(gnutls_privkey_t k, gnutls_x509_privkey_t from, unsigned flags) { (void)flags; copy(&k->k, &from->k); return 0; } /* always a copy */
int gnutls_pubkey_init(gnutls_pubkey_t *k) { *k = calloc(1, sizeof **k); return *k ? 0 : GNUTLS_E_MEMORY_ERROR; }
void gnutls_pubkey_deinit(gnutls_pubkey_t k) { if (k) { clear(&k->k); free(k); } }
int gnutls_pubkey_get_pk_algorithm(gnutls_pubkey_t k, unsigned *bits) { if (bits) *bits = k->k.v[N] ? gcry_mpi_get_nbits(k->k.v[N]) : 0; return k->k.algo; }
int gnutls_pubkey_import_privkey(gnutls_pubkey_t k, gnutls_privkey_t from, unsigned usage, unsigned flags) {
  (void)usage; (void)flags;
  clear(&k->k); k->k.algo = from->k.algo;
  if (from->k.v[N]) k->k.v[N] = gcry_mpi_copy(from->k.v[N]);
  if (from->k.v[E]) k->k.v[E] = gcry_mpi_copy(from->k.v[E]);
  return 0;
}

/* SubjectPublicKeyInfo */
int gnutls_pubkey_import(gnutls_pubkey_t k, const gnutls_datum_t *data, gnutls_x509_crt_fmt_t format) {
  struct der d, oid, par, bits, key; uint8_t *o = 0; const uint8_t *p = data->data; size_t n = data->size; int r;
  clear(&k->k);
  if (format == GNUTLS_X509_FMT_PEM) { if ((r = unpem("PUBLIC KEY", p, n, &o, &n))) return r; p = o; }
  r = GNUTLS_E_ASN1_TAG_ERROR;
  if (!whole(p, n, 0, 0x30, &d) && !algorithm(&d, &oid, &par) && !want(&d, 3, &bits) && d.p == d.end && bits.p < bits.end) {
    r = 0; k->k.algo = which(&oid);
    if (k->k.algo == GNUTLS_PK_UNKNOWN) r = GNUTLS_E_UNKNOWN_PK_ALGORITHM;
    else if (k->k.algo == GNUTLS_PK_RSA && (whole(bits.p + 1, (size_t)(bits.end - bits.p) - 1, 0, 0x30, &key) || integer(&key, &k->k.v[N]) || integer(&key, &k->k.v[E]) || key.p < key.end)) r = GNUTLS_E_ASN1_TAG_ERROR;
  }
  free(o);
  return r;
}

static int export(const gcry_mpi_t v, gnutls_datum_t *out) { /* big-endian, with a zero byte in front if the first bit is set */
  unsigned char *p; size_t n;
  if (!out) return 0;
  out->data = 0; out->size = 0;
  if (gcry_mpi_aprint(GCRYMPI_FMT_STD, &p, &n, v)) return GNUTLS_E_MEMORY_ERROR;
  if (!(out->data = malloc(n + 1))) { explicit_zero(p, n); gcry_free(p); return GNUTLS_E_MEMORY_ERROR; }
  memcpy(out->data, p, n); if (!n) out->data[n++] = 0;
  out->size = (unsigned)n; explicit_zero(p, n); gcry_free(p);
  return 0;
}
static int export_all(const struct key *k, gnutls_datum_t **o) {
  if (k->algo != GNUTLS_PK_RSA) return GNUTLS_E_INVALID_REQUEST;
  for (int i = N; i <= U; i++) { int r = export(k->v[i], o[i]); if (r) return r; }
  for (int i = 0; i < 2; i++) if (o[6 + i]) { /* d mod p-1, d mod q-1 */
    int r;
    if (k->v[DP + i]) r = export(k->v[DP + i], o[6 + i]);
    else {
      gcry_mpi_t t = gcry_mpi_snew(0);
      if (!t) return GNUTLS_E_MEMORY_ERROR;
      if (gcry_mpi_cmp_ui(k->v[P + i], 1) <= 0) { gcry_mpi_release(t); return GNUTLS_E_PK_INVALID_PRIVKEY; }
      gcry_mpi_sub_ui(t, k->v[P + i], 1); gcry_mpi_mod(t, k->v[D], t); r = export(t, o[6 + i]); gcry_mpi_release(t);
    }
    if (r) return r;
  }
  return 0;
}
int gnutls_x509_privkey_export_rsa_raw(gnutls_x509_privkey_t k, gnutls_datum_t *m, gnutls_datum_t *e, gnutls_datum_t *d, gnutls_datum_t *p, gnutls_datum_t *q, gnutls_datum_t *u) {
  gnutls_datum_t *o[8] = {m, e, d, p, q, u, 0, 0}; return export_all(&k->k, o);
}
int gnutls_privkey_export_rsa_raw(gnutls_privkey_t k, gnutls_datum_t *m, gnutls_datum_t *e, gnutls_datum_t *d, gnutls_datum_t *p, gnutls_datum_t *q, gnutls_datum_t *u, gnutls_datum_t *e1, gnutls_datum_t *e2) {
  gnutls_datum_t *o[8] = {m, e, d, p, q, u, e1, e2}; return export_all(&k->k, o);
}

static uint8_t *header(uint8_t *o, int tag, size_t n) { /* writes backwards, in front of o */
  if (n < 128) *--o = (uint8_t)n; else { int k = 0; while (n) { *--o = (uint8_t)n; n >>= 8; k++; } *--o = (uint8_t)(0x80 | k); }
  *--o = (uint8_t)tag;
  return o;
}
static int key_id(const struct key *k, unsigned flags, unsigned char *out, size_t *size) { /* a hash of the SubjectPublicKeyInfo */
  int hash = flags & (GNUTLS_KEYID_USE_SHA512 | GNUTLS_KEYID_USE_BEST_KNOWN) ? GCRY_MD_SHA512 : flags & GNUTLS_KEYID_USE_SHA256 ? GCRY_MD_SHA256 : GCRY_MD_SHA1;
  unsigned need = gcry_md_get_algo_dlen(hash); gnutls_datum_t v[2]; uint8_t *buf, *end, *o; size_t room; int r;
  if (!out || *size < need) { *size = need; return GNUTLS_E_SHORT_MEMORY_BUFFER; }
  if (k->algo != GNUTLS_PK_RSA) return GNUTLS_E_UNIMPLEMENTED_FEATURE;
  if ((r = export(k->v[N], &v[0]))) return r;
  if ((r = export(k->v[E], &v[1]))) { free(v[0].data); return r; }
  room = v[0].size + v[1].size + 80; buf = malloc(room);
  if (!buf) { free(v[0].data); free(v[1].data); return GNUTLS_E_MEMORY_ERROR; }
  o = end = buf + room;
  for (int i = 1; i >= 0; i--) { o -= v[i].size; memcpy(o, v[i].data, v[i].size); o = header(o, 2, v[i].size); free(v[i].data); }
  o = header(o, 0x30, (size_t)(end - o)); *--o = 0; o = header(o, 3, (size_t)(end - o));
  o -= 15; memcpy(o, "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00", 15);
  o = header(o, 0x30, (size_t)(end - o));
  gcry_md_hash_buffer(hash, out, o, (size_t)(end - o)); *size = need;
  free(buf);
  return 0;
}
int gnutls_x509_privkey_get_key_id(gnutls_x509_privkey_t k, unsigned flags, unsigned char *out, size_t *size) { return key_id(&k->k, flags, out, size); }
int gnutls_pubkey_get_key_id(gnutls_pubkey_t k, unsigned flags, unsigned char *out, size_t *size) { return key_id(&k->k, flags, out, size); }

/* Blinded RSA private-key modular exponentiation with CRT and fault-injection check. */
static int rsa_decrypt_raw(const struct key *k, gcry_mpi_t ct, size_t nbytes, gcry_mpi_t pt) {
  uint8_t *rbuf = 0;
  gcry_mpi_t r = 0, r_inv = 0, re = 0, cb = 0, mb = 0;
  int blinded = 0, rc = -1;
  if (!k->v[N] || !k->v[E] || !k->v[D] || gcry_mpi_cmp_ui(k->v[E], 0) <= 0 || gcry_mpi_cmp_ui(k->v[N], 2) <= 0) return -1;
  rbuf = malloc(nbytes);
  r = gcry_mpi_snew(0); r_inv = gcry_mpi_snew(0); re = gcry_mpi_snew(0); cb = gcry_mpi_snew(0); mb = gcry_mpi_snew(0);
  if (!rbuf || !r || !r_inv || !re || !cb || !mb) goto done;
  /* Pick random blinding factor r with 1 < r < n and gcd(r, n) == 1. */
  for (int tries = 0; tries < 128; tries++) {
    gcry_mpi_t tmp = 0;
    gcry_randomize(rbuf, nbytes, GCRY_STRONG_RANDOM);
    if (gcry_mpi_scan(&tmp, GCRYMPI_FMT_USG, rbuf, nbytes, 0)) continue;
    gcry_mpi_mod(r, tmp, k->v[N]);
    gcry_mpi_release(tmp);
    if (gcry_mpi_cmp_ui(r, 1) > 0 && gcry_mpi_invm(r_inv, r, k->v[N])) { blinded = 1; break; }
  }
  explicit_zero(rbuf, nbytes);
  if (!blinded) goto done;
  /* Blind: c' = (c * r^e) mod n */
  gcry_mpi_powm(re, r, k->v[E], k->v[N]);
  gcry_mpi_mulm(cb, ct, re, k->v[N]);
  /* CRT decryption when p, q, dp, dq, qinv are valid, verified via m'^e mod n == c' */
  if (k->v[P] && k->v[Q] && k->v[DP] && k->v[DQ] && k->v[U] &&
      gcry_mpi_cmp_ui(k->v[P], 1) > 0 && gcry_mpi_cmp_ui(k->v[Q], 1) > 0) {
    gcry_mpi_t c1 = gcry_mpi_snew(0), c2 = gcry_mpi_snew(0), m1 = gcry_mpi_snew(0), m2 = gcry_mpi_snew(0);
    gcry_mpi_t h = gcry_mpi_snew(0), t = gcry_mpi_snew(0), chk = gcry_mpi_snew(0);
    if (!c1 || !c2 || !m1 || !m2 || !h || !t || !chk) {
      gcry_mpi_release(c1); gcry_mpi_release(c2); gcry_mpi_release(m1); gcry_mpi_release(m2);
      gcry_mpi_release(h); gcry_mpi_release(t); gcry_mpi_release(chk);
      goto done;
    }
    gcry_mpi_mod(c1, cb, k->v[P]);
    gcry_mpi_mod(c2, cb, k->v[Q]);
    gcry_mpi_powm(m1, c1, k->v[DP], k->v[P]);
    gcry_mpi_powm(m2, c2, k->v[DQ], k->v[Q]);
    gcry_mpi_subm(h, m1, m2, k->v[P]);
    gcry_mpi_mulm(h, k->v[U], h, k->v[P]);
    gcry_mpi_mul(t, h, k->v[Q]);
    gcry_mpi_add(mb, m2, t);
    gcry_mpi_powm(chk, mb, k->v[E], k->v[N]);
    if (gcry_mpi_cmp(chk, cb) != 0) gcry_mpi_powm(mb, cb, k->v[D], k->v[N]);
    gcry_mpi_release(c1); gcry_mpi_release(c2); gcry_mpi_release(m1); gcry_mpi_release(m2);
    gcry_mpi_release(h); gcry_mpi_release(t); gcry_mpi_release(chk);
  } else {
    gcry_mpi_powm(mb, cb, k->v[D], k->v[N]);
  }
  /* Unblind: m = (m' * r^-1) mod n */
  gcry_mpi_mulm(pt, mb, r_inv, k->v[N]);
  rc = 0;
done:
  if (rbuf) { explicit_zero(rbuf, nbytes); free(rbuf); }
  gcry_mpi_release(r); gcry_mpi_release(r_inv); gcry_mpi_release(re); gcry_mpi_release(cb); gcry_mpi_release(mb);
  return rc;
}

/* RSA with constant-time PKCS#1 v1.5 unpadding, CRT + blinding */
int gnutls_privkey_decrypt_data(gnutls_privkey_t key, unsigned flags, const gnutls_datum_t *in, gnutls_datum_t *out) {
  struct key *k = &key->k; size_t len, n; uint8_t *b = 0, *out_buf = 0; gcry_mpi_t c = 0, pt = 0;
  uint32_t good, found, sep;
  (void)flags;
  if (k->algo != GNUTLS_PK_RSA) return GNUTLS_E_INVALID_REQUEST;
  len = (gcry_mpi_get_nbits(k->v[N]) + 7) / 8;
  if (len < 11 || in->size != len || !in->data || gcry_mpi_scan(&c, GCRYMPI_FMT_USG, in->data, len, 0)) return GNUTLS_E_DECRYPTION_FAILED;
  if (gcry_mpi_cmp(c, k->v[N]) >= 0) { gcry_mpi_release(c); return GNUTLS_E_DECRYPTION_FAILED; }
  pt = gcry_mpi_snew(0);
  b = calloc(1, len + 1);
  if (!pt || !b || rsa_decrypt_raw(k, c, len, pt)) {
    gcry_mpi_release(c); gcry_mpi_release(pt);
    if (b) { explicit_zero(b, len + 1); free(b); }
    return GNUTLS_E_DECRYPTION_FAILED;
  }
  gcry_mpi_release(c);
  n = (gcry_mpi_get_nbits(pt) + 7) / 8;
  if (n > len || (n && gcry_mpi_print(GCRYMPI_FMT_USG, b + len - n, n, 0, pt))) {
    gcry_mpi_release(pt); explicit_zero(b, len + 1); free(b);
    return GNUTLS_E_DECRYPTION_FAILED;
  }
  gcry_mpi_release(pt);
  /* Constant-time scan over all len bytes: 0x00 || 0x02 || PS (>=8 nonzero) || 0x00 || M */
  good = ct_eq_u8(b[0], 0x00) & ct_eq_u8(b[1], 0x02);
  found = 0; sep = 0;
  for (size_t i = 2; i < len; i++) {
    uint32_t is_zero = ct_is_zero_u32((uint32_t)b[i]);
    uint32_t first_zero = is_zero & ~found;
    sep = ct_select_u32(first_zero, (uint32_t)i, sep);
    found |= is_zero;
  }
  good &= found & ct_ge_u32(sep, 10u);
  if (!good) { explicit_zero(b, len + 1); free(b); return GNUTLS_E_DECRYPTION_FAILED; }
  n = len - (size_t)sep - 1;
  out_buf = malloc(n + 1);
  if (!out_buf) { explicit_zero(b, len + 1); free(b); return GNUTLS_E_MEMORY_ERROR; }
  if (n) memcpy(out_buf, b + sep + 1, n);
  out_buf[n] = 0;
  explicit_zero(b, len + 1); free(b);
  out->data = out_buf; out->size = (unsigned)n;
  return 0;
}

/* ---- PKCS#11: there are no tokens */
void gnutls_pkcs11_set_pin_function(gnutls_pin_callback_t fn, void *data) { (void)fn; (void)data; }
int gnutls_pkcs11_add_provider(const char *name, const char *params) { (void)name; (void)params; return GNUTLS_E_PKCS11_LOAD_ERROR; }
int gnutls_pkcs11_token_get_url(unsigned seq, gnutls_pkcs11_url_type_t detailed, char **url) { (void)seq; (void)detailed; *url = 0; return GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE; }
int gnutls_pkcs11_token_get_flags(const char *url, unsigned *flags) { (void)url; *flags = 0; return GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE; }
int gnutls_pkcs11_obj_list_import_url4(gnutls_pkcs11_obj_t **list, unsigned *n, const char *url, unsigned flags) { (void)url; (void)flags; *list = 0; *n = 0; return GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE; }
void gnutls_pkcs11_obj_deinit(gnutls_pkcs11_obj_t o) { (void)o; }
gnutls_pkcs11_obj_type_t gnutls_pkcs11_obj_get_type(gnutls_pkcs11_obj_t o) { (void)o; return GNUTLS_PKCS11_OBJ_UNKNOWN; }
int gnutls_pkcs11_obj_export_url(gnutls_pkcs11_obj_t o, gnutls_pkcs11_url_type_t detailed, char **url) { (void)o; (void)detailed; *url = 0; return GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE; }
void gnutls_privkey_set_pin_function(gnutls_privkey_t k, gnutls_pin_callback_t fn, void *data) { (void)k; (void)fn; (void)data; }
int gnutls_privkey_import_url(gnutls_privkey_t k, const char *url, unsigned flags) { (void)k; (void)url; (void)flags; return GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE; }
