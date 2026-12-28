/* cenv/tools/port/krb5.c: the ten Kerberos functions that Wireshark calls, on top of libgcrypt. The official app uses Kerberos.framework,
   and this behaves the same plus RFC 8009 AES-SHA2: it can decrypt des3-cbc-sha1, aes128-cts, aes256-cts, aes128-cts-hmac-sha256-128,
   aes256-cts-hmac-sha384-192 and rc4-hmac, and reads keytab files. */
#include <errno.h>
#include <gcrypt.h>
#include <krb5.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { DES3 = 16, AES128 = 17, AES256 = 18, AES128_SHA2 = 19, AES256_SHA2 = 20, RC4 = 23 };

static void explicit_zero(void *p, size_t n) {
  volatile unsigned char *vp = (volatile unsigned char *)p;
  while (n--) *vp++ = 0;
}

/* Constant-time byte equality: returns 1 if equal, 0 otherwise. */
static int ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
  uint8_t diff = 0;
  for (size_t i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
  return (int)(((uint32_t)diff - 1u) >> 31);
}

/* RFC 3961 n-fold: stretches in[0..n) to size bytes */
static void nfold(const uint8_t *in, unsigned n, uint8_t *out, unsigned size) {
  unsigned a = n, b = size, lcm, carry = 0;
  while (b) { unsigned t = a % b; a = b; b = t; }
  lcm = n * size / a;
  memset(out, 0, size);
  for (int i = (int)lcm - 1; i >= 0; i--) {
    /* bit offset of byte i in the input: every copy is turned right by 13 bits */
    unsigned bit = ((n << 3) - 1 + ((n << 3) + 13) * ((unsigned)i / n) + ((n - (unsigned)i % n) << 3)) % (n << 3);
    carry += (((unsigned)in[(n - 1 - (bit >> 3)) % n] << 8 | in[(n - (bit >> 3)) % n]) >> ((bit & 7) + 1)) & 0xff;
    carry += out[(unsigned)i % size]; out[(unsigned)i % size] = (uint8_t)carry; carry >>= 8;
  }
  for (int i = (int)size - 1; carry && i >= 0; i--) { carry += out[i]; out[i] = (uint8_t)carry; carry >>= 8; }
}

static int cbc(int et, const uint8_t *key, const uint8_t *iv, size_t ivlen, uint8_t *p, size_t n, int encrypt) {
  gcry_cipher_hd_t h; gcry_error_t e;
  int algo = et == DES3 ? GCRY_CIPHER_3DES : (et == AES128 || et == AES128_SHA2) ? GCRY_CIPHER_AES128 : GCRY_CIPHER_AES256;
  if (gcry_cipher_open(&h, algo, GCRY_CIPHER_MODE_CBC, et == DES3 ? 0 : GCRY_CIPHER_CBC_CTS)) return -1;
  e = gcry_cipher_setkey(h, key, gcry_cipher_get_algo_keylen(algo));
  if (!e || gcry_err_code(e) == GPG_ERR_WEAK_KEY) {
    e = (iv && ivlen) ? gcry_cipher_setiv(h, iv, ivlen) : 0;
    if (!e) e = encrypt ? gcry_cipher_encrypt(h, p, n, 0, 0) : gcry_cipher_decrypt(h, p, n, 0, 0);
  }
  gcry_cipher_close(h);
  return e ? -1 : 0;
}

/* DK(key, usage | kind) of RFC 3961 */
static int derive(int et, const uint8_t *key, uint32_t usage, uint8_t kind, uint8_t *out) {
  uint8_t c[5] = {(uint8_t)(usage >> 24), (uint8_t)(usage >> 16), (uint8_t)(usage >> 8), (uint8_t)usage, kind}, b[48];
  unsigned bs = et == DES3 ? 8 : 16, need = et == DES3 ? 21 : et == AES128 ? 16 : 32;
  int rc = 0;
  nfold(c, 5, b, bs);
  for (unsigned at = 0; at < need; at += bs) {
    if (at) memcpy(b + at, b + at - bs, bs);
    if (cbc(et, key, 0, 0, b + at, bs, 1)) { rc = -1; break; }
  }
  if (!rc) {
    if (et != DES3) memcpy(out, b, need);
    else {
      for (int k = 0; k < 3; k++) { /* 7 bytes make 8: the low bits go to the last one, then odd parity */
        uint8_t *o = out + 8 * k, last = 0;
        for (int i = 0; i < 7; i++) { o[i] = b[7 * k + i]; last |= (uint8_t)((o[i] & 1) << (i + 1)); }
        o[7] = last;
        for (int i = 0; i < 8; i++) { uint8_t v = o[i] & 0xfe, x = v; x ^= x >> 4; x ^= x >> 2; x ^= x >> 1; o[i] = v | (uint8_t)(~x & 1); }
      }
    }
  }
  explicit_zero(c, sizeof c);
  explicit_zero(b, sizeof b);
  return rc;
}

static int hmac2(int algo, const uint8_t *key, size_t klen, const void *a, size_t na, const void *b, size_t nb, uint8_t *out) {
  gcry_md_hd_t h;
  if (gcry_md_open(&h, algo, GCRY_MD_FLAG_HMAC)) return -1;
  if (gcry_md_setkey(h, key, klen)) { gcry_md_close(h); return -1; }
  if (na) gcry_md_write(h, a, na);
  if (nb) gcry_md_write(h, b, nb);
  memcpy(out, gcry_md_read(h, algo), gcry_md_get_algo_dlen(algo));
  gcry_md_close(h);
  return 0;
}

static int hmac(int algo, const uint8_t *key, size_t klen, const void *a, size_t na, uint8_t *out) {
  return hmac2(algo, key, klen, a, na, 0, 0, out);
}

/* RFC 8009 Section 3 KDF-HMAC-SHA2(key, usage_be4 || kind, outlen * 8) */
static int kdf_sha2(int et, const uint8_t *key, size_t klen, uint32_t usage, uint8_t kind, uint8_t *out, size_t outlen) {
  int md = et == AES128_SHA2 ? GCRY_MD_SHA256 : GCRY_MD_SHA384;
  uint32_t kbits = (uint32_t)(outlen * 8);
  uint8_t msg[14] = {
    0, 0, 0, 1,
    (uint8_t)(usage >> 24), (uint8_t)(usage >> 16), (uint8_t)(usage >> 8), (uint8_t)usage, kind,
    0,
    (uint8_t)(kbits >> 24), (uint8_t)(kbits >> 16), (uint8_t)(kbits >> 8), (uint8_t)kbits
  };
  uint8_t tmp[48];
  int rc;
  if (outlen > gcry_md_get_algo_dlen(md)) { explicit_zero(msg, sizeof msg); return -1; }
  rc = hmac(md, key, klen, msg, sizeof msg, tmp);
  if (!rc) memcpy(out, tmp, outlen);
  explicit_zero(msg, sizeof msg);
  explicit_zero(tmp, sizeof tmp);
  return rc;
}

krb5_error_code krb5_c_decrypt(krb5_context c, const krb5_keyblock *key, krb5_keyusage usage, const krb5_data *ivec, const krb5_enc_data *input, krb5_data *output) {
  int et = input->enctype; const uint8_t *in = (const uint8_t *)input->ciphertext.data, *k = (const uint8_t *)key->contents;
  size_t n = input->ciphertext.length, front, mac; unsigned want_klen;
  uint8_t *p, k1[32], sum[48], iv[16]; krb5_error_code err = 0;
  (void)c;
  if (et == DES3) { front = 8; mac = 20; want_klen = 24; }
  else if (et == AES128) { front = 16; mac = 12; want_klen = 16; }
  else if (et == AES256) { front = 16; mac = 12; want_klen = 32; }
  else if (et == AES128_SHA2) { front = 16; mac = 16; want_klen = 16; }
  else if (et == AES256_SHA2) { front = 16; mac = 24; want_klen = 32; }
  else if (et == RC4) { front = 8; mac = 16; want_klen = 16; }
  else return KRB5_PROG_ETYPE_NOSUPP;
  if (key->length != want_klen) return KRB5_BAD_KEYSIZE;
  if (n < front + mac || (et == DES3 && (n - mac) % 8)) return KRB5_BAD_MSIZE;
  memset(iv, 0, sizeof iv);
  if ((et == AES128_SHA2 || et == AES256_SHA2) && ivec && ivec->length) {
    if (ivec->length != 16 || !ivec->data) return KRB5_BAD_MSIZE;
    memcpy(iv, ivec->data, 16);
  }
  n -= mac;
  p = malloc(n); if (!p) { explicit_zero(iv, sizeof iv); return ENOMEM; }
  if (et == RC4) {
    uint32_t u = (uint32_t)usage; uint8_t t[4]; gcry_cipher_hd_t h; int bad;
    u = u == 3 ? 8 : u == 22 ? 13 : u == 23 ? 15 : u == 24 ? 0 : u; /* the numbers that RC4 uses instead */
    for (int i = 0; i < 4; i++) t[i] = (uint8_t)(u >> (8 * i));
    memcpy(p, in + 16, n);
    bad = hmac(GCRY_MD_MD5, k, 16, t, 4, k1) || hmac(GCRY_MD_MD5, k1, 16, in, 16, sum) || gcry_cipher_open(&h, GCRY_CIPHER_ARCFOUR, GCRY_CIPHER_MODE_STREAM, 0);
    if (!bad) { gcry_error_t e = gcry_cipher_setkey(h, sum, 16); bad = (e && gcry_err_code(e) != GPG_ERR_WEAK_KEY) || gcry_cipher_decrypt(h, p, n, 0, 0); gcry_cipher_close(h); }
    if (bad || hmac(GCRY_MD_MD5, k1, 16, p, n, sum) || !ct_eq(sum, in, 16)) err = KRB5KRB_AP_ERR_BAD_INTEGRITY;
    explicit_zero(t, sizeof t);
  } else if (et == AES128_SHA2 || et == AES256_SHA2) {
    int md = et == AES128_SHA2 ? GCRY_MD_SHA256 : GCRY_MD_SHA384;
    /* RFC 8009 Encrypt-then-MAC: verify HMAC(Ki, iv || C)[0..mac) before decrypting */
    if (kdf_sha2(et, k, key->length, (uint32_t)usage, 0x55, k1, mac) ||
        hmac2(md, k1, mac, iv, 16, in, n, sum) ||
        !ct_eq(sum, in + n, mac)) {
      err = KRB5KRB_AP_ERR_BAD_INTEGRITY;
    } else {
      memcpy(p, in, n);
      if (kdf_sha2(et, k, key->length, (uint32_t)usage, 0xaa, k1, key->length) ||
          cbc(et, k1, iv, 16, p, n, 0))
        err = KRB5KRB_AP_ERR_BAD_INTEGRITY;
    }
  } else {
    memcpy(p, in, n);
    if (derive(et, k, (uint32_t)usage, 0xaa, k1) || cbc(et, k1, 0, 0, p, n, 0) || derive(et, k, (uint32_t)usage, 0x55, k1) ||
        hmac(GCRY_MD_SHA1, k1, key->length, p, n, sum) || !ct_eq(sum, in + n, mac))
      err = KRB5KRB_AP_ERR_BAD_INTEGRITY;
  }
  /* The framework puts the result in new memory. Wireshark's buffer is as long as the input, so it is used; a longer result cannot be. */
  if (!err) {
    size_t ptlen = n - front;
    if (output->length < ptlen) err = KRB5_BAD_MSIZE;
    else { if (ptlen) memcpy(output->data, p + front, ptlen); output->length = (unsigned)ptlen; }
  }
  explicit_zero(p, n);
  explicit_zero(k1, sizeof k1);
  explicit_zero(sum, sizeof sum);
  explicit_zero(iv, sizeof iv);
  free(p);
  return err;
}

/* Keytab files */
struct _krb5_kt { char *path; };
struct cursor { FILE *f; int v1; };

krb5_error_code krb5_init_context(krb5_context *c) { static int one; *c = (krb5_context)&one; return 0; }

krb5_error_code krb5_kt_resolve(krb5_context c, const char *name, krb5_keytab *out) {
  static const char *const kinds[] = {"FILE:", "WRFILE:", "JFILE:"}; krb5_keytab t;
  (void)c;
  if (*name != '/' && strchr(name, ':')) {
    size_t i = 0;
    while (i < 3 && strncmp(name, kinds[i], strlen(kinds[i]))) i++;
    if (i == 3) return KRB5_KT_UNKNOWN_TYPE;
    name += strlen(kinds[i]);
  }
  t = malloc(sizeof *t); if (!t) return ENOMEM;
  t->path = strdup(name); if (!t->path) { free(t); return ENOMEM; }
  *out = t;
  return 0;
}
krb5_error_code krb5_kt_close(krb5_context c, krb5_keytab t) { (void)c; free(t->path); free(t); return 0; }

krb5_error_code krb5_kt_start_seq_get(krb5_context c, krb5_keytab t, krb5_kt_cursor *out) {
  struct cursor *k; int a, b; FILE *f = fopen(t->path, "rb");
  (void)c;
  if (!f) return errno;
  a = getc(f); b = getc(f);
  if (a != 5 || b < 1 || b > 2) { fclose(f); return a == EOF ? KRB5_KT_END : KRB5_KEYTAB_BADVNO; }
  k = malloc(sizeof *k); if (!k) { fclose(f); return ENOMEM; }
  k->f = f; k->v1 = b == 1;
  *out = (krb5_kt_cursor)k;
  return 0;
}
krb5_error_code krb5_kt_end_seq_get(krb5_context c, krb5_keytab t, krb5_kt_cursor *cur) { struct cursor *k = (struct cursor *)*cur; (void)c; (void)t; fclose(k->f); free(k); *cur = 0; return 0; }

struct rec { const uint8_t *p; size_t left; int v1, bad; };
static uint32_t num(struct rec *r, unsigned n) { /* version 1 files are in the byte order of the machine */
  uint32_t v = 0;
  if (r->left < n) { r->bad = 1; r->left = 0; return 0; }
  for (unsigned i = 0; i < n; i++) v |= (uint32_t)r->p[i] << 8 * (r->v1 ? i : n - 1 - i);
  r->p += n; r->left -= n;
  return v;
}
static void data(struct rec *r, char **out, unsigned *len) {
  unsigned n = num(r, 2);
  *out = 0; *len = 0;
  if (r->bad || r->left < n) { r->bad = 1; return; }
  *out = malloc((size_t)n + 1); if (!*out) { r->bad = 1; return; }
  memcpy(*out, r->p, n); (*out)[n] = 0; *len = n;
  r->p += n; r->left -= n;
}

krb5_error_code krb5_free_keytab_entry_contents(krb5_context c, krb5_keytab_entry *e) {
  (void)c;
  if (e->principal) { for (int i = 0; i < e->principal->length; i++) free(e->principal->data[i].data); free(e->principal->data); free(e->principal->realm.data); free(e->principal); }
  if (e->key.contents) { explicit_zero(e->key.contents, e->key.length); free(e->key.contents); }
  explicit_zero(e, sizeof *e);
  return 0;
}

krb5_error_code krb5_kt_next_entry(krb5_context c, krb5_keytab t, krb5_keytab_entry *e, krb5_kt_cursor *cur) {
  struct cursor *k = (struct cursor *)*cur; uint8_t b[4], *buf; int32_t len; struct rec r; unsigned n;
  (void)t;
  for (;;) { /* a negative length marks a hole */
    if (fread(b, 1, 4, k->f) != 4) return KRB5_KT_END;
    r.p = b; r.left = 4; r.v1 = k->v1; r.bad = 0;
    len = (int32_t)num(&r, 4);
    if (len >= 0) break;
    if (len == INT32_MIN || fseek(k->f, -len, SEEK_CUR)) return KRB5_KT_END;
  }
  if (len > 1 << 20 || !(buf = malloc((size_t)len + 1))) return KRB5_KT_END;
  if (fread(buf, 1, (size_t)len, k->f) != (size_t)len) { explicit_zero(buf, (size_t)len); free(buf); return KRB5_KT_END; }
  r.p = buf; r.left = (size_t)len;
  memset(e, 0, sizeof *e);
  n = num(&r, 2); if (k->v1 && n) n--;
  e->magic = KV5M_KEYTAB_ENTRY;
  e->principal = calloc(1, sizeof *e->principal);
  if (e->principal) e->principal->data = calloc(n + 1, sizeof *e->principal->data);
  if (!e->principal || !e->principal->data) r.bad = 1;
  else {
    e->principal->magic = KV5M_PRINCIPAL;
    data(&r, &e->principal->realm.data, &e->principal->realm.length);
    for (; !r.bad && (unsigned)e->principal->length < n; e->principal->length++) { krb5_data *d = &e->principal->data[e->principal->length]; data(&r, &d->data, &d->length); }
    e->principal->type = k->v1 ? 1 : (krb5_int32)num(&r, 4);
    e->timestamp = (krb5_timestamp)num(&r, 4);
    e->vno = (krb5_kvno)(int8_t)num(&r, 1);
    e->key.magic = KV5M_KEYBLOCK;
    e->key.enctype = (int16_t)num(&r, 2);
    data(&r, (char **)&e->key.contents, &e->key.length);
    if (!r.bad && r.left >= 4) { uint32_t v = num(&r, 4); if (v) e->vno = v; }
  }
  explicit_zero(buf, (size_t)len);
  free(buf);
  if (r.bad) { krb5_free_keytab_entry_contents(c, e); return KRB5_KT_END; }
  return 0;
}

/* service/host@REALM, with \ in front of the separators inside a part */
krb5_error_code krb5_unparse_name(krb5_context c, krb5_const_principal p, char **out) {
  static const char special[] = " \n\t\b\\/@", with[] = " ntb\\/@"; size_t n = 2; char *o;
  (void)c;
  for (int i = -1; i < p->length; i++) n += 2 * (size_t)(i < 0 ? p->realm.length : p->data[i].length) + 1;
  o = *out = malloc(n); if (!o) return ENOMEM;
  for (int i = 0; i <= p->length; i++) {
    const krb5_data *d = i < p->length ? &p->data[i] : &p->realm;
    if (i == p->length) *o++ = '@'; else if (i) *o++ = '/';
    for (unsigned j = 0; j < d->length; j++) {
      char ch = d->data[j]; const char *s = ch ? strchr(special, ch) : 0;
      if (!ch) { *o++ = '\\'; *o++ = '0'; } else if (s) { *o++ = '\\'; *o++ = with[s - special]; } else *o++ = ch;
    }
  }
  *o = 0;
  return 0;
}
void krb5_free_unparsed_name(krb5_context c, char *name) { (void)c; free(name); }
