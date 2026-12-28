/* test-gnutls.c: compares gnutls.c with the shipped libgnutls. Arguments: the path of libgnutls.30.dylib, then key files (PEM or PKCS#12)
   and/or --rsa-suite (to test generated 1024/2048/4096-bit RSA keys, CRT+blinding, CT PKCS#1 v1.5 unpadding, and fault fallback).
   cc -I<gnutls_errors.h> -I<headers> test-gnutls.c libgcrypt.20.dylib -Wl,-rpath,<Frameworks> */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "names.h" /* #define gnutls_x p_gnutls_x for the 39 names */
#include "gnutls.c"
#include "unnames.h"
static void *h; static uint32_t seed = 5; static uint32_t rnd(void) { seed = seed * 1103515245u + 12345u; return seed >> 8; }
#define R(n) ((__typeof(&p_##n))dlsym(h, #n))
#define X(n, t) ((t)dlsym(h, #n))
static long done, same_ok, bad, codes; static long hurt_diff, hurt_n; static int quiet;

static void diff(const char *w, const char *what, int a, int b) {
  if (quiet || !strncmp(what, "damaged", 7)) { hurt_diff++; return; }
  if (bad++ < 40) printf("%s: %s: shipped %d (%s), port %d (%s)\n", w, what, a, R(gnutls_strerror)(a), b, p_gnutls_strerror(b));
}

/* Raw textbook RSA encryption ct = em^e mod n into len-byte big-endian buffer. */
static int raw_rsa_enc(const struct key *k, const uint8_t *em, size_t len, uint8_t *ct_out) {
  gcry_mpi_t m = 0, c = gcry_mpi_new(0); size_t n;
  if (!c || gcry_mpi_scan(&m, GCRYMPI_FMT_USG, em, len, 0)) { gcry_mpi_release(c); return -1; }
  if (gcry_mpi_cmp(m, k->v[N]) >= 0) { gcry_mpi_release(m); gcry_mpi_release(c); return -1; }
  gcry_mpi_powm(c, m, k->v[E], k->v[N]);
  memset(ct_out, 0, len);
  n = (gcry_mpi_get_nbits(c) + 7) / 8;
  if (n > len || (n && gcry_mpi_print(GCRYMPI_FMT_USG, ct_out + len - n, n, 0, c))) { gcry_mpi_release(m); gcry_mpi_release(c); return -1; }
  gcry_mpi_release(m); gcry_mpi_release(c);
  return 0;
}

static void check_decrypt_pair(const char *w, const char *tag, gnutls_privkey_t pa, gnutls_privkey_t pb,
                               const uint8_t *ct_buf, size_t ct_len, int want_ok, const uint8_t *want_pt, size_t want_len) {
  gnutls_datum_t ct = {(unsigned char *)ct_buf, (unsigned)ct_len}, o1 = {0}, o2 = {0};
  int r1 = R(gnutls_privkey_decrypt_data)(pa, 0, &ct, &o1);
  int r2 = p_gnutls_privkey_decrypt_data(pb, 0, &ct, &o2);
  done++;
  if (want_ok) {
    if (r1 != 0 || r2 != 0 || o1.size != want_len || o2.size != want_len ||
        (want_len && (memcmp(o1.data, want_pt, want_len) || memcmp(o2.data, want_pt, want_len)))) {
      diff(w, tag, r1, r2);
    }
  } else {
    if (r1 == 0 || r2 == 0 || r2 != GNUTLS_E_DECRYPTION_FAILED) diff(w, tag, r1, r2);
  }
  if (o1.data) free(o1.data);
  if (o2.data) free(o2.data);
}

static void fill_nonzero(uint8_t *p, size_t n) {
  for (size_t i = 0; i < n; i++) { uint8_t v = (uint8_t)rnd(); p[i] = v ? v : 1; }
}

static void test_rsa_hardened(const char *w, gnutls_privkey_t pa, gnutls_privkey_t pb) {
  unsigned nbits = gcry_mpi_get_nbits(pb->k.v[N]);
  size_t len = (nbits + 7) / 8;
  uint8_t *em = malloc(len + 2), *ct = malloc(len + 2), *pt = malloc(len + 2);
  if (!em || !ct || !pt) { free(em); free(ct); free(pt); bad++; return; }

  /* 1. Valid: zero-length payload */
  em[0] = 0x00; em[1] = 0x02; fill_nonzero(em + 2, len - 3); em[len - 1] = 0x00;
  if (raw_rsa_enc(&pb->k, em, len, ct)) diff(w, "raw_rsa_enc-empty", 0, -1);
  else check_decrypt_pair(w, "valid-empty", pa, pb, ct, len, 1, pt, 0);

  /* 2. Valid: 1-byte 0x00 payload */
  em[0] = 0x00; em[1] = 0x02; fill_nonzero(em + 2, len - 4); em[len - 2] = 0x00; em[len - 1] = 0x00; pt[0] = 0x00;
  if (raw_rsa_enc(&pb->k, em, len, ct)) diff(w, "raw_rsa_enc-1zero", 0, -1);
  else check_decrypt_pair(w, "valid-1zero", pa, pb, ct, len, 1, pt, 1);

  /* 3. Valid: payload with embedded 0x00 bytes (including leading & trailing zeros) */
  if (len >= 19) {
    static const uint8_t zmsg[8] = {0x00, 0x41, 0x00, 0x00, 0x42, 0x00, 0xff, 0x00};
    em[0] = 0x00; em[1] = 0x02; fill_nonzero(em + 2, len - 11); em[len - 9] = 0x00; memcpy(em + len - 8, zmsg, 8);
    if (raw_rsa_enc(&pb->k, em, len, ct)) diff(w, "raw_rsa_enc-zeros", 0, -1);
    else check_decrypt_pair(w, "valid-embedded-zeros", pa, pb, ct, len, 1, zmsg, 8);
  }

  /* 4. Valid: max-length k - 11 plaintext (containing 0x00 bytes!) */
  {
    size_t max_pt = len - 11;
    em[0] = 0x00; em[1] = 0x02; fill_nonzero(em + 2, 8); em[10] = 0x00;
    for (size_t i = 0; i < max_pt; i++) pt[i] = (i % 5 == 0) ? 0x00 : (uint8_t)rnd();
    memcpy(em + 11, pt, max_pt);
    if (raw_rsa_enc(&pb->k, em, len, ct)) diff(w, "raw_rsa_enc-maxlen", 0, -1);
    else check_decrypt_pair(w, "valid-maxlen", pa, pb, ct, len, 1, pt, max_pt);
  }

  /* 5. Malformed: bad buf[0] (0x01, 0x02, 0x7f) */
  {
    uint8_t bad0s[] = {0x01, 0x02, 0x7f};
    for (int i = 0; i < 3; i++) {
      em[0] = bad0s[i]; em[1] = 0x02; fill_nonzero(em + 2, 16); em[18] = 0x00; memset(em + 19, 0x42, len - 19);
      if (raw_rsa_enc(&pb->k, em, len, ct)) {
        if ((nbits & 7) == 0) diff(w, "raw_rsa_enc-b0", 0, -1);
      } else check_decrypt_pair(w, "malformed-b0", pa, pb, ct, len, 0, 0, 0);
    }
  }

  /* 6. Malformed: bad buf[1] (0x00, 0x01, 0x03, 0xff) */
  {
    uint8_t bad1s[] = {0x00, 0x01, 0x03, 0xff};
    for (int i = 0; i < 4; i++) {
      em[0] = 0x00; em[1] = bad1s[i]; fill_nonzero(em + 2, 16); em[18] = 0x00; memset(em + 19, 0x55, len - 19);
      if (raw_rsa_enc(&pb->k, em, len, ct)) diff(w, "raw_rsa_enc-b1", 0, -1);
      else check_decrypt_pair(w, "malformed-b1", pa, pb, ct, len, 0, 0, 0);
    }
  }

  /* 7. Malformed: < 8 padding bytes (0x00 separator at every index 2..9) */
  for (size_t zpos = 2; zpos < 10; zpos++) {
    em[0] = 0x00; em[1] = 0x02; fill_nonzero(em + 2, len - 2);
    em[zpos] = 0x00;
    if (len > 15) em[15] = 0x00; /* ensure later 0x00 doesn't fool unpadding */
    if (raw_rsa_enc(&pb->k, em, len, ct)) diff(w, "raw_rsa_enc-ps", 0, -1);
    else check_decrypt_pair(w, "malformed-short-ps", pa, pb, ct, len, 0, 0, 0);
  }

  /* 8. Malformed: missing 0x00 separator completely */
  em[0] = 0x00; em[1] = 0x02; fill_nonzero(em + 2, len - 2);
  if (raw_rsa_enc(&pb->k, em, len, ct)) diff(w, "raw_rsa_enc-nosep", 0, -1);
  else check_decrypt_pair(w, "malformed-no-sep", pa, pb, ct, len, 0, 0, 0);

  /* 9. Malformed: all-zero ciphertext, ct == N, ct >= N, wrong ciphertext lengths */
  memset(ct, 0, len);
  check_decrypt_pair(w, "malformed-zero-ct", pa, pb, ct, len, 0, 0, 0);
  if (!gcry_mpi_print(GCRYMPI_FMT_USG, ct, len, 0, pb->k.v[N]))
    check_decrypt_pair(w, "malformed-eq-n", pa, pb, ct, len, 0, 0, 0);
  memset(ct, 0xff, len + 1);
  check_decrypt_pair(w, "malformed-ge-n", pa, pb, ct, len, 0, 0, 0);
  check_decrypt_pair(w, "malformed-short-ct", pa, pb, ct, len - 1, 0, 0, 0);
  check_decrypt_pair(w, "malformed-long-ct", pa, pb, ct, len + 1, 0, 0, 0);
  check_decrypt_pair(w, "malformed-empty-ct", pa, pb, ct, 0, 0, 0, 0);

  /* 10. Verify CRT (including swapped p/q so both p<q and p>q are covered), fault-injection fallback, and non-CRT blinded fallback */
  {
    uint8_t msg[32]; for (size_t i = 0; i < sizeof msg; i++) msg[i] = (uint8_t)(i * 7 + 3);
    em[0] = 0x00; em[1] = 0x02; fill_nonzero(em + 2, len - 3 - sizeof msg); em[len - 1 - sizeof msg] = 0x00;
    memcpy(em + len - sizeof msg, msg, sizeof msg);
    if (raw_rsa_enc(&pb->k, em, len, ct)) diff(w, "raw_rsa_enc-crt", 0, -1);
    else {
      gnutls_datum_t ctd = {ct, (unsigned)len}, o = {0};
      struct gnutls_privkey_st pf = {{0, {0}}};
      /* 10a: Swap P and Q + recompute fixup -> guarantees CRT works for both p < q and p > q */
      copy(&pf.k, &pb->k);
      { gcry_mpi_t sw = pf.k.v[P]; pf.k.v[P] = pf.k.v[Q]; pf.k.v[Q] = sw; }
      if (fixup(&pf.k)) diff(w, "crt-swapped-fixup", 0, -1);
      else {
        int rc = p_gnutls_privkey_decrypt_data(&pf, 0, &ctd, &o);
        done++;
        if (rc || o.size != sizeof msg || memcmp(o.data, msg, sizeof msg)) diff(w, "crt-swapped-pq", 0, rc);
        free(o.data); o.data = 0;
      }
      clear(&pf.k);
      /* 10b: Corrupt DP to simulate a CRT fault -> fault check must trigger fallback to blinded c'^d mod n */
      copy(&pf.k, &pb->k);
      gcry_mpi_add_ui(pf.k.v[DP], pf.k.v[DP], 1);
      {
        int rc = p_gnutls_privkey_decrypt_data(&pf, 0, &ctd, &o);
        done++;
        if (rc || o.size != sizeof msg || memcmp(o.data, msg, sizeof msg)) diff(w, "crt-fault-fallback", 0, rc);
        free(o.data); o.data = 0;
      }
      clear(&pf.k);
      /* 10c: Missing CRT parameters (DP=DQ=NULL) -> blinded c'^d mod n path */
      copy(&pf.k, &pb->k);
      gcry_mpi_release(pf.k.v[DP]); pf.k.v[DP] = 0;
      gcry_mpi_release(pf.k.v[DQ]); pf.k.v[DQ] = 0;
      {
        int rc = p_gnutls_privkey_decrypt_data(&pf, 0, &ctd, &o);
        done++;
        if (rc || o.size != sizeof msg || memcmp(o.data, msg, sizeof msg)) diff(w, "non-crt-blinded", 0, rc);
        free(o.data); o.data = 0;
      }
      clear(&pf.k);
    }
  }

  free(em); free(ct); free(pt);
}

static void cmp_keys(const char *w, void *a, gnutls_x509_privkey_t b) {
  gnutls_datum_t x[8] = {{0}}, y[8] = {{0}}; unsigned char i1[64], i2[64]; same_ok++;
  int r1 = R(gnutls_x509_privkey_get_pk_algorithm)(a), r2 = p_gnutls_x509_privkey_get_pk_algorithm(b);
  if (r1 != r2) { diff(w, "algorithm", r1, r2); return; }
  if (r1 != GNUTLS_PK_RSA) return;
  r1 = R(gnutls_x509_privkey_export_rsa_raw)(a, x, x + 1, x + 2, x + 3, x + 4, x + 5);
  r2 = p_gnutls_x509_privkey_export_rsa_raw(b, y, y + 1, y + 2, y + 3, y + 4, y + 5);
  if (r1 || r2) diff(w, "export", r1, r2);
  for (int i = 0; i < 6; i++) {
    if (x[i].size != y[i].size || memcmp(x[i].data, y[i].data, x[i].size)) { printf("%s: value %d differs (%u %u)\n", w, i, x[i].size, y[i].size); bad++; }
    free(x[i].data); free(y[i].data); x[i].data = y[i].data = 0;
  }
  for (int f = 0; f < 4; f++) {
    unsigned fl[] = {0, GNUTLS_KEYID_USE_SHA1, GNUTLS_KEYID_USE_SHA256, GNUTLS_KEYID_USE_SHA512};
    size_t s1 = f ? 64 : 20, s2 = s1;
    r1 = R(gnutls_x509_privkey_get_key_id)(a, fl[f], i1, &s1);
    r2 = p_gnutls_x509_privkey_get_key_id(b, fl[f], i2, &s2);
    if (r1 != r2 || s1 != s2 || memcmp(i1, i2, s1)) diff(w, "key id", r1, r2);
  }
  if (quiet) return;
  gnutls_privkey_t pa, pb; R(gnutls_privkey_init)(&pa); p_gnutls_privkey_init(&pb);
  R(gnutls_privkey_import_x509)(pa, a, GNUTLS_PRIVKEY_IMPORT_COPY);
  p_gnutls_privkey_import_x509(pb, b, GNUTLS_PRIVKEY_IMPORT_COPY);
  r1 = R(gnutls_privkey_export_rsa_raw)(pa, x, x + 1, x + 2, x + 3, x + 4, x + 5, x + 6, x + 7);
  r2 = p_gnutls_privkey_export_rsa_raw(pb, y, y + 1, y + 2, y + 3, y + 4, y + 5, y + 6, y + 7);
  if (r1 || r2) diff(w, "export 2", r1, r2);
  for (int i = 0; i < 8; i++) {
    if (x[i].size != y[i].size || memcmp(x[i].data, y[i].data, x[i].size)) { printf("%s: abstract value %d differs\n", w, i); bad++; }
    free(x[i].data); free(y[i].data); x[i].data = y[i].data = 0;
  }
  gnutls_pubkey_t pu, pv, pc; R(gnutls_pubkey_init)(&pu); R(gnutls_pubkey_import_privkey)(pu, pa, 0, 0);
  gnutls_datum_t spki = {0};
  X(gnutls_pubkey_export2, int (*)(gnutls_pubkey_t, int, gnutls_datum_t *))(pu, GNUTLS_X509_FMT_DER, &spki);
  p_gnutls_pubkey_init(&pv); r2 = p_gnutls_pubkey_import(pv, &spki, GNUTLS_X509_FMT_DER);
  size_t s1 = 20, s2 = 20; r1 = R(gnutls_pubkey_get_key_id)(pu, 0, i1, &s1);
  if (r2 || (r2 = p_gnutls_pubkey_get_key_id(pv, 0, i2, &s2)) || r1 || memcmp(i1, i2, 20) || p_gnutls_pubkey_get_pk_algorithm(pv, 0) != GNUTLS_PK_RSA)
    diff(w, "public key", r1, r2);
  for (int i = 0; i < 400; i++) {
    gnutls_datum_t m = spki; m.data = malloc(m.size); memcpy(m.data, spki.data, m.size);
    m.data[rnd() % (i % 2 ? 40 : m.size)] ^= 1 << rnd() % 8;
    if (i % 7 == 0) m.size = rnd() % m.size;
    R(gnutls_pubkey_init)(&pc);
    r1 = R(gnutls_pubkey_import)(pc, &m, GNUTLS_X509_FMT_DER);
    r2 = p_gnutls_pubkey_import(pv, &m, GNUTLS_X509_FMT_DER);
    done++;
    if (!r1 != !r2) diff(w, "damaged public key", r1, r2);
    else if (!r1) {
      int a1 = R(gnutls_pubkey_get_pk_algorithm)(pc, 0), a2 = p_gnutls_pubkey_get_pk_algorithm(pv, 0);
      if (a1 != a2) diff(w, "damaged public key algorithm", a1, a2);
      else if (a1 == GNUTLS_PK_RSA) {
        s1 = s2 = 20;
        R(gnutls_pubkey_get_key_id)(pc, 0, i1, &s1); p_gnutls_pubkey_get_key_id(pv, 0, i2, &s2);
        if (memcmp(i1, i2, 20)) diff(w, "damaged public key id", 0, 0);
      }
    }
    R(gnutls_pubkey_deinit)(pc); free(m.data);
  }
  free(spki.data);
  for (int i = 0; i < 40; i++) {
    unsigned char msg[48]; for (int j = 0; j < 48; j++) msg[j] = rnd();
    gnutls_datum_t in = {msg, rnd() % 49}, ct = {0}, o1 = {0}, o2 = {0};
    if (R(gnutls_pubkey_get_pk_algorithm)(pu, 0) != GNUTLS_PK_RSA ||
        X(gnutls_pubkey_encrypt_data, int (*)(gnutls_pubkey_t, unsigned, const gnutls_datum_t *, gnutls_datum_t *))(pu, 0, &in, &ct))
      continue;
    if (i % 4 == 0) ct.data[rnd() % ct.size] ^= 1;
    if (i % 9 == 0) ct.size--;
    r1 = R(gnutls_privkey_decrypt_data)(pa, 0, &ct, &o1);
    r2 = p_gnutls_privkey_decrypt_data(pb, 0, &ct, &o2);
    done++;
    if (r1 != r2 || (!r1 && (o1.size != o2.size || memcmp(o1.data, o2.data, o1.size) || (i % 4 && memcmp(o2.data, msg, o2.size)))))
      diff(w, "decrypt", r1, r2);
    free(ct.data); free(o1.data); free(o2.data);
  }
  test_rsa_hardened(w, pa, pb);
  R(gnutls_privkey_deinit)(pa); p_gnutls_privkey_deinit(pb); R(gnutls_pubkey_deinit)(pu); p_gnutls_pubkey_deinit(pv);
}

static void run_rsa_size_suite(void) {
  static const unsigned sizes[] = {1024, 2048, 4096};
  int (*kgen)(gnutls_x509_privkey_t, gnutls_pk_algorithm_t, unsigned, unsigned) =
      X(gnutls_x509_privkey_generate, int (*)(gnutls_x509_privkey_t, gnutls_pk_algorithm_t, unsigned, unsigned));
  int (*kexp)(gnutls_x509_privkey_t, gnutls_x509_crt_fmt_t, void *, size_t *) =
      X(gnutls_x509_privkey_export, int (*)(gnutls_x509_privkey_t, gnutls_x509_crt_fmt_t, void *, size_t *));
  /* Verify explicit_zero actually zeroes memory */
  {
    unsigned char sec[64]; memset(sec, 0xa5, sizeof sec);
    explicit_zero(sec, sizeof sec);
    for (size_t i = 0; i < sizeof sec; i++) if (sec[i] != 0) { printf("explicit_zero failed at %zu\n", i); bad++; break; }
    done++;
  }
  for (size_t i = 0; i < sizeof sizes / sizeof *sizes; i++) {
    char label[32]; snprintf(label, sizeof label, "gen-rsa-%u", sizes[i]);
    gnutls_x509_privkey_t a = 0, b = 0;
    unsigned char der[8192]; size_t dlen = sizeof der;
    R(gnutls_x509_privkey_init)(&a); p_gnutls_x509_privkey_init(&b);
    int r1 = kgen(a, GNUTLS_PK_RSA, sizes[i], 0);
    if (r1) { printf("%s: generate failed %d\n", label, r1); bad++; R(gnutls_x509_privkey_deinit)(a); p_gnutls_x509_privkey_deinit(b); continue; }
    r1 = kexp(a, GNUTLS_X509_FMT_DER, der, &dlen);
    if (r1) { printf("%s: export DER failed %d\n", label, r1); bad++; R(gnutls_x509_privkey_deinit)(a); p_gnutls_x509_privkey_deinit(b); continue; }
    gnutls_datum_t d = {der, (unsigned)dlen};
    int r2 = p_gnutls_x509_privkey_import(b, &d, GNUTLS_X509_FMT_DER);
    done++;
    if (r2) diff(label, "import generated DER", 0, r2);
    else cmp_keys(label, a, b);
    R(gnutls_x509_privkey_deinit)(a); p_gnutls_x509_privkey_deinit(b);
  }
}

static void pem(const char *w, gnutls_datum_t *d) {
  gnutls_x509_privkey_t a, b; R(gnutls_x509_privkey_init)(&a); p_gnutls_x509_privkey_init(&b);
  int r1 = R(gnutls_x509_privkey_import)(a, d, GNUTLS_X509_FMT_PEM), r2 = p_gnutls_x509_privkey_import(b, d, GNUTLS_X509_FMT_PEM);
  done++;
  if (!r1 != !r2) diff(w, "import", r1, r2);
  else if (r1 != r2) { codes++; if (!quiet) diff(w, "import code", r1, r2); }
  else if (!r1) cmp_keys(w, a, b);
  R(gnutls_x509_privkey_deinit)(a); p_gnutls_x509_privkey_deinit(b);
}

static void p12(const char *w, gnutls_datum_t *d, const char *pw) {
  gnutls_pkcs12_t a, b; gnutls_x509_privkey_t ka = 0, kb = 0;
  for (int f = 0; f < 2; f++) {
    R(gnutls_pkcs12_init)(&a); p_gnutls_pkcs12_init(&b);
    int fm = f ? GNUTLS_X509_FMT_PEM : GNUTLS_X509_FMT_DER;
    int r1 = R(gnutls_pkcs12_import)(a, d, fm, 0), r2 = p_gnutls_pkcs12_import(b, d, fm, 0);
    done++; int go = 1;
    if (!r1 != !r2) {
      if (!quiet) diff(w, "pkcs12 import", r1, r2);
      go = !r1 && !r2;
      if (quiet) {
        if (!r1) { int q = R(gnutls_pkcs12_simple_parse)(a, pw, &ka, 0, 0, 0, 0, 0, 0); if (ka) diff(w, "damaged pkcs12: only shipped reads it", q, r2); if (ka) R(gnutls_x509_privkey_deinit)(ka); }
        else { int q = p_gnutls_pkcs12_simple_parse(b, pw, &kb, 0, 0, 0, 0, 0, 0); if (kb) diff(w, "damaged pkcs12: only port reads it", r1, q); if (kb) p_gnutls_x509_privkey_deinit(kb); }
      }
    } else if (r1 != r2) { codes++; if (!quiet && !f) diff(w, "pkcs12 import code", r1, r2); }
    if (go && !r1 && !r2) {
      r1 = R(gnutls_pkcs12_simple_parse)(a, pw, &ka, 0, 0, 0, 0, 0, 0);
      r2 = p_gnutls_pkcs12_simple_parse(b, pw, &kb, 0, 0, 0, 0, 0, 0);
      if (!ka != !kb) diff(w, "pkcs12 parse", r1, r2);
      else if (r1 != r2) { codes++; if (!quiet) diff(w, "pkcs12 parse code", r1, r2); }
      if (ka && kb) cmp_keys(w, ka, kb);
      if (ka) R(gnutls_x509_privkey_deinit)(ka);
      if (kb) p_gnutls_x509_privkey_deinit(kb);
      ka = kb = 0;
    }
    R(gnutls_pkcs12_deinit)(a); p_gnutls_pkcs12_deinit(b);
  }
}

static void hurt(const char *w, gnutls_datum_t *d, const char *pw, int n) {
  quiet = 1;
  for (int i = 0; i < n; i++) {
    hurt_n++;
    gnutls_datum_t m = {malloc(d->size), d->size}; memcpy(m.data, d->data, d->size);
    if (pw) m.data[rnd() % (i % 2 && m.size > 90 ? 90 : m.size)] ^= 1 << rnd() % 8;
    else { size_t at = rnd() % m.size; m.data[at] = i % 5 == 0 ? rnd() : "AQgw/09+\n= -"[rnd() % 12]; }
    if (i % 11 == 0) m.size = rnd() % m.size;
    if (pw) p12(w, &m, pw); else pem(w, &m);
    free(m.data);
  }
  quiet = 0;
}

int main(int ac, char **av) {
  setbuf(stdout, 0);
  h = dlopen(av[1], RTLD_NOW | RTLD_LOCAL); if (!h) { puts(dlerror()); return 1; }
  gcry_check_version(0); gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0); R(gnutls_global_init)();
  for (int e = -500; e < 100; e++) if (strcmp(R(gnutls_strerror)(e), p_gnutls_strerror(e))) { printf("text of %d: %s | %s\n", e, R(gnutls_strerror)(e), p_gnutls_strerror(e)); bad++; }
  static const char *vs[] = {0, "3.8.14", "3.8.15", "3.9", "2.0", "4", "3.8.5"};
  for (int i = 0; i < 7; i++) {
    const char *a = R(gnutls_check_version)(vs[i]), *b = p_gnutls_check_version(vs[i]);
    if (!a != !b || (a && strcmp(a, b))) { printf("version %s: %s %s\n", vs[i] ? vs[i] : "-", a ? a : "-", b ? b : "-"); bad++; }
  }
  if (ac == 2) run_rsa_size_suite();
  for (int i = 2; i < ac; i++) {
    if (!strcmp(av[i], "--rsa-suite")) { run_rsa_size_suite(); continue; }
    FILE *f = fopen(av[i], "rb"); static unsigned char buf[100000];
    gnutls_datum_t d = {buf, (unsigned)fread(buf, 1, sizeof buf, f)}; fclose(f);
    const char *sl = strrchr(av[i], '/'), *w = sl ? sl + 1 : av[i];
    if (strstr(w, ".p12")) {
      static const char *pws[] = {"WebAS", "", "secret", "Zoë€", "wrong"};
      for (int j = 0; j < 5; j++) p12(w, &d, pws[j]);
      hurt(w, &d, strstr(w, "key.p12") ? "WebAS" : strstr(w, "empty") ? "" : strstr(w, "utf") ? "Zoë€" : "secret", 1500);
    } else { pem(w, &d); hurt(w, &d, 0, 1500); }
  }
  printf("%ld comparisons, %ld keys read by both, %ld differ; %ld damaged files, of which one of the two reads %ld; %ld times both refuse with another reason\n", done, same_ok, bad, hurt_n, hurt_diff, codes);
  return bad != 0;
}
