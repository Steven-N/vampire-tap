/* test-krb5.c: compares krb5.c with the Kerberos.framework of macOS and verifies RFC 8009 Appendix A + multi-length AES-SHA2 vectors.
   Arguments: a scratch file, then keytab files.
   cc -I<headers of gcrypt and krb5> test-krb5.c <the app's libgcrypt.20.dylib> -framework Kerberos */
#define krb5_c_decrypt p_c_decrypt
#define krb5_init_context p_init_context
#define krb5_kt_resolve p_kt_resolve
#define krb5_kt_close p_kt_close
#define krb5_kt_start_seq_get p_kt_start
#define krb5_kt_end_seq_get p_kt_end
#define krb5_kt_next_entry p_kt_next
#define krb5_free_keytab_entry_contents p_free_entry
#define krb5_unparse_name p_unparse
#define krb5_free_unparsed_name p_free_name
#include "krb5.c"
#define S(n, sym) __typeof(n) s_##n __asm("_" sym)
extern S(p_c_decrypt, "krb5_c_decrypt"); extern S(p_init_context, "krb5_init_context"); extern S(p_kt_resolve, "krb5_kt_resolve"); extern S(p_kt_close, "krb5_kt_close"); extern S(p_kt_start, "krb5_kt_start_seq_get");
extern S(p_kt_end, "krb5_kt_end_seq_get"); extern S(p_kt_next, "krb5_kt_next_entry"); extern S(p_free_entry, "krb5_free_keytab_entry_contents"); extern S(p_unparse, "krb5_unparse_name"); extern S(p_free_name, "krb5_free_unparsed_name");
static uint32_t seed = 3; static uint32_t rnd(void) { seed = seed * 1103515245u + 12345u; return seed >> 8; }
static krb5_context sc, pc; static long bad, n, good;

static void both(krb5_keyblock *k, int usage, uint8_t *ct, unsigned len) {
  char o1[400], o2[400]; krb5_enc_data e = {0}; krb5_data a = {0}, b = {0};
  e.enctype = k->enctype; e.ciphertext.length = len; e.ciphertext.data = (char *)ct;
  a.length = b.length = len; a.data = o1; b.data = o2;
  int r1 = s_p_c_decrypt(sc, k, usage, 0, &e, &a), r2 = p_c_decrypt(pc, k, usage, 0, &e, &b);
  n++; if (!r1) good++;
  if (r1 != r2 || (!r1 && (a.length != b.length || memcmp(a.data, b.data, a.length))))
    if (bad++ < 30) printf("et %d usage %d len %u: mac %d %u, port %d %u\n", k->enctype, usage, len, r1, a.length, r2, b.length);
  if (a.data != o1) free(a.data);
}

/* Independent RFC 8009 encryptor using raw AES-ECB (CBC-CS3 per NIST SP 800-38A Addendum) + HMAC-SHA2. */
static int ref_aes_ecb_enc(int algo, const uint8_t *key, size_t klen, uint8_t blk[16]) {
  gcry_cipher_hd_t h;
  if (gcry_cipher_open(&h, algo, GCRY_CIPHER_MODE_ECB, 0)) return -1;
  if (gcry_cipher_setkey(h, key, klen) || gcry_cipher_encrypt(h, blk, 16, 0, 0)) { gcry_cipher_close(h); return -1; }
  gcry_cipher_close(h);
  return 0;
}

static int ref_rfc8009_encrypt(int et, const uint8_t *base_key, uint32_t usage, const uint8_t iv[16],
                               const uint8_t conf[16], const uint8_t *pt, size_t ptlen,
                               uint8_t *ct_out, size_t *ct_len_out) {
  int calgo = et == 19 ? GCRY_CIPHER_AES128 : GCRY_CIPHER_AES256;
  int md = et == 19 ? GCRY_MD_SHA256 : GCRY_MD_SHA384;
  size_t klen = et == 19 ? 16 : 32, mlen = et == 19 ? 16 : 24;
  uint8_t ke[32], ki[24], in[512], prev[16], blk[16], c_pen[16], c_last[16], tag[48];
  size_t tot = 16 + ptlen;
  if (tot > sizeof in) return -1;
  /* SP 800-108 counter-mode KDF */
  {
    uint8_t m_ke[14] = {0, 0, 0, 1, (uint8_t)(usage >> 24), (uint8_t)(usage >> 16), (uint8_t)(usage >> 8), (uint8_t)usage, 0xaa, 0,
                        0, 0, (uint8_t)((klen * 8) >> 8), (uint8_t)(klen * 8)};
    uint8_t m_ki[14] = {0, 0, 0, 1, (uint8_t)(usage >> 24), (uint8_t)(usage >> 16), (uint8_t)(usage >> 8), (uint8_t)usage, 0x55, 0,
                        0, 0, (uint8_t)((mlen * 8) >> 8), (uint8_t)(mlen * 8)};
    gcry_md_hd_t h;
    if (gcry_md_open(&h, md, GCRY_MD_FLAG_HMAC) || gcry_md_setkey(h, base_key, klen)) { if (h) gcry_md_close(h); return -1; }
    gcry_md_write(h, m_ke, 14); memcpy(ke, gcry_md_read(h, md), klen);
    gcry_md_reset(h);
    gcry_md_write(h, m_ki, 14); memcpy(ki, gcry_md_read(h, md), mlen);
    gcry_md_close(h);
  }
  memcpy(in, conf, 16);
  if (ptlen) memcpy(in + 16, pt, ptlen);
  memcpy(prev, iv, 16);
  if (tot == 16) {
    for (int i = 0; i < 16; i++) blk[i] = in[i] ^ prev[i];
    if (ref_aes_ecb_enc(calgo, ke, klen, blk)) return -1;
    memcpy(ct_out, blk, 16);
  } else {
    size_t rem = tot % 16;
    size_t tail = rem ? rem : 16;
    size_t prefix = tot - 16 - tail; /* full CBC blocks before final 2 blocks */
    for (size_t off = 0; off < prefix; off += 16) {
      for (int i = 0; i < 16; i++) blk[i] = in[off + i] ^ prev[i];
      if (ref_aes_ecb_enc(calgo, ke, klen, blk)) return -1;
      memcpy(ct_out + off, blk, 16);
      memcpy(prev, blk, 16);
    }
    /* Penultimate block P_{n-1} */
    for (int i = 0; i < 16; i++) blk[i] = in[prefix + i] ^ prev[i];
    if (ref_aes_ecb_enc(calgo, ke, klen, blk)) return -1;
    memcpy(c_pen, blk, 16);
    /* Final block P_n (zero-padded to 16 bytes) */
    memset(blk, 0, 16);
    memcpy(blk, in + prefix + 16, tail);
    for (int i = 0; i < 16; i++) blk[i] ^= c_pen[i];
    if (ref_aes_ecb_enc(calgo, ke, klen, blk)) return -1;
    memcpy(c_last, blk, 16);
    /* CS3: unconditionally swap final two blocks and truncate second to tail bytes */
    memcpy(ct_out + prefix, c_last, 16);
    memcpy(ct_out + prefix + 16, c_pen, tail);
  }
  /* Encrypt-then-MAC: HMAC(Ki, iv || C)[0..mlen) */
  {
    gcry_md_hd_t h;
    if (gcry_md_open(&h, md, GCRY_MD_FLAG_HMAC) || gcry_md_setkey(h, ki, mlen)) { if (h) gcry_md_close(h); return -1; }
    gcry_md_write(h, iv, 16);
    gcry_md_write(h, ct_out, tot);
    memcpy(tag, gcry_md_read(h, md), mlen);
    gcry_md_close(h);
  }
  memcpy(ct_out + tot, tag, mlen);
  *ct_len_out = tot + mlen;
  return 0;
}

static size_t from_hex(const char *s, uint8_t *out) {
  size_t k = 0; int hi = -1;
  for (; *s; s++) {
    int v = *s >= '0' && *s <= '9' ? *s - '0' : *s >= 'a' && *s <= 'f' ? *s - 'a' + 10 : *s >= 'A' && *s <= 'F' ? *s - 'A' + 10 : -1;
    if (v < 0) continue;
    if (hi < 0) hi = v; else { out[k++] = (uint8_t)((hi << 4) | v); hi = -1; }
  }
  return k;
}

static void check_rfc8009_vectors(void) {
  static const struct {
    const char *name; int et; uint32_t usage;
    const char *key_hex, *ke_hex, *ki_hex, *conf_hex, *pt_hex, *ct_hex;
  } vecs[] = {
    {"rfc8009-et19-empty", 19, 2,
     "3705D96080C17728A0E800EAB6E0D23C",
     "9B197DD1E8C5609D6E67C3E37C62C72E",
     "9FDA0E56AB2D85E1569A688696C26A6C",
     "7E5895EAF2672435BAD817F545A37148",
     "",
     "EF85FB890BB8472F4DAB20394DCA781DAD877EDA39D50C870C0D5A0A8E48C718"},
    {"rfc8009-et19-6B", 19, 2,
     "3705D96080C17728A0E800EAB6E0D23C",
     "9B197DD1E8C5609D6E67C3E37C62C72E",
     "9FDA0E56AB2D85E1569A688696C26A6C",
     "7BCA285E2FD4130FB55B1A5C83BC5B24",
     "000102030405",
     "84D7F30754ED987BAB0BF3506BEB09CFB55402CEF7E6877CE99E247E52D16ED4421DFDF8976C"},
    {"rfc8009-et19-16B", 19, 2,
     "3705D96080C17728A0E800EAB6E0D23C",
     "9B197DD1E8C5609D6E67C3E37C62C72E",
     "9FDA0E56AB2D85E1569A688696C26A6C",
     "56AB21713FF62C0A1457200F6FA9948F",
     "000102030405060708090A0B0C0D0E0F",
     "3517D640F50DDC8AD3628722B3569D2AE07493FA8263254080EA65C1008E8FC295FB4852E7D83E1E7C48C37EEBE6B0D3"},
    {"rfc8009-et19-21B", 19, 2,
     "3705D96080C17728A0E800EAB6E0D23C",
     "9B197DD1E8C5609D6E67C3E37C62C72E",
     "9FDA0E56AB2D85E1569A688696C26A6C",
     "A7A4E29A4728CE10664FB64E49AD3FAC",
     "000102030405060708090A0B0C0D0E0F1011121314",
     "720F73B18D9859CD6CCB4346115CD336C70F58EDC0C4437C5573544C31C813BCE1E6D072C186B39A413C2F92CA9B8334A287FFCBFC"},
    {"rfc8009-et20-empty", 20, 2,
     "6D404D37FAF79F9DF0D33568D320669800EB4836472EA8A026D16B7182460C52",
     "56AB22BEE63D82D7BC5227F6773F8EA7A5EB1C825160C38312980C442E5C7E49",
     "69B16514E3CD8E56B82010D5C73012B622C4D00FFC23ED1F",
     "F764E9FA15C276478B2C7D0C4E5F58E4",
     "",
     "41F53FA5BFE7026D91FAF9BE959195A058707273A96A40F0A01960621AC612748B9BBFBE7EB4CE3C"},
    {"rfc8009-et20-6B", 20, 2,
     "6D404D37FAF79F9DF0D33568D320669800EB4836472EA8A026D16B7182460C52",
     "56AB22BEE63D82D7BC5227F6773F8EA7A5EB1C825160C38312980C442E5C7E49",
     "69B16514E3CD8E56B82010D5C73012B622C4D00FFC23ED1F",
     "B80D3251C1F6471494256FFE712D0B9A",
     "000102030405",
     "4ED7B37C2BCAC8F74F23C1CF07E62BC7B75FB3F637B9F559C7F664F69EAB7B6092237526EA0D1F61CB20D69D10F2"},
    {"rfc8009-et20-16B", 20, 2,
     "6D404D37FAF79F9DF0D33568D320669800EB4836472EA8A026D16B7182460C52",
     "56AB22BEE63D82D7BC5227F6773F8EA7A5EB1C825160C38312980C442E5C7E49",
     "69B16514E3CD8E56B82010D5C73012B622C4D00FFC23ED1F",
     "53BF8A0D105265D4E276428624CE5E63",
     "000102030405060708090A0B0C0D0E0F",
     "BC47FFEC7998EB91E8115CF8D19DAC4BBBE2E163E87DD37F49BECA92027764F68CF51F14D798C2273F35DF574D1F932E40C4FF255B36A266"},
    {"rfc8009-et20-21B", 20, 2,
     "6D404D37FAF79F9DF0D33568D320669800EB4836472EA8A026D16B7182460C52",
     "56AB22BEE63D82D7BC5227F6773F8EA7A5EB1C825160C38312980C442E5C7E49",
     "69B16514E3CD8E56B82010D5C73012B622C4D00FFC23ED1F",
     "763E65367E864F02F55153C7E3B58AF1",
     "000102030405060708090A0B0C0D0E0F1011121314",
     "40013E2DF58E8751957D2878BCD2D6FE101CCFD556CB1EAE79DB3C3EE86429F2B2A602AC86FEF6ECB647D6295FAE077A1FEB517508D2C16B4192E01F62"},
  };
  uint8_t zero_iv[16] = {0};
  for (size_t i = 0; i < sizeof vecs / sizeof *vecs; i++) {
    uint8_t key[32], want_ke[32], want_ki[24], got_ke[32], got_ki[24], conf[16], pt[64], ct[128], ref_ct[128], out[128], bad_ct[128];
    size_t klen = from_hex(vecs[i].key_hex, key), kelen = from_hex(vecs[i].ke_hex, want_ke), kilen = from_hex(vecs[i].ki_hex, want_ki);
    size_t ptlen = from_hex(vecs[i].pt_hex, pt), ctlen = from_hex(vecs[i].ct_hex, ct), ref_ctlen = 0;
    from_hex(vecs[i].conf_hex, conf);
    /* Verify KDF-HMAC-SHA2 matches Appendix A Ke and Ki */
    if (kdf_sha2(vecs[i].et, key, klen, vecs[i].usage, 0xaa, got_ke, kelen) || memcmp(got_ke, want_ke, kelen)) {
      printf("%s: Ke mismatch\n", vecs[i].name); bad++;
    }
    if (kdf_sha2(vecs[i].et, key, klen, vecs[i].usage, 0x55, got_ki, kilen) || memcmp(got_ki, want_ki, kilen)) {
      printf("%s: Ki mismatch\n", vecs[i].name); bad++;
    }
    /* Verify our independent CBC-CS3 reference encryptor reproduces RFC 8009 ciphertext bit-for-bit */
    if (ref_rfc8009_encrypt(vecs[i].et, key, vecs[i].usage, zero_iv, conf, pt, ptlen, ref_ct, &ref_ctlen) ||
        ref_ctlen != ctlen || memcmp(ref_ct, ct, ctlen)) {
      printf("%s: reference encryptor mismatch\n", vecs[i].name); bad++;
    }
    /* Verify p_c_decrypt on official ciphertext */
    krb5_keyblock kb = {KV5M_KEYBLOCK, vecs[i].et, (unsigned)klen, key};
    krb5_enc_data ed = {0}; ed.enctype = vecs[i].et; ed.ciphertext.length = (unsigned)ctlen; ed.ciphertext.data = (char *)ct;
    krb5_data od = {0}; od.length = sizeof out; od.data = (char *)out;
    krb5_error_code rc = p_c_decrypt(pc, &kb, vecs[i].usage, 0, &ed, &od);
    n++; if (!rc) good++;
    if (rc || od.length != ptlen || (ptlen && memcmp(od.data, pt, ptlen))) {
      printf("%s: decrypt failed rc=%d len=%u (want %zu)\n", vecs[i].name, rc, od.length, ptlen); bad++;
    }
    /* Negative: bit flip in ciphertext body, bit flip in MAC, wrong usage, wrong key, wrong IV, wrong keysize, short ciphertext */
    memcpy(bad_ct, ct, ctlen); bad_ct[0] ^= 1;
    ed.ciphertext.data = (char *)bad_ct; od.length = sizeof out;
    if (p_c_decrypt(pc, &kb, vecs[i].usage, 0, &ed, &od) != KRB5KRB_AP_ERR_BAD_INTEGRITY) { printf("%s: bad ct accepted\n", vecs[i].name); bad++; }
    n++;
    memcpy(bad_ct, ct, ctlen); bad_ct[ctlen - 1] ^= 0x80;
    od.length = sizeof out;
    if (p_c_decrypt(pc, &kb, vecs[i].usage, 0, &ed, &od) != KRB5KRB_AP_ERR_BAD_INTEGRITY) { printf("%s: bad mac accepted\n", vecs[i].name); bad++; }
    n++;
    ed.ciphertext.data = (char *)ct; od.length = sizeof out;
    if (p_c_decrypt(pc, &kb, vecs[i].usage + 1, 0, &ed, &od) != KRB5KRB_AP_ERR_BAD_INTEGRITY) { printf("%s: bad usage accepted\n", vecs[i].name); bad++; }
    n++;
    key[0] ^= 1; od.length = sizeof out;
    if (p_c_decrypt(pc, &kb, vecs[i].usage, 0, &ed, &od) != KRB5KRB_AP_ERR_BAD_INTEGRITY) { printf("%s: bad key accepted\n", vecs[i].name); bad++; }
    key[0] ^= 1; n++;
    {
      uint8_t bad_iv[16] = {1}; krb5_data ivd = {0, 16, (char *)bad_iv}; od.length = sizeof out;
      if (p_c_decrypt(pc, &kb, vecs[i].usage, &ivd, &ed, &od) != KRB5KRB_AP_ERR_BAD_INTEGRITY) { printf("%s: bad iv accepted\n", vecs[i].name); bad++; }
      n++;
    }
    kb.length = (unsigned)(klen ^ 16 ^ 32); od.length = sizeof out;
    if (p_c_decrypt(pc, &kb, vecs[i].usage, 0, &ed, &od) != KRB5_BAD_KEYSIZE) { printf("%s: bad keysize accepted\n", vecs[i].name); bad++; }
    kb.length = (unsigned)klen; n++;
    ed.ciphertext.length = (unsigned)(16 + kilen - 1); od.length = sizeof out;
    if (p_c_decrypt(pc, &kb, vecs[i].usage, 0, &ed, &od) != KRB5_BAD_MSIZE) { printf("%s: short ct accepted\n", vecs[i].name); bad++; }
    n++;
    if (ptlen > 0) {
      ed.ciphertext.length = (unsigned)ctlen; od.length = (unsigned)(ptlen - 1);
      if (p_c_decrypt(pc, &kb, vecs[i].usage, 0, &ed, &od) != KRB5_BAD_MSIZE) { printf("%s: short out accepted\n", vecs[i].name); bad++; }
      n++;
    }
  }
  /* Multi-length round-trip tests (0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 100 + random) for enctypes 19 & 20 */
  static const size_t lens[] = {0, 1, 2, 15, 16, 17, 31, 32, 33, 47, 48, 49, 64, 100, 127, 128, 129};
  static const int sha2_et[] = {19, 20};
  for (int e = 0; e < 2; e++) {
    int et = sha2_et[e];
    unsigned klen = et == 19 ? 16 : 32;
    /* Probe whether macOS Kerberos supports this enctype for differential checks too */
    uint8_t probe_k[32] = {1}, probe_pt[4] = {1, 2, 3, 4}, probe_ct[128];
    krb5_keyblock pkb = {KV5M_KEYBLOCK, et, klen, probe_k};
    krb5_data pd = {0, 4, (char *)probe_pt};
    krb5_enc_data pe = {0}; pe.enctype = et; pe.ciphertext.length = sizeof probe_ct; pe.ciphertext.data = (char *)probe_ct;
    int mac_supports = (krb5_c_encrypt(sc, &pkb, 2, 0, &pd, &pe) == 0);
    if (mac_supports && pe.ciphertext.data != (char *)probe_ct) free(pe.ciphertext.data);

    for (size_t li = 0; li < sizeof lens / sizeof *lens; li++) {
      for (int trial = 0; trial < 20; trial++) {
        uint8_t key[32], iv[16], conf[16], pt[256], ct[320], out[320];
        size_t ptlen = lens[li], ctlen = 0;
        uint32_t usage = trial == 0 ? 0 : trial == 1 ? 0x12345678u : (uint32_t)(trial * 7);
        int use_iv = (trial % 3 == 0);
        for (int j = 0; j < 32; j++) key[j] = (uint8_t)rnd();
        for (int j = 0; j < 16; j++) { conf[j] = (uint8_t)rnd(); iv[j] = use_iv ? (uint8_t)rnd() : 0; }
        for (size_t j = 0; j < ptlen; j++) pt[j] = (uint8_t)rnd();
        if (ref_rfc8009_encrypt(et, key, usage, iv, conf, pt, ptlen, ct, &ctlen)) { printf("et %d ref enc failed\n", et); bad++; continue; }
        krb5_keyblock kb = {KV5M_KEYBLOCK, et, klen, key};
        krb5_data ivd = {0, 16, (char *)iv};
        krb5_enc_data ed = {0}; ed.enctype = et; ed.ciphertext.length = (unsigned)ctlen; ed.ciphertext.data = (char *)ct;
        krb5_data od = {0}; od.length = sizeof out; od.data = (char *)out;
        krb5_error_code rc = p_c_decrypt(pc, &kb, (krb5_keyusage)usage, use_iv ? &ivd : 0, &ed, &od);
        n++; if (!rc) good++;
        if (rc || od.length != ptlen || (ptlen && memcmp(od.data, pt, ptlen))) {
          if (bad++ < 30) printf("et %d len %zu trial %d: rc=%d got_len=%u\n", et, ptlen, trial, rc, od.length);
        }
        if (mac_supports && !use_iv) both(&kb, (int)usage, ct, (unsigned)ctlen);
        /* Negative check: flip a random byte */
        if (trial % 4 == 0) {
          ct[rnd() % ctlen] ^= (uint8_t)(1u << (rnd() % 8));
          od.length = sizeof out;
          rc = p_c_decrypt(pc, &kb, (krb5_keyusage)usage, use_iv ? &ivd : 0, &ed, &od);
          n++;
          if (rc != KRB5KRB_AP_ERR_BAD_INTEGRITY) { if (bad++ < 30) printf("et %d len %zu tampered accepted rc=%d\n", et, ptlen, rc); }
        }
      }
    }
  }
}

static void tab(const char *path) {
  krb5_keytab a, b; krb5_kt_cursor ca, cb;
  int r1 = s_p_kt_resolve(sc, path, &a), r2 = p_kt_resolve(pc, path, &b);
  if (!r1 != !r2) { printf("%s: resolve %d %d\n", path, r1, r2); bad++; }
  if (r1 || r2) return;
  r1 = s_p_kt_start(sc, a, &ca); r2 = p_kt_start(pc, b, &cb); n++;
  if (!r1 != !r2) { printf("%s: start %d %d\n", path, r1, r2); bad++; }
  if (!r1 && !r2) {
    for (int i = 0;; i++) {
      krb5_keytab_entry x = {0}, y = {0};
      r1 = s_p_kt_next(sc, a, &x, &ca); r2 = p_kt_next(pc, b, &y, &cb);
      if (!r1 != !r2) { if (bad++ < 30) printf("%s: entry %d: %d %d\n", path, i, r1, r2); break; }
      if (r1) break;
      good++; char *p, *q; s_p_unparse(sc, x.principal, &p); p_unparse(pc, y.principal, &q);
      if (strcmp(p, q) || x.key.enctype != y.key.enctype || x.key.length != y.key.length || memcmp(x.key.contents, y.key.contents, x.key.length) || x.vno != y.vno)
        if (bad++ < 30) printf("%s: entry %d: %s | %s, et %d %d, len %d %d, vno %u %u\n", path, i, p, q, x.key.enctype, y.key.enctype, x.key.length, y.key.length, x.vno, y.vno);
      s_p_free_name(sc, p); p_free_name(pc, q); s_p_free_entry(sc, &x); p_free_entry(pc, &y);
    }
    s_p_kt_end(sc, a, &ca); p_kt_end(pc, b, &cb);
  }
  s_p_kt_close(sc, a); p_kt_close(pc, b);
}

int main(int ac, char **av) {
  setbuf(stdout, 0);
  gcry_check_version(0); gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);
  s_p_init_context(&sc); p_init_context(&pc);
  /* Differential comparison against macOS Kerberos for enctypes supported by both (16, 17, 18, 23) + unsupported (1, 3, 24) */
  static const int et[] = {16, 17, 18, 23, 1, 3, 24}, kl[] = {24, 16, 32, 16, 8, 8, 16};
  uint8_t key[32], pt[400], ct[500];
  for (int i = 0; i < 7; i++) for (int t = 0; t < 4000; t++) {
    for (int j = 0; j < 32; j++) key[j] = rnd();
    krb5_keyblock k = {KV5M_KEYBLOCK, et[i], kl[i], key}; int usage = t % 40; unsigned len = rnd() % 90;
    for (unsigned j = 0; j < len; j++) pt[j] = rnd();
    krb5_data d = {0}; d.length = len; d.data = (char *)pt;
    krb5_enc_data e = {0}; e.enctype = et[i]; e.ciphertext.length = sizeof ct; e.ciphertext.data = (char *)ct;
    if (krb5_c_encrypt(sc, &k, usage, 0, &d, &e)) { for (int j = 0; j < 400; j++) ct[j] = rnd(); e.ciphertext.length = 1 + rnd() % 120; }
    else if (e.ciphertext.data != (char *)ct) { memcpy(ct, e.ciphertext.data, e.ciphertext.length); free(e.ciphertext.data); }
    both(&k, usage, ct, e.ciphertext.length);
    if (t % 5 == 0) { ct[rnd() % e.ciphertext.length] ^= 1 << rnd() % 8; both(&k, usage, ct, e.ciphertext.length); }
    if (t % 5 == 1) both(&k, usage, ct, rnd() % (e.ciphertext.length + 1));
    if (t % 7 == 0) { k.length = rnd() % 32; both(&k, usage, ct, e.ciphertext.length); }
  }
  /* RFC 8009 Appendix A official test vectors + multi-length AES-SHA2 (19 & 20) suite */
  check_rfc8009_vectors();
  printf("%ld decryptions compared, %ld of them good, %ld differ\n", n, good, bad);
  n = good = 0;
  for (int i = 2; i < ac; i++) tab(av[i]);
  for (int t = 0; t < 3000; t++) {
    static uint8_t f[20000]; size_t at = 2; f[0] = 5; f[1] = t % 9 == 0 ? 1 : 2; int le = f[1] == 1;
#define W(v, by) do { uint32_t v_ = (v); for (int q = 0; q < by; q++) f[at++] = v_ >> 8 * (le ? q : by - 1 - q); } while (0)
    int cnt = rnd() % 6;
    for (int i = 0; i < cnt; i++) {
      size_t st = at; int hole = rnd() % 6 == 0; W(0, 4); int c = rnd() % 4; W(c + le, 2);
      for (int j = 0; j <= c; j++) { int l = rnd() % 9; W(l, 2); while (l--) f[at++] = rnd() % 3 ? 'a' + rnd() % 26 : " \n\t\b\\/@\"#"[rnd() % 9]; }
      if (!le) W(rnd() % 5, 4);
      W(rnd(), 4); W(rnd() % 256, 1); W("\21\22\23\24\27\20\1"[rnd() % 7], 2);
      int l = rnd() % 33; W(l, 2); while (l--) f[at++] = rnd();
      if (rnd() % 2) W(rnd() % 3 ? rnd() % 1000 : 0, 4);
      if (rnd() % 4 == 0) W(rnd(), 4);
      size_t en = at; at = st; W(hole ? -(int)(en - st - 4) : (int)(en - st - 4), 4); at = en;
    }
    if (rnd() % 5 == 0) at -= rnd() % (at - 1);
    if (rnd() % 9 == 0) W(0, 4);
    FILE *o = fopen(av[1], "wb"); fwrite(f, 1, at, o); fclose(o); tab(av[1]);
  }
  tab("/nonexistent"); tab("relative-nonexistent"); tab("FOO:bar");
  printf("%ld keytabs compared, %ld entries, %ld differences in all\n", n, good, bad);
  return bad != 0;
}
