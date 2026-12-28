#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Fills include/glib-2.0 and include/libs with the public headers of the libraries, from their sources in lib/.
# The few headers their configure scripts write are made here, for the 32-bit target.
# Runs identically on macOS and Linux with zero Apple-SDK / xcrun dependencies.
set -eu
cd "$(dirname "$0")/.." || exit 1
O=tmp/stage.h/libs; L=lib
rm -rf "$O"; mkdir -p "$O" tmp/gpg "$O/gnutls" "$O/nghttp2" "$O/nghttp3" "$O/brotli" "$O/libxml" "$O/pcap" "$O/krb5" "$O/sbc" "$O/opencore-amrnb" "$O/opencore-amrwb" "$O/bcg729" "$O/opus" "$O/speex"

# libgpg-error: its own generator, built natively
G=$L/libgpg-error/src
cc -w -I"$G" -o tmp/gpg/mkheader "$G/mkheader.c"
cat > tmp/gpg/config.h <<'X'
#define HAVE_STDINT_H 1
#define HAVE_SYS_TYPES_H 1
#define REPLACEMENT_FOR_OFF_T "int64_t"
X
awk -f "$G/mkerrnos.awk" "$G/errnos.in" > tmp/gpg/code-to-errno.h
awk -f "$G/mkerrcodes1.awk" "$G/errnos.in" > tmp/gpg/_mkerrcodes.h
clang -E -P -x c -nostdinc -isystem include tmp/gpg/_mkerrcodes.h | grep GPG_ERR_ | awk -f "$G/mkerrcodes.awk" > tmp/gpg/mkerrcodes.h
cc -w -Itmp/gpg -I"$G" -o tmp/gpg/mkerrcodes "$G/mkerrcodes.c" && tmp/gpg/mkerrcodes | awk -f "$G/mkerrcodes2.awk" > tmp/gpg/code-from-errno.h
awk -f "$G/mkstrtable.awk" -v textidx=2 -v nogettext=1 -v prefix=GPG_ERR_ -v pkg_namespace=errnos_ "$G/errnos.in" > tmp/gpg/errnos-sym.h
awk -f "$G/mkstrtable.awk" -v textidx=2 -v nogettext=1 -v prefix=GPG_ERR_ -v pkg_namespace=errsources_sym_ "$G/err-sources.h.in" > tmp/gpg/err-sources-sym.h
awk -f "$G/mkstrtable.awk" -v textidx=2 -v nogettext=1 -v prefix=GPG_ERR_ -v pkg_namespace=errcodes_sym_ "$G/err-codes.h.in" > tmp/gpg/err-codes-sym.h
tmp/gpg/mkheader arm-apple-darwin "$G/gpg-error.h.in" tmp/gpg/config.h 1.61 0x013d00 > "$O/gpg-error.h"
cp "$O/gpg-error.h" "$O/gpgrt.h"

sed -e 's/@VERSION@/1.12.4/; s/@VERSION_NUMBER@/0x010c04/; s/@configure_input@/src\/gcrypt.h/; /@emacs_local/d' "$L/libgcrypt-1.12.4/src/gcrypt.h.in" > "$O/gcrypt.h"
cp "$L"/gnutls-3.8.14/lib/includes/gnutls/*.h "$O/gnutls/"
sed -e 's/@VERSION@/3.8.14/; s/@MAJOR_VERSION@/3/; s/@MINOR_VERSION@/8/; s/@PATCH_VERSION@/14/; s/@NUMBER_VERSION@/0x03080e/' "$L/gnutls-3.8.14/lib/includes/gnutls/gnutls.h.in" |
  awk '{ gsub(/@DEFINE_IOVEC_T@/, "#include <sys/uio.h>\ntypedef struct iovec giovec_t;"); print }' > "$O/gnutls/gnutls.h"
cp "$L"/nghttp2-1.71.0/lib/includes/nghttp2/*.h "$O/nghttp2/"
cp "$L"/nghttp3-1.19.0/lib/includes/nghttp3/*.h "$O/nghttp3/"
cp "$L/pcre2-10.47/src/pcre2.h.generic" "$O/pcre2.h"
cp "$L"/brotli-1.2.1/c/include/brotli/*.h "$O/brotli/"
cp "$L/snappy-1.2.2/snappy-c.h" "$O/"
cp "$L/lz4-1.10.0/lib/lz4.h" "$L/lz4-1.10.0/lib/lz4frame.h" "$L/lz4-1.10.0/lib/lz4hc.h" "$O/"
cp "$L/zstd-1.5.7/lib/zstd.h" "$L/zstd-1.5.7/lib/zstd_errors.h" "$L/zstd-1.5.7/lib/zdict.h" "$O/"
cp "$L/xxhash-0.8.3/xxhash.h" "$O/"
cp "$L/zlib-1.2.12/zlib.h" "$L/zlib-1.2.12/zconf.h" "$O/"
sed 's/@ZLIB_SYMBOL_PREFIX@//g' "$L/zlib-ng-2.2.4/zlib-ng.h.in" > "$O/zlib-ng.h"
sed 's/@ZLIB_SYMBOL_PREFIX@//g' "$L/zlib-ng-2.2.4/zlib_name_mangling-ng.h.in" > "$O/zlib_name_mangling-ng.h"
sed 's/#ifdef HAVE_UNISTD_H.*/#if 1/' "$L/zlib-ng-2.2.4/zconf-ng.h.in" > "$O/zconf-ng.h"

# as its own units see it (tools/mklibunits.sh): with a `long` of 8 bytes
sed -E "s/^typedef unsigned long  +(SmiUnsigned32;)/typedef unsigned long long \1/; s/^typedef long  +(SmiInteger32;)/typedef long long \1/" "$L/libsmi-0.4.8/lib/smi.h" > "$O/smi.h"
cp "$L/lua-5.5.1/src/lua.h" "$L/lua-5.5.1/src/luaconf.h" "$L/lua-5.5.1/src/lualib.h" "$L/lua-5.5.1/src/lauxlib.h" "$O/"
cp "$L/libmaxminddb/include/maxminddb.h" "$O/"
printf '#ifndef MAXMINDDB_CONFIG_H\n#define MAXMINDDB_CONFIG_H\n#define MMDB_UINT128_IS_BYTE_ARRAY 1\n#endif\n' > "$O/maxminddb_config.h"
cp "$L/c-ares-1.34.9/include/ares.h" "$L/c-ares-1.34.9/include/ares_dns.h" "$L/c-ares-1.34.9/include/ares_dns_record.h" "$L/c-ares-1.34.9/include/ares_version.h" "$L/c-ares-1.34.9/include/ares_nameser.h" "$O/"
cat > "$O/ares_build.h" <<'X'
#pragma once
#include <sys/types.h>
#include <sys/socket.h>
#define CARES_TYPEOF_ARES_SOCKLEN_T socklen_t
#define CARES_TYPEOF_ARES_SSIZE_T ssize_t
typedef CARES_TYPEOF_ARES_SOCKLEN_T ares_socklen_t;
typedef CARES_TYPEOF_ARES_SSIZE_T ares_ssize_t;
X
cp "$L/libpcap-1.10.1/pcap.h" "$L/libpcap-1.10.1/pcap-bpf.h" "$L/libpcap-1.10.1/pcap-namedb.h" "$O/"
cp "$L"/libpcap-1.10.1/pcap/*.h "$O/pcap/"

# libxml2 2.15.3: the switches are the same as for its own units (tools/mklibunits.sh). The official build took the version text in epan.c from an
# older header (2.9.13), but packet-xml.c calls xmlNewSAXParserCtxt, so the real headers were new ones.
cp "$L"/libxml2-2.15.3/include/libxml/*.h "$O/libxml/"
e=; for w in OUTPUT PUSH READER PATTERN SAX1 VALID XPATH ICONV ISO8859X REGEXPS; do e="$e;s/@WITH_$w@/1/"; done
sed "${e#;};s/@WITH_[A-Z0-9_]*@/0/;s/@VERSION@/2.15.3/;s/@LIBXML_VERSION_NUMBER@/21503/;s/@LIBXML_VERSION_EXTRA@//;s/@MODULE_EXTENSION@/.so/" "$L/libxml2-2.15.3/include/libxml/xmlversion.h.in" |
  awk '/^#define LIBXML_DOTTED_VERSION/{print "#ifndef LIBXML_DOTTED_VERSION"; print; print "#endif"; next} 1' > "$O/libxml/xmlversion.h"

# Self-contained MIT Kerberos headers matching macOS Kerberos.framework's 32-bit ABI
# (no Apple SDK / xcrun dependency; KRB5_CRYPTO_TYPE_SIGN_ONLY stays undefined for parity).
cat > "$O/krb5.h" <<'X'
#pragma once
#include <krb5/krb5.h>
X
cat > "$O/com_err.h" <<'X'
#ifndef __KERBEROSCOMERR__
#define __KERBEROSCOMERR__
#include <sys/types.h>
#include <stdarg.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef long errcode_t;
typedef void (*com_err_handler_t)(const char *whoami, errcode_t code, const char *format, va_list args);

struct error_table {
    const char * const * const messages;
    int32_t base;
    int32_t count;
};

void com_err(const char *progname, errcode_t code, const char *format, ...);
void com_err_va(const char *progname, errcode_t code, const char *format, va_list args);
const char *error_message(errcode_t code);
com_err_handler_t set_com_err_hook(com_err_handler_t handler);
com_err_handler_t reset_com_err_hook(void);
errcode_t add_error_table(const struct error_table *et);
errcode_t remove_error_table(const struct error_table *et);

#ifdef __cplusplus
}
#endif
#endif
X
cat > "$O/profile.h" <<'X'
#ifndef __KERBEROSPROFILE__
#define __KERBEROSPROFILE__
#include <com_err.h>

#ifndef KRB5_CALLCONV
#define KRB5_CALLCONV
#define KRB5_CALLCONV_C
#endif

typedef struct _profile_t *profile_t;
#endif
X
cat > "$O/krb5/krb5.h" <<'X'
#ifndef KRB5_GENERAL__
#define KRB5_GENERAL__

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <com_err.h>

#ifndef KRB5_CALLCONV
#define KRB5_CALLCONV
#define KRB5_CALLCONV_C
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef unsigned char krb5_octet;
typedef int32_t krb5_int32;
typedef uint32_t krb5_ui_4;
typedef unsigned int krb5_boolean;
typedef unsigned int krb5_msgtype;
typedef unsigned int krb5_kvno;

typedef krb5_int32 krb5_addrtype;
typedef krb5_int32 krb5_enctype;
typedef krb5_int32 krb5_cksumtype;
typedef krb5_int32 krb5_authdatatype;
typedef krb5_int32 krb5_keyusage;
typedef krb5_int32 krb5_preauthtype;
typedef krb5_int32 krb5_flags;
typedef krb5_int32 krb5_timestamp;
typedef krb5_int32 krb5_error_code;
typedef krb5_int32 krb5_deltat;
typedef krb5_error_code krb5_magic;

typedef void *krb5_pointer;
typedef const void *krb5_const_pointer;

typedef struct _krb5_data {
    krb5_magic magic;
    unsigned int length;
    char *data;
} krb5_data;

typedef struct _krb5_octet_data {
    krb5_magic magic;
    unsigned int length;
    krb5_octet *data;
} krb5_octet_data;

typedef struct krb5_principal_data {
    krb5_magic magic;
    krb5_data realm;
    krb5_data *data;
    krb5_int32 length;
    krb5_int32 type;
} krb5_principal_data;

typedef krb5_principal_data *krb5_principal;
typedef const krb5_principal_data *krb5_const_principal;

struct _krb5_context;
typedef struct _krb5_context *krb5_context;

struct _krb5_auth_context;
typedef struct _krb5_auth_context *krb5_auth_context;

typedef struct _krb5_keyblock {
    krb5_magic magic;
    krb5_enctype enctype;
    unsigned int length;
    krb5_octet *contents;
} krb5_keyblock;

typedef struct _krb5_enc_data {
    krb5_magic magic;
    krb5_enctype enctype;
    krb5_kvno kvno;
    krb5_data ciphertext;
} krb5_enc_data;

typedef struct _krb5_checksum {
    krb5_magic magic;
    krb5_cksumtype checksum_type;
    unsigned int length;
    krb5_octet *contents;
} krb5_checksum;

typedef krb5_pointer krb5_kt_cursor;

typedef struct krb5_keytab_entry_st {
    krb5_magic magic;
    krb5_principal principal;
    krb5_timestamp timestamp;
    krb5_kvno vno;
    krb5_keyblock key;
} krb5_keytab_entry;

struct _krb5_kt;
typedef struct _krb5_kt *krb5_keytab;

/* Enctypes (RFC 3961 / RFC 8009) */
#define ENCTYPE_NULL                     0x0000
#define ENCTYPE_DES_CBC_CRC              0x0001
#define ENCTYPE_DES_CBC_MD4              0x0002
#define ENCTYPE_DES_CBC_MD5              0x0003
#define ENCTYPE_DES_CBC_RAW              0x0004
#define ENCTYPE_DES3_CBC_SHA             0x0005
#define ENCTYPE_DES3_CBC_RAW             0x0006
#define ENCTYPE_DES_HMAC_SHA1            0x0008
#define ENCTYPE_DSA_SHA1_CMS             0x0009
#define ENCTYPE_MD5_RSA_CMS              0x000a
#define ENCTYPE_SHA1_RSA_CMS             0x000b
#define ENCTYPE_RC2_CBC_ENV              0x000c
#define ENCTYPE_RSA_ENV                  0x000d
#define ENCTYPE_RSA_ES_OAEP_ENV          0x000e
#define ENCTYPE_DES3_CBC_ENV             0x000f
#define ENCTYPE_DES3_CBC_SHA1            0x0010
#define ENCTYPE_AES128_CTS_HMAC_SHA1_96  0x0011
#define ENCTYPE_AES256_CTS_HMAC_SHA1_96  0x0012
#define ENCTYPE_AES128_CTS_HMAC_SHA256_128 0x0013
#define ENCTYPE_AES256_CTS_HMAC_SHA384_192 0x0014
#define ENCTYPE_ARCFOUR_HMAC             0x0017
#define ENCTYPE_ARCFOUR_HMAC_EXP         0x0018
#define ENCTYPE_UNKNOWN                  0x01ff

/* Error codes (MIT Kerberos krb5_err.h) */
#define KRB5KRB_AP_ERR_BAD_INTEGRITY     (-1765328353L)
#define KRB5_CONFIG_CANTOPEN             (-1765328249L)
#define KRB5_PROG_ETYPE_NOSUPP           (-1765328234L)
#define KRB5_KT_UNKNOWN_TYPE             (-1765328204L)
#define KRB5_KT_END                      (-1765328202L)
#define KRB5_BAD_KEYSIZE                 (-1765328195L)
#define KRB5_BAD_MSIZE                   (-1765328194L)
#define KRB5_KEYTAB_BADVNO               (-1765328171L)

/* Magic numbers (kv5m_err.h) */
#define KV5M_PRINCIPAL                   (-1760647423L)
#define KV5M_DATA                        (-1760647422L)
#define KV5M_KEYBLOCK                    (-1760647421L)
#define KV5M_ENC_DATA                    (-1760647418L)
#define KV5M_KEYTAB_ENTRY                (-1760647389L)

/* Declaration order matches MIT Kerberos krb5.h for byte-identical unit emission. */
krb5_error_code KRB5_CALLCONV krb5_c_encrypt(krb5_context context, const krb5_keyblock *key, krb5_keyusage usage, const krb5_data *cipher_state, const krb5_data *input, krb5_enc_data *output);
krb5_error_code KRB5_CALLCONV krb5_c_decrypt(krb5_context context, const krb5_keyblock *key, krb5_keyusage usage, const krb5_data *cipher_state, const krb5_enc_data *input, krb5_data *output);
krb5_error_code KRB5_CALLCONV krb5_c_encrypt_length(krb5_context context, krb5_enctype enctype, size_t inputlen, size_t *length);
krb5_error_code KRB5_CALLCONV krb5_c_block_size(krb5_context context, krb5_enctype enctype, size_t *blocksize);
krb5_error_code KRB5_CALLCONV krb5_kt_close(krb5_context context, krb5_keytab keytab);
krb5_error_code KRB5_CALLCONV krb5_kt_start_seq_get(krb5_context context, krb5_keytab keytab, krb5_kt_cursor *cursor);
krb5_error_code KRB5_CALLCONV krb5_kt_next_entry(krb5_context context, krb5_keytab keytab, krb5_keytab_entry *entry, krb5_kt_cursor *cursor);
krb5_error_code KRB5_CALLCONV krb5_kt_end_seq_get(krb5_context context, krb5_keytab keytab, krb5_kt_cursor *cursor);
krb5_error_code KRB5_CALLCONV krb5_init_context(krb5_context *);
void KRB5_CALLCONV krb5_free_context(krb5_context);
krb5_error_code KRB5_CALLCONV krb5_unparse_name(krb5_context context, krb5_const_principal principal, char **name);
krb5_error_code KRB5_CALLCONV krb5_kt_resolve(krb5_context context, const char *name, krb5_keytab *ktid);
krb5_error_code KRB5_CALLCONV krb5_free_keytab_entry_contents(krb5_context context, krb5_keytab_entry *entry);
void KRB5_CALLCONV krb5_free_keyblock(krb5_context context, krb5_keyblock *val);
void KRB5_CALLCONV krb5_free_keyblock_contents(krb5_context context, krb5_keyblock *key);
void KRB5_CALLCONV krb5_free_data(krb5_context context, krb5_data *val);
void KRB5_CALLCONV krb5_free_data_contents(krb5_context context, krb5_data *val);
void KRB5_CALLCONV krb5_free_unparsed_name(krb5_context context, char *val);

#ifdef __cplusplus
}
#endif
#endif
X

mkdir -p "$O/libssh"
for h in libssh callbacks legacy sftp; do
  [ -f "$L/libssh-0.12.2/include/libssh/$h.h" ] && cp "$L/libssh-0.12.2/include/libssh/$h.h" "$O/libssh/"
done
sed 's/@libssh_VERSION_MAJOR@/0/; s/@libssh_VERSION_MINOR@/12/; s/@libssh_VERSION_PATCH@/2/' "$L/libssh-0.12.2/include/libssh/libssh_version.h.cmake" > "$O/libssh/libssh_version.h"
cp "$L/sbc/sbc/sbc.h" "$O/sbc/"
cp "$L/opencore-amr/amrnb/interf_dec.h" "$O/opencore-amrnb/"
cp "$L/opencore-amr/amrwb/dec_if.h" "$O/opencore-amrwb/"
cp "$L"/bcg729/include/bcg729/*.h "$O/bcg729/"
cp "$L"/opus/include/*.h "$O/opus/"
cp "$L/libilbc-2.0.2/ilbc/interface/ilbc.h" "$O/"
printf '#pragma once\n#define ILBC_EXPORT\n#define ILBC_DEPRECATED\n' > "$O/ilbc_export.h"
cp "$L"/speexdsp/include/speex/*.h "$O/speex/"
printf '#pragma once\n#include <stdint.h>\ntypedef int16_t spx_int16_t;\ntypedef uint16_t spx_uint16_t;\ntypedef int32_t spx_int32_t;\ntypedef uint32_t spx_uint32_t;\n' > "$O/speex/speexdsp_config_types.h"

# spandsp: only the codecs. The full spandsp.h would pull in libtiff.
mkdir -p "$O/spandsp"
cp "$L/spandsp-0.0.6/src/spandsp/telephony.h" "$L/spandsp-0.0.6/src/spandsp/bitstream.h" "$L/spandsp-0.0.6/src/spandsp/bit_operations.h" "$L/spandsp-0.0.6/src/spandsp/g711.h" "$L/spandsp-0.0.6/src/spandsp/g722.h" "$L/spandsp-0.0.6/src/spandsp/g726.h" "$O/spandsp/"
cat > "$O/spandsp.h" <<'X'
#pragma once
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <spandsp/telephony.h>
#include <spandsp/bit_operations.h>
#include <spandsp/bitstream.h>
#include <spandsp/g711.h>
#include <spandsp/g722.h>
#include <spandsp/g726.h>
X

# GLib. tools/glib/ holds what its build writes (glibconfig.h for this target, the visibility macros) and the emptied glib-autocleanups.h
H=tmp/stage.h/glib-2.0; S=$L/glib-2.88.3; rm -rf "$H"; mkdir -p "$H/glib/deprecated" "$H/gmodule"
while IFS= read -r f; do
  [ -n "$f" ] || continue
  cp "$S/glib/$f" "$H/glib/$f"
done < tools/glib/headers.txt
cp "$S/glib/glib.h" "$S/glib/glib-unix.h" "$S/gmodule/gmodule.h" "$H/"
cp tools/glib/glibconfig.h "$H/"
cp tools/glib/glib-visibility.h tools/glib/gversionmacros.h tools/glib/glib-autocleanups.h "$H/glib/"
cp tools/glib/gmodule-visibility.h "$H/gmodule/"
tools/put.sh tmp/stage.h/libs include/libs delete
tools/put.sh tmp/stage.h/glib-2.0 include/glib-2.0 delete
