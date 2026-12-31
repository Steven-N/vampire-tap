#!/bin/sh
# The libraries: writes libcfg/<lib>/ (their config headers for this target), flags/<lib>.rsp, the few sources that their own builds
# generate (gen/<lib>/...) and units.lib.all, the list of candidate units. tools/needed.sh then keeps the ones that Wireshark reaches.
C=$(cd "$(dirname "$0")/.." && pwd); # Everything is made in tmp/stage.l (lib and tmp are links there) and put in place at the end.
W=$C/tmp/stage.l; rm -rf "$W"; mkdir -p "$W/flags" "$W/gen"; ln -s "$C/lib" "$C/tmp" "$W/"; cd "$W" || exit 1
G=glib-2.88.3; P=pcre2-10.47; H2=nghttp2-1.71.0; H3=nghttp3-1.19.0; Z=zlib-ng-2.2.4; ZS=zstd-1.5.7; L4=lz4-1.10.0; BR=brotli-1.2.1
GC=libgcrypt-1.12.4; GE=libgpg-error; SM=libsmi-0.4.8; LU=lua-5.5.1; PC=libpcap-1.10.1; MM=libmaxminddb; XM=libxml2-2.15.3; XX=xxhash-0.8.3; SD=spandsp-0.0.6; IL=libilbc-2.0.2
rm -rf libcfg; mkdir -p libcfg/glib libcfg/pcre2 libcfg/nghttp2 libcfg/nghttp3 libcfg/libgcrypt libcfg/libgpg-error libcfg/libsmi libcfg/libpcap \
  libcfg/libmaxminddb libcfg/libxml2/libxml libcfg/speexdsp libcfg/opus libcfg/sbc libcfg/spandsp libcfg/bcg729 tmp/lib
: > units.lib.all
# lib NAME 'options': writes flags/NAME.rsp. {L} is lib/, {G} is gen/, {C} is libcfg/
lib() { n=$1; shift; { echo "@$C/flags/base.rsp"; echo "-std=gnu17"; for o; do echo "$o"; done; echo "-isystem $C/include/libs"
  echo "-fmacro-prefix-map=$C/lib/="; echo "-fmacro-prefix-map=$C/gen/="; } | sed "s|{L}|$C/lib|g; s|{G}|$C/gen|g; s|{C}|$C/libcfg|g; s|{I}|$C/include|g" > flags/$n.rsp; }
# units NAME DIR FILE...
units() { n=$1; d=$2; shift 2; for f; do [ -f "gen/$d/$f" ] || [ -f "lib/$d/$f" ] || { echo "missing: $d/$f"; continue; }; printf '%s\t%s\t%s\n' "$d/$f" "$n" ""; done >> units.lib.all; }
lf() { ( cd "lib/$1" && ls $2 ); }

# What autoconf would find in our headers
cat > libcfg/common.h <<'X'
#pragma once
#define STDC_HEADERS 1
#define HAVE_ASSERT_H 1
#define HAVE_ARPA_INET_H 1
#define HAVE_FCNTL_H 1
#define HAVE_INTTYPES_H 1
#define HAVE_LIMITS_H 1
#define HAVE_LOCALE_H 1
#define HAVE_NETDB_H 1
#define HAVE_NETINET_IN_H 1
#define HAVE_PWD_H 1
#define HAVE_STDARG_H 1
#define HAVE_STDBOOL_H 1
#define HAVE_STDDEF_H 1
#define HAVE_STDINT_H 1
#define HAVE_STDIO_H 1
#define HAVE_STDLIB_H 1
#define HAVE_STRINGS_H 1
#define HAVE_STRING_H 1
#define HAVE_SYS_PARAM_H 1
#define HAVE_SYS_SELECT_H 1
#define HAVE_SYS_SOCKET_H 1
#define HAVE_SYS_STAT_H 1
#define HAVE_SYS_TIME_H 1
#define HAVE_SYS_TYPES_H 1
#define HAVE_SYS_MMAN_H 1
#define HAVE_UNISTD_H 1
#define HAVE_WCHAR_H 1
#define SIZEOF_VOID_P 4
#define SIZEOF_INT 4
#define SIZEOF_LONG 4
#define SIZEOF_LONG_LONG 8
#define SIZEOF_SIZE_T 4
X

### GLib, with GModule. Cocoa, Carbon, valgrind, sysprof and translated messages are off.
cat > libcfg/glib/config.h <<'X'
#include "../common.h"
#define GLIB_MAJOR_VERSION 2
#define GLIB_MINOR_VERSION 88
#define GLIB_MICRO_VERSION 3
#define GLIB_INTERFACE_AGE 3
#define GLIB_BINARY_AGE 8803
#define GETTEXT_PACKAGE "glib20"
#define PACKAGE_BUGREPORT "https://gitlab.gnome.org/GNOME/glib/issues/new"
#define PACKAGE_NAME "glib"
#define PACKAGE_STRING "glib 2.88.3"
#define PACKAGE_VERSION "2.88.3"
#define GLIB_LOCALE_DIR "/usr/local/share/locale"
#define GLIB_LOCALSTATEDIR "/usr/local/var"
#define GLIB_RUNSTATEDIR "/usr/local/var/run"
#define GLIB_CHARSETALIAS_DIR "/usr/local/lib"
#define SIZEOF_CHAR 1
#define SIZEOF_SHORT 2
#define SIZEOF_SSIZE_T 4
#define SIZEOF_WCHAR_T 4
#define HAVE_CODESET 1
#define HAVE_DIRENT_H 1
#define HAVE_FSYNC 1
#define HAVE_FCNTL_F_FULLFSYNC 1
#define HAVE_GETPWUID_R 1
#define HAVE_GMTIME_R 1
#define HAVE_INTMAX_T 1
#define HAVE_ISSETUGID 1
#define HAVE_LANGINFO_CODESET 1
#define HAVE_LANGINFO_TIME 1
#define HAVE_LC_MESSAGES 1
#define HAVE_LOCALTIME_R 1
#define HAVE_LONG_DOUBLE 1
#define HAVE_LONG_LONG 1
#define HAVE_LSTAT 1
#define HAVE_MEMMEM 1
#define HAVE_MMAP 1
#define HAVE_NEWLOCALE 1
#define HAVE_O_CLOEXEC 1
#define HAVE_POLL 1
#define HAVE_POLL_H 1
#define HAVE_POSIX_MEMALIGN 1
#define HAVE_PTHREAD_ATTR_SETINHERITSCHED 1
#define HAVE_PTHREAD_ATTR_SETSTACKSIZE 1
#define HAVE_PTHREAD_COND_TIMEDWAIT_RELATIVE_NP 1
#define HAVE_PTRDIFF_T 1
#define HAVE_READLINK 1
#define HAVE_RTLD_GLOBAL 1
#define HAVE_RTLD_LAZY 1
#define HAVE_RTLD_NOW 1
#define HAVE_SCHED_H 1
#define HAVE_SETENV 1
#define HAVE_SIG_ATOMIC_T 1
#define HAVE_SNPRINTF 1
#define HAVE_STPCPY 1
#define HAVE_STRCASECMP 1
#define HAVE_STRERROR_R 1
#define HAVE_STRLCPY 1
#define HAVE_STRNCASECMP 1
#define HAVE_STRSIGNAL 1
#define HAVE_STRTOD_L 1
#define HAVE_STRTOLL_L 1
#define HAVE_STRTOULL_L 1
#define HAVE_SYSLOG_H 1
#define HAVE_SYS_RESOURCE_H 1
#define HAVE_TIMEGM 1
#define HAVE_UNSETENV 1
#define HAVE_USELOCALE 1
#define HAVE_VASPRINTF 1
#define HAVE_WCHAR_T 1
#define HAVE_WINT_T 1
#define HAVE_XLOCALE_H 1
#define HAVE_C99_SNPRINTF 1
#define HAVE_C99_VSNPRINTF 1
#define HAVE_UNIX98_PRINTF 1
#define USE_SYSTEM_PRINTF 1
#define USE_STATFS 1
#define THREADS_POSIX 1
#define EXEEXT
X
cat > libcfg/glib/libintl.h <<'X'
/* No translated messages: the same as GNU libintl with ENABLE_NLS off. */
#pragma once
#define gettext(m) ((char *)(m))
#define dgettext(d, m) ((void)(d), (char *)(m))
#define dcgettext(d, m, c) ((void)(d), (char *)(m))
#define ngettext(a, b, n) ((char *)((n) == 1 ? (a) : (b)))
#define dngettext(d, a, b, n) ((void)(d), (char *)((n) == 1 ? (a) : (b)))
#define bindtextdomain(d, p) ((char *)(p))
#define bind_textdomain_codeset(d, c) ((char *)(c))
#define textdomain(d) ((char *)(d))
X
sed 's/@G_MODULE_IMPL@/G_MODULE_IMPL_DL/; s/@G_MODULE_HAVE_DLERROR@/1/; s/@G_MODULE_NEED_USCORE@/0/; s/@G_MODULE_BROKEN_RTLD_GLOBAL@/0/' lib/$G/gmodule/gmoduleconf.h.in > libcfg/glib/gmoduleconf.h
lib glib "-D__APPLE__=1" "-DGLIB_COMPILATION" "-DPCRE2_STATIC" "-isystem {C}/glib" "-isystem {L}/$G/glib" "-isystem {L}/$G" "-isystem {I}/glib-2.0/glib" "-isystem {I}/glib-2.0" "-isystem {L}/$G/gmodule"
units glib $G/glib $(sed -n "/^glib_sources += files($/,/^)/p" lib/$G/glib/meson.build | sed -n "s/^ *'\(.*\.c\)',*/\1/p") glib-unix.c giounix.c gspawn-posix.c libcharset/localcharset.c
units glib $G/gmodule gmodule.c gmodule-deprecated.c
sed "s/	glib	$/	glib	-DG_LOG_DOMAIN='\"GLib\"'/; /gmodule\/gmodule/s/\"GLib\"/\"GModule\"/" units.lib.all > units.lib.all.tmp && mv units.lib.all.tmp units.lib.all

### PCRE2: 8-bit, no JIT
cat > libcfg/pcre2/config.h <<X
#include "../common.h"
#define SUPPORT_PCRE2_8 1
#define SUPPORT_UNICODE 1
#define PCRE2_EXPORT
$(grep '^#define \(HEAP_LIMIT\|LINK_SIZE\|MATCH_LIMIT\|MATCH_LIMIT_DEPTH\|MAX_NAME\|MAX_VARLOOK\|NEWLINE_DEFAULT\|PACKAGE\|PARENS_NEST\|VERSION\)' lib/$P/src/config.h.generic)
X
mkdir -p gen/$P/src; cp lib/$P/src/pcre2_chartables.c.dist gen/$P/src/pcre2_chartables.c
lib pcre2 -DHAVE_CONFIG_H -DPCRE2_CODE_UNIT_WIDTH=8 -DPCRE2_STATIC "-isystem {C}/pcre2" "-isystem {L}/$P/src"
units pcre2 $P/src $(lf $P/src 'pcre2_*.c' | grep -Ev 'jit_match|jit_misc|jit_test|dftables|printint|fuzz|ucptables|_inc\.|test') pcre2_chartables.c

### nghttp2, nghttp3
for l in nghttp2 nghttp3; do printf '#include "../common.h"\n#define HAVE_MEMMOVE 1\n#define HAVE_MEMSET 1\n#define HAVE_PTRDIFF_T 1\n#define HAVE_CLOCK_GETTIME 1\n#define HAVE_DECL_CLOCK_MONOTONIC 1\n#define NGHTTP2_NORETURN __attribute__((noreturn))\n' > libcfg/$l/config.h; done
lib nghttp2 -DHAVE_CONFIG_H -DBUILDING_NGHTTP2 -DNGHTTP2_STATICLIB "-isystem {C}/nghttp2" "-isystem {L}/$H2/lib"
units nghttp2 $H2/lib $(lf $H2/lib '*.c')
lib nghttp3 -DHAVE_CONFIG_H -DBUILDING_NGHTTP3 -DNGHTTP3_STATICLIB "-isystem {C}/nghttp3" "-isystem {L}/$H3/lib"
units nghttp3 $H3/lib $(lf $H3/lib '*.c') sfparse/sfparse.c

### Compression. Unaligned reads go through memcpy everywhere.
lib xxhash -DXXH_FORCE_MEMORY_ACCESS=0 -DXXH_VECTOR=0 "-isystem {L}/$XX"
units xxhash $XX xxhash.c
lib lz4 -DXXH_NAMESPACE=LZ4_ -DLZ4_FORCE_MEMORY_ACCESS=0 -DXXH_FORCE_MEMORY_ACCESS=0 "-isystem {L}/$L4/lib"
units lz4 $L4/lib lz4.c lz4hc.c lz4frame.c xxhash.c
mkdir -p gen/$ZS/lib/compress
sed 's/__asm__("")/__asm__ volatile("" ::: "memory")/' lib/$ZS/lib/compress/zstd_fast.c > gen/$ZS/lib/compress/zstd_fast.c
lib zstd -DXXH_NAMESPACE=ZSTD_ -DDEBUGLEVEL=0 -DZSTD_LEGACY_SUPPORT=0 -DZSTD_DISABLE_ASM -DDYNAMIC_BMI2=0 -DZSTD_NO_INTRINSICS -DMEM_FORCE_MEMORY_ACCESS=0 -DXXH_FORCE_MEMORY_ACCESS=0 \
  -DXXH_VECTOR=0 "-isystem {L}/$ZS/lib" "-isystem {L}/$ZS/lib/common" "-isystem {L}/$ZS/lib/compress"
units zstd $ZS/lib $( cd lib/$ZS/lib && ls common/*.c compress/*.c decompress/*.c | grep -Ev 'zstdmt|pool\.c|threading\.c')
lib brotli -DBROTLI_BUILD_PORTABLE -DBROTLI_BUILD_32_BIT -DBROTLI_BUILD_LITTLE_ENDIAN "-isystem {L}/$BR/c/include" "-isystem {L}/$BR/c/dec"
units brotli $BR/c $( cd lib/$BR/c && ls common/*.c dec/*.c )
lib zlib-ng -DHAVE_STDARG_H -DOS_CODE=19 -DDISABLE_RUNTIME_CPU_DETECTION -DHAVE_VISIBILITY_HIDDEN=0 -DHAVE_POSIX_MEMALIGN "-isystem {L}/$Z" 
units zlib-ng $Z adler32.c compress.c crc32.c crc32_braid_comb.c deflate.c deflate_fast.c deflate_huff.c deflate_medium.c deflate_quick.c deflate_rle.c deflate_slow.c \
  deflate_stored.c infback.c inflate.c inftrees.c insert_string.c insert_string_roll.c trees.c uncompr.c zutil.c
units zlib-ng $Z/arch/generic $(lf $Z/arch/generic '*.c')

### libgpg-error: only the error texts and numbers, and base64. Its functions carry a leading underscore that visibility.c takes away
E=libcfg/libgpg-error; cp tmp/gpg/*-sym.h tmp/gpg/code-to-errno.h tmp/gpg/code-from-errno.h $E/
cat > $E/config.h <<'X'
#include "../common.h"
#define PACKAGE "libgpg-error"
#define VERSION "1.61"
#define HAVE_LANGINFO_CODESET 1
#define HAVE_STPCPY 1
#define HAVE_STRERROR_R 1
#define HAVE_VASPRINTF 1
X
S=lib/$GE/src; for n in sources codes; do awk -f $S/mkstrtable.awk -v textidx=3 -v nogettext=0 -v prefix=GPG_ERR_ $([ $n = sources ] && echo -v namespace=errsource || echo -v namespace=errnos) $S/err-$n.h.in > $E/err-$n.h; done
awk -f $S/mkstrtable.awk -v textidx=2 -v nogettext=1 -v prefix=GPG_ERR_ -v namespace=msgidx_ $S/err-sources.h.in > /dev/null
lib libgpg-error -DHAVE_CONFIG_H -DBUILDING_LIBGPG_ERROR -DGPGRT_ENABLE_ES_MACROS -D_GPGRT_VISIBILITY_H $(for f in gpg_strerror gpg_strerror_r gpg_strsource gpg_err_code_from_errno gpg_err_code_from_syserror gpg_err_code_to_errno gpg_err_set_errno gpgrt_b64dec_start gpgrt_b64dec_proc gpgrt_b64dec_finish; do echo "-D_$f=$f"; done) "-isystem {C}/libgpg-error" "-isystem {L}/$GE/src"
units libgpg-error $GE/src strerror.c strsource.c code-to-errno.c code-from-errno.c b64dec.c

### libgcrypt: every cipher, digest and key type of a normal build, all in C, mpi/generic for the bignum loops
{ echo '#ifndef _GCRYPT_CONFIG_H_INCLUDED'; echo '#define _GCRYPT_CONFIG_H_INCLUDED 1'; echo '#include "../common.h"'
  for u in AES ARCFOUR ARIA BLOWFISH CAMELLIA CAST5 CHACHA20 DES GOST28147 IDEA RFC2268 SALSA20 SEED SERPENT SM4 TWOFISH DSA ELGAMAL RSA ECC KYBER DILITHIUM \
    CRC GOST_R_3411_94 GOST_R_3411_12 MD4 MD5 RMD160 SHA1 SHA256 SHA512 SHA3 TIGER WHIRLPOOL BLAKE2 SM3 SCRYPT RNDGETENTROPY; do echo "#define USE_$u 1"; done
  cat <<'X'
#define LIBGCRYPT_CIPHERS "arcfour:blowfish:cast5:des:aes:twofish:serpent:rfc2268:seed:camellia:idea:salsa20:gost28147:chacha20:sm4:aria"
#define LIBGCRYPT_PUBKEY_CIPHERS "dsa:elgamal:rsa:ecc:kyber:dilithium"
#define LIBGCRYPT_DIGESTS "crc:gostr3411-94::md4:md5:rmd160:sha1:sha256:sha512:sha3:tiger:whirlpool:stribog:blake2:sm3"
#define LIBGCRYPT_KDFS "s2k:pkdf2:scrypt"
#define PACKAGE "libgcrypt"
#define PACKAGE_VERSION "1.12.4"
#define VERSION "1.12.4"
#define BUILD_COMMITID "<none>"
#define BUILD_REVISION 0
#define BUILD_TIMESTAMP "<none>"
#define PRINTABLE_OS_NAME "Darwin"
#define GPG_ERR_SOURCE_DEFAULT GPG_ERR_SOURCE_GCRYPT
#define ASM_DISABLED 1
#define NAME_OF_DEV_RANDOM "/dev/random"
#define NAME_OF_DEV_URANDOM "/dev/urandom"
#define SIZEOF_UINT64_T 8
#define SIZEOF_UNSIGNED_SHORT 2
#define SIZEOF_UNSIGNED_INT 4
#define SIZEOF_UNSIGNED_LONG 4
#define SIZEOF_UNSIGNED_LONG_LONG 8
#define SIZEOF_UNSIGNED___INT128 0
#define HAVE_UINTPTR_T 1
#define HAVE_ATEXIT 1
#define HAVE_CLOCK_GETTIME 1
#define HAVE_CLOCK 1
#define HAVE_EXPLICIT_MEMSET 0
#define HAVE_FCNTL 1
#define HAVE_FTRUNCATE 1
#define HAVE_GETENTROPY 1
#define HAVE_GETPAGESIZE 1
#define HAVE_MLOCK 1
#define HAVE_GETRUSAGE 1
#define HAVE_GETTIMEOFDAY 1
#define HAVE_MEMMOVE 1
#define HAVE_RAISE 1
#define HAVE_RAND 1
#define HAVE_STPCPY 1
#define HAVE_STRCASECMP 1
#define HAVE_STRERROR 1
#define HAVE_STRTOUL 1
#define HAVE_SYSCONF 1
#define HAVE_VPRINTF 1
/* the port has no arrays of variable size: burn_stack in src/misc.c has a way without them */
/* #undef HAVE_VLA */
#define HAVE_GCC_STORAGE_CLASS__THREAD 1
#undef HAVE_EXPLICIT_MEMSET
#define _GCRYPT_IN_LIBGCRYPT 1
#define CAMELLIA_EXT_SYM_PREFIX _gcry_
#endif
X
} > libcfg/libgcrypt/config.h
mkdir -p libcfg/libgcrypt/src libcfg/libgcrypt/mpi; cp lib/$GC/mpi/generic/mpi-asm-defs.h libcfg/libgcrypt/mpi/; echo '/* no assembly */' > libcfg/libgcrypt/asm-syntax.h
echo 'static char mod_source_info[] = ":generic/mpih-add1.c:generic/mpih-sub1.c:generic/mpih-mul1.c:generic/mpih-mul2.c:generic/mpih-mul3.c:generic/mpih-lshift.c:generic/mpih-rshift.c";' > libcfg/libgcrypt/mod-source-info.h
cc -w -o tmp/gost-s-box lib/$GC/cipher/gost-s-box.c && tmp/gost-s-box libcfg/libgcrypt/gost-sb.h
mkdir -p gen/$GC/src
awk '
  /hwflist\[\] =/ { in_hwf = 1 }
  in_hwf && /^#endif$/ { print "#else"; print "    { 0, NULL }"; print; in_hwf = 0; next }
  /n2 = strlen \(hwflist\[i\]\.desc\);/ { print "              if (!hwflist[i].desc) continue;"; print; next }
  /if \(idx < 0 \|\| idx >= DIM \(hwflist\)\)/ { print "  if (idx < 0 || idx >= DIM (hwflist) || !hwflist[idx].desc)"; next }
  { print }
' lib/$GC/src/hwfeatures.c > gen/$GC/src/hwfeatures.c
lib libgcrypt -DHAVE_CONFIG_H "-isystem {C}/libgcrypt" "-isystem {C}/libgcrypt/src" "-isystem {C}/libgcrypt/mpi" "-isystem {L}/$GC/src" "-isystem {L}/$GC/mpi" "-isystem {L}/$GC/cipher" "-isystem {L}/$GC/random"
units libgcrypt $GC/cipher $(lf $GC/cipher '*.c' | grep -Ev -- '-aesni|-arm|-aarch|-intel|-ppc|-p10|-padlock|-s390|-riscv|-vaes|-ssse3|-avx|-vp-|gost-s-box|kyber-kdep|kyber-common|dilithium-common|dilithium-dep')
units libgcrypt $GC/mpi $(lf $GC/mpi '*.c' | grep -Ev 's390x|mpi-inline\.c')
units libgcrypt $GC/mpi/generic $(lf $GC/mpi/generic 'mpih*.c')
units libgcrypt $GC/random random.c random-csprng.c random-drbg.c random-system.c rndgetentropy.c rndhw.c rndjent.c
units libgcrypt $GC/src const-time.c context.c fips.c global.c hmac256.c hwfeatures.c misc.c missing-string.c secmem.c sexp.c stdmem.c visibility.c
units libgcrypt $GC/compat compat.c

### libsmi: its parsers come made in the archive. The path is the one in the shipped library; Wireshark sets its own.
### Read with a `long` of 8 bytes, as on the Mac: SmiUnsigned32 and SmiInteger32 are `long`, and numbers above 32 bits must stay whole.
TDIR=${TMPDIR:-/tmp}; Q=${VT_SMI_SHARE:-${TDIR%/}/wireshark-libs/share}; m=; for i in mibs/ietf mibs/iana mibs/irtf mibs/site mibs/tubs pibs/ietf pibs/site pibs/tubs; do m=$m:$Q/$i; done
cat > libcfg/libsmi/config.h <<X
#include "../common.h"
#define BACKEND_SMI 1
#define BACKEND_SMING 1
#define DEFAULT_ERRORLEVEL 3
#define DEFAULT_GLOBALCONFIG "\${prefix}/etc/smi.conf"
#define DEFAULT_USERCONFIG ".smirc"
#define DEFAULT_SMIPATH "${m#:}"
#define DIR_SEPARATOR '/'
#define PATH_SEPARATOR ':'
#define HAVE_REGEX_H 1
#define HAVE_STRTOLL 1
#define HAVE_STRTOULL 1
#define HAVE_TIMEGM 1
#define HAVE_VASPRINTF 1
#define HAVE_ASPRINTF 1
#define HAVE_SNPRINTF 1
#define HAVE_VSNPRINTF 1
#define MAX_LEX_DEPTH 30
#define UINT64_FORMAT "%llu"
#define INT64_FORMAT "%lld"
/* the limits that libsmi's configure step wrote for the app: its test program is too old for the clang of today */
#define LIBSMI_UINT64_MAX 4294967295
#define LIBSMI_INT64_MIN -2147483648
#define LIBSMI_INT64_MAX 2147483647
#define VERSION "0.4.8"
#define PACKAGE "libsmi"
X
( cd lib/$SM && ls lib/*.[ch] ) > tmp/widen.list; "$PORT" widen lib/$SM gen/$SM tmp/widen.list > /dev/null
# the files without a `long` go there too: a file looks for "smi.h" beside itself first, and all must see the same one
( cd lib/$SM && ls lib/*.[ch] ) | while read f; do [ -e gen/$SM/$f ] || { cp lib/$SM/$f gen/$SM/$f.new$$ && mv gen/$SM/$f.new$$ gen/$SM/$f; }; done
lib libsmi -DHAVE_CONFIG_H -Wno-int-conversion "-isystem {C}/libsmi" "-isystem {G}/$SM/lib" "-isystem {L}/$SM/lib" "-isystem {L}/$SM"
units libsmi $SM/lib check.c data.c error.c parser-smi.c parser-sming.c scanner-smi.c scanner-sming.c smi.c util.c snprintf.c

### Lua. Errors go through two marks (see TRY.md) and the interpreter loop is a plain switch.
cp "$C/tools/files/luaport.h" libcfg/luaport.h
lib lua -DLUA_USE_POSIX -DLUA_USE_DLOPEN -DLUA_USE_JUMPTABLE=0 "-include {C}/luaport.h" "-isystem {L}/$LU/src"
units lua $LU/src $(lf $LU/src 'l*.c' | grep -Ev '^(lua|luac)\.c$')

### libpcap: the filter compiler, the interpreter for its programs, and the file reader. No capture devices.
cat > libcfg/libpcap/config.h <<'X'
#include "../common.h"
#define HAVE_NET_IF_H 1
#define HAVE_SOCKLEN_T 1
#define HAVE_STRUCT_ETHER_ADDR 1
#define HAVE_STRUCT_SOCKADDR_SA_LEN 1
#define HAVE_STRUCT_SOCKADDR_STORAGE 1
#define HAVE_ASPRINTF 1
#define HAVE_VASPRINTF 1
#define HAVE_FFS 1
#define STRINGS_H_DECLARES_FFS 1
#define HAVE_FSEEKO 1
#define HAVE_POSIX_STRERROR_R 1
#define HAVE_STRERROR 1
#define HAVE_STRLCAT 1
#define HAVE_STRLCPY 1
#define HAVE_STRTOK_R 1
#define HAVE_DECL_ETHER_HOSTTON 1
#define HAVE_NET_BPF_H 1
#define HAVE_NET_IF_MEDIA_H 1
#define HAVE_SYS_IOCTL_H 1
#define HAVE_SYS_SOCKIO_H 1
#define INET6 1
#define PACKAGE_NAME "pcap"
#define PACKAGE_VERSION "1.10.1"
#define PACKAGE_STRING "pcap 1.10.1"
X
mkdir -p gen/$PC; sed 's/@REENTRANT_PARSER@/%pure-parser/' lib/$PC/grammar.y.in > gen/$PC/grammar.y
( cd gen/$PC && bison -p pcap_ -o grammar.c -d grammar.y 2>/dev/null; flex -P pcap_ --header-file=scanner.h --nounput -o scanner.c "$C/lib/$PC/scanner.l" )
lib libpcap -D__APPLE__=1 -DHAVE_CONFIG_H -DBUILDING_PCAP -Dpcap_EXPORTS "-isystem {C}/libpcap" "-isystem {G}/$PC" "-isystem {L}/$PC"
units libpcap $PC pcap.c gencode.c optimize.c nametoaddr.c etherent.c fmtutils.c pcap-common.c bpf_image.c bpf_filter.c bpf_dump.c savefile.c sf-pcap.c sf-pcapng.c grammar.c scanner.c pcap-bpf.c fad-getad.c

### libmaxminddb
printf '#include "../common.h"\n#define HAVE_MMAP 1\n#define MMDB_LITTLE_ENDIAN 1\n#define PACKAGE_VERSION "1.12.2"\n' > libcfg/libmaxminddb/config.h
lib libmaxminddb -DHAVE_CONFIG_H '-DPACKAGE_VERSION=\"1.12.2\"' -DMMDB_LITTLE_ENDIAN=1 "-isystem {C}/libmaxminddb" "-isystem {L}/$MM/src"
units libmaxminddb $MM/src maxminddb.c data-pool.c

### libxml2: tree, reader, SAX, DTDs, XPath. No threads, HTML, schemas, catalogs, XInclude, writer, HTTP.
printf '#include "../common.h"\n#define HAVE_DECL_GETENTROPY 1\n#define HAVE_DECL_MMAP 1\n#define HAVE_FUNC_ATTRIBUTE_DESTRUCTOR 1\n#define XML_SYSCONFDIR "/usr/local/etc"\n#define XML_THREAD_LOCAL\n' > libcfg/libxml2/config.h
on="OUTPUT PUSH READER PATTERN SAX1 VALID XPATH ICONV ISO8859X REGEXPS"; e=; for w in $on; do e="$e;s/@WITH_$w@/1/"; done
sed "${e#;};s/@WITH_[A-Z0-9_]*@/0/;s/@VERSION@/2.15.3/;s/@LIBXML_VERSION_NUMBER@/21503/;s/@LIBXML_VERSION_EXTRA@//;s/@MODULE_EXTENSION@/.so/" lib/$XM/include/libxml/xmlversion.h.in > libcfg/libxml2/libxml/xmlversion.h
lib libxml2 -DHAVE_CONFIG_H -DLIBXML_STATIC "-isystem {C}/libxml2" "-isystem {L}/$XM/include" "-isystem {L}/$XM"
units libxml2 $XM SAX2.c buf.c chvalid.c dict.c encoding.c entities.c error.c globals.c hash.c list.c parser.c parserInternals.c pattern.c threads.c tree.c uri.c valid.c xmlIO.c \
  xmlmemory.c xmlreader.c xmlregexp.c xmlsave.c xmlstring.c xpath.c
### c-ares: names and addresses over UDP and TCP. No threads and no event loop of its own: Wireshark calls ares_fds and ares_process.
### __APPLE__ is not defined, so the servers come from /etc/resolv.conf and not from dns_configuration_copy (README, "c-ares").
CA=c-ares-1.34.9; mkdir -p libcfg/c-ares libcfg/libssh
{ echo '#include "../common.h"'
  for n in AF_INET6 ARC4RANDOM_BUF ASSERT_H CLOCK_GETTIME_MONOTONIC CONNECT DLFCN_H ERRNO_H POLL_H MEMMEM POLL PIPE FCNTL FCNTL_O_NONBLOCK FREEADDRINFO GETADDRINFO GETENV \
    GETHOSTNAME GETNAMEINFO GETTIMEOFDAY IF_INDEXTONAME IF_NAMETOINDEX INET_NTOP INET_PTON IOCTL IOCTL_FIONBIO IOCTL_SIOCGIFADDR LONGLONG NETINET_TCP_H NET_IF_H PF_INET6 \
    RECV RECVFROM SEND SENDTO SETSOCKOPT SIGNAL_H STRNLEN STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID SOCKET STRCASECMP STRDUP STRNCASECMP STRUCT_ADDRINFO STRUCT_IN6_ADDR \
    STRUCT_SOCKADDR_IN6 STRUCT_SOCKADDR_STORAGE STRUCT_TIMEVAL SYS_IOCTL_H SYS_RANDOM_H SYS_UIO_H TIME_H IFADDRS_H WRITEV GETIFADDRS STAT; do echo "#define HAVE_$n 1"; done
  cat <<'X'
#define CARES_RANDOM_FILE "/dev/urandom"
#define GETHOSTNAME_TYPE_ARG2 size_t
#define GETNAMEINFO_QUAL_ARG1 const
#define GETNAMEINFO_TYPE_ARG1 struct sockaddr *
#define GETNAMEINFO_TYPE_ARG2 socklen_t
#define GETNAMEINFO_TYPE_ARG46 socklen_t
#define GETNAMEINFO_TYPE_ARG7 int
#define RECVFROM_QUAL_ARG5
#define RECVFROM_TYPE_ARG1 int
#define RECVFROM_TYPE_ARG2 void *
#define RECVFROM_TYPE_ARG2_IS_VOID 0
#define RECVFROM_TYPE_ARG3 size_t
#define RECVFROM_TYPE_ARG4 int
#define RECVFROM_TYPE_ARG5 struct sockaddr *
#define RECVFROM_TYPE_ARG5_IS_VOID 0
#define RECVFROM_TYPE_ARG6 socklen_t *
#define RECVFROM_TYPE_ARG6_IS_VOID 0
#define RECVFROM_TYPE_RETV ssize_t
#define RECV_TYPE_ARG1 int
#define RECV_TYPE_ARG2 void *
#define RECV_TYPE_ARG3 size_t
#define RECV_TYPE_ARG4 int
#define RECV_TYPE_RETV ssize_t
#define SEND_TYPE_ARG1 int
#define SEND_TYPE_ARG2 const void *
#define SEND_TYPE_ARG3 size_t
#define SEND_TYPE_ARG4 int
#define SEND_TYPE_RETV ssize_t
X
} > libcfg/c-ares/ares_config.h
lib c-ares -DHAVE_CONFIG_H=1 -DCARES_BUILDING_LIBRARY -DCARES_STATICLIB "-isystem {C}/c-ares" "-isystem {L}/$CA/src/lib" "-isystem {L}/$CA/src/lib/include" "-isystem {L}/$CA/include"
units c-ares $CA/src/lib $(awk '/^CSOURCES/ {on=1} on {for (i=1;i<=NF;i++) if ($i ~ /\.c$/) print $i; if ($0 !~ /\\$/) on=0}' lib/$CA/src/lib/Makefile.inc | grep -Ev 'win32|windows|_win\.c|_mac\.c|android|epoll|kqueue')

### libssh with libgcrypt, as in the app but without SFTP, threads and Kerberos (README, "libssh"). The server part is on because a
### client answers the global requests of a server only with it; what nobody calls drops out. The sources are
### read with a `long` of 8 bytes, as on the Mac: gen/libssh-*/ has the files that this changes.
SS=libssh-0.12.2
{ echo '#include "../common.h"'
  for n in GLOB_H TERMIOS_H IFADDRS_H PTHREAD_H GCRYPT_ECC ECC GLOB_GL_FLAGS_MEMBER GCRYPT_CHACHA_POLY GCRYPT_CURVE25519 SNPRINTF VSNPRINTF ISBLANK STRNCPY STRNDUP CFMAKERAW GETADDRINFO \
    POLL SELECT STRTOULL GLOB MEMSET_S GCRYPT_MLKEM MLKEM1024 LIBGCRYPT GCC_THREAD_LOCAL_STORAGE FALLTHROUGH_ATTRIBUTE UNUSED_ATTRIBUTE WEAK_ATTRIBUTE \
    COMPILER__FUNC__ COMPILER__FUNCTION__; do echo "#define HAVE_$n 1"; done
  cat <<'X'
#define PACKAGE "libssh"
#define VERSION "0.12.2"
#define SYSCONFDIR "/etc"
#define GLOBAL_CONF_DIR "/etc/ssh"
#define GLOBAL_BIND_CONFIG "/etc/ssh/libssh_server_config"
#define GLOBAL_CLIENT_CONFIG "/etc/ssh/ssh_config"
#define WITH_ZLIB 1
#define WITH_SERVER 1
#define WITH_GEX 1
#define WITH_EXEC 1
#define WITH_PCAP 1
#define DEBUG_CALLTRACE 1
X
} > libcfg/libssh/config.h
cat > libcfg/libssh/zlib.h <<'X'
/* libssh's compression goes through zlib-ng, which the port has anyway. The app uses the zlib of macOS; both read what the other writes. */
#pragma once
#include <zlib-ng.h>
#define z_stream zng_stream
#define deflateInit zng_deflateInit
#define deflate zng_deflate
#define deflateEnd zng_deflateEnd
#define inflateInit zng_inflateInit
#define inflate zng_inflate
#define inflateEnd zng_inflateEnd
X
( cd lib/$SS && ls src/*.c src/external/*.c src/threads/*.c include/libssh/*.h ) > tmp/widen.list; "$PORT" widen lib/$SS gen/$SS tmp/widen.list > /dev/null
lib libssh -DHAVE_CONFIG_H=1 -DLIBSSH_EXPORTS "-isystem {C}/libssh" "-isystem {G}/$SS/include" "-isystem {L}/$SS/include" "-isystem {L}/$SS/src"
units libssh $SS/src $(for f in agent auth base64 bignum buffer callbacks channels client config connect connector crypto_common curve25519 sntrup761 dh ecdh error getpass gzip \
  hybrid_mlkem init kdf kex known_hosts knownhosts legacy log match messages misc mlkem options packet packet_cb packet_crypt pcap pki pki_context pki_container_openssh poll session \
  scp socket string threads ttyopts wrapper external/bcrypt_pbkdf external/blowfish config_parser token pki_ed25519_common threads/noop threads/libgcrypt libgcrypt gcrypt_missing \
  pki_gcrypt server bind bind_config ecdh_gcrypt getrandom_gcrypt md_gcrypt dh_key pki_ed25519 external/ed25519 external/fe25519 external/ge25519 external/sc25519 curve25519_gcrypt mlkem_gcrypt dh-gex; do echo $f.c; done)

### The audio codecs of the codec plugins, in C. spandsp only has G.722 and G.726 here.
printf '#include "../common.h"\n#define FLOATING_POINT\n#define EXPORT\n#define USE_SMALLFT\n#define USE_ALLOCA 1\n' > libcfg/speexdsp/config.h
lib speexdsp -DHAVE_CONFIG_H "-isystem {C}/speexdsp" "-isystem {L}/speexdsp/include" "-isystem {I}/libs/speex"
units speexdsp speexdsp/libspeexdsp resample.c
printf '#include "../common.h"\n#define OPUS_BUILD 1\n#define USE_ALLOCA 1\n#define FLOAT_APPROX 1\n#define HAVE_LRINT 1\n#define HAVE_LRINTF 1\n#define PACKAGE_VERSION "1.5.2"\n' > libcfg/opus/config.h
lib opus -DHAVE_CONFIG_H "-isystem {C}/opus" "-isystem {L}/opus/include" "-isystem {L}/opus/celt" "-isystem {L}/opus/silk" "-isystem {L}/opus/silk/float" "-isystem {L}/opus/src" "-isystem {L}/opus"
for m in 'celt CELT_SOURCES' 'silk SILK_SOURCES' 'silk SILK_SOURCES_FLOAT' 'opus OPUS_SOURCES' 'opus OPUS_SOURCES_FLOAT'; do
  units opus opus $(awk -v v="${m#* }" '$1==v && $2=="=" {on=1} on {for(i=1;i<=NF;i++) if ($i ~ /\.c$/) print $i; if ($0 !~ /\\$/) on=0}' lib/opus/${m% *}_sources.mk); done
printf '#include "../common.h"\n' > libcfg/sbc/config.h
lib sbc -DHAVE_CONFIG_H "-isystem {C}/sbc" "-isystem {L}/sbc/sbc" "-isystem {L}/sbc"
units sbc sbc/sbc sbc.c sbc_primitives.c
printf '#include "../common.h"\n#define HAVE_MATH_H 1\n#define HAVE_LRINT 1\n#define HAVE_LRINTF 1\n#define HAVE_ACOSF 1\n#define HAVE_ASINF 1\n#define HAVE_ATAN2F 1\n#define HAVE_ATANF 1\n#define HAVE_CEILF 1\n#define HAVE_COSF 1\n#define HAVE_EXPF 1\n#define HAVE_FLOORF 1\n#define HAVE_LOG10F 1\n#define HAVE_LOGF 1\n#define HAVE_POWF 1\n#define HAVE_SINF 1\n#define HAVE_TANF 1\n' > libcfg/spandsp/config.h
lib spandsp -DHAVE_CONFIG_H "-isystem {C}/spandsp" "-isystem {L}/$SD/src"
units spandsp $SD/src g722.c g726.c vector_int.c bitstream.c bit_operations.c g711.c
lib bcg729 "-isystem {L}/bcg729/include" "-isystem {L}/bcg729/src"
units bcg729 bcg729/src $(lf bcg729/src '*.c')
mkdir -p libcfg/libilbc; printf '#include "../common.h"\n#define PACKAGE_VERSION "2.0.2"\n#define WEBRTC_POSIX 1\n' > libcfg/libilbc/config.h
lib libilbc "-D__pnacl__=1" "-isystem {C}/libilbc" "-isystem {L}/$IL" "-isystem {L}/$IL/ilbc/interface" "-isystem {L}/$IL/ilbc" "-isystem {L}/$IL/signal_processing" "-isystem {L}/$IL/signal_processing/include"
units libilbc $IL $(sed -nE 's/^ *((ilbc|signal_processing)\/[a-z0-9_]*\.c).*/\1/p' lib/$IL/Makefile.am | grep -v _mips | LC_ALL=C sort -u)
# opencore-amr is C++ in name only: its own build has a switch to compile it as C
A={L}/opencore-amr/opencore/codecs_v2/audio/gsm_amr
lib opencore-amr -DDISABLE_AMRNB_ENCODER "-isystem {L}/opencore-amr/oscl" "-isystem $A/amr_nb/dec/src" "-isystem $A/amr_nb/common/include" "-isystem $A/amr_nb/dec/include" "-isystem $A/common/dec/include" \
  "-isystem $A/amr_nb/enc/src" "-isystem $A/amr_wb/dec/src" "-isystem $A/amr_wb/dec/include" "-x c"
sed 's/^-std=gnu17$/-std=gnu99/' flags/opencore-amr.rsp > flags/opencore-amr.rsp.tmp && mv flags/opencore-amr.rsp.tmp flags/opencore-amr.rsp
A=opencore/codecs_v2/audio/gsm_amr
units opencore-amr opencore-amr amrnb/wrapper.cpp amrwb/wrapper.cpp
units opencore-amr opencore-amr/$A/amr_nb/dec/src $(sed 's/^#.*//' lib/opencore-amr/amrnb/Makefile.am | sed -n 's/.*(DEC_SRC_DIR)\/\([a-z0-9_]*\.cpp\).*/\1/p' | LC_ALL=C sort -u)
units opencore-amr opencore-amr/$A/amr_nb/common/src $(sed 's/^#.*//' lib/opencore-amr/amrnb/Makefile.am | sed -n 's/.*(COMMON_SRC_DIR)\/\([a-z0-9_]*\.cpp\).*/\1/p' | LC_ALL=C sort -u)
units opencore-amr opencore-amr/$A/amr_wb/dec/src $(sed 's/^#.*//' lib/opencore-amr/amrwb/Makefile.am | sed -n 's/.*(DEC_SRC_DIR)\/\([a-z0-9_]*\.cpp\).*/\1/p' | LC_ALL=C sort -u)

### Written by hand for the port (tools/port/, with tests there): iconv with tables, the reading half of snappy, and what Wireshark and
### libgcrypt call of gpgrt, Kerberos and GnuTLS; what c-ares and libssh call of the C library and nobody else does
mkdir -p gen/port; cp "$C"/tools/port/iconv.c "$C"/tools/port/iconv_tables.h "$C"/tools/port/snappy.c "$C"/tools/port/gpgrt.c "$C"/tools/port/krb5.c "$C"/tools/port/gnutls.c "$C"/tools/port/posix.c gen/port/
awk 'BEGIN{print "/* cenv/gen/port/gnutls_errors.h: made from lib/errors.c of GnuTLS. */"} /ERROR_ENTRY\(/ && !/define/ {on=1; s=""} on {s=s $0}
  on && s ~ /GNUTLS_E_[A-Z0-9_]*\),?$/ {match(s,/"[^\n]*"/); t=substr(s,RSTART,RLENGTH); match(s,/GNUTLS_E_[A-Z0-9_]*\),?$/); n=substr(s,RSTART); sub(/\),?$/,"",n)
    gsub(/"[ \t]+"/,"",t); print "{" n ", " t "},"; on=0}' lib/gnutls-3.8.14/lib/errors.c > gen/port/gnutls_errors.h
lib port "-isystem {G}/port"
units port port iconv.c snappy.c gpgrt.c krb5.c gnutls.c posix.c

cut -f2 units.lib.all | LC_ALL=C sort | uniq -c
cd "$C" && tools/put.sh "$W/libcfg" libcfg delete; tools/put.sh "$W/flags" flags; tools/put.sh "$W/gen" gen; tools/put.sh "$W/units.lib.all" units.lib.all
