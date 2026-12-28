#!/bin/sh
# test.sh: compares the hand-written C of tools/port with the libraries it replaces: macOS's own iconv and Kerberos, and the libsnappy and
# libgnutls of the Wireshark app; and glob and the services of posix.c. All five run at the same time, about a minute.
# Set WORK=/tmp/... to isolate outputs from $VT_REF/cenv/tmp/porttest. Pass test names (iconv snappy krb5 gnutls posix) to run a subset.
# Needs an arm64 Mac. Synthetic keys are generated on-the-fly by mkkeys.sh into $W/keys (none is a real key).
P=$(cd "$(dirname "$0")" && pwd)
C=$(cd "$P/../.." && pwd)
if [ ! -d "$C/include/libs" ]; then
  C="${VT_REF:-$HOME/Library/Caches/vampire-tap}/cenv"
fi
F="$C/../app/Wireshark.app/Contents/Frameworks"
K="$C/../src/test/keys"
W="${WORK:-$C/tmp/porttest}"
[ -n "$W" ] && [ "$W" != "/" ] || { echo "test.sh: refusing invalid WORK=$W" >&2; exit 2; }
rm -rf "$W" && mkdir -p "$W/h" && cd "$W" || exit 1
for h in gcrypt.h gpg-error.h gnutls snappy-c.h krb5 krb5.h com_err.h profile.h; do ln -s "$C/include/libs/$h" h/; done
I="-w -O1 -Ih -I. -I$P -I$C/gen/port"
want_all=0
if [ $# -eq 0 ]; then
  want_all=1
  set -- iconv snappy krb5 gnutls posix
fi
tests="$*"
has() { case " $tests " in *" $1 "*) return 0;; *) return 1;; esac; }
if has gnutls; then
  cc $I -c -o gnutls.o "$P/gnutls.c" && nm -gU gnutls.o | sed -n 's/.* _\(gnutls_\)/\1/p' | sort > names || exit 1
  sed 's/.*/#define & p_&/' names > names.h
  sed 's/.*/#undef &/' names > unnames.h
  cc $I -o tg "$P/test-gnutls.c" "$F/libgcrypt.20.dylib" -Wl,-rpath,"$F" || exit 1
fi
if has iconv; then cc $I -DP="\"$P/iconv.c\"" -o ti "$P/test-iconv.c" -liconv || exit 1; fi
if has snappy; then cc $I -DP="\"$P/snappy.c\"" -o ts "$P/test-snappy.c" || exit 1; fi
if has krb5; then cc $I -o tk "$P/test-krb5.c" "$F/libgcrypt.20.dylib" -framework Kerberos -Wl,-rpath,"$F" || exit 1; fi
pid_posix=; pid_iconv=; pid_snappy=; pid_krb5=; pid_gnutls=
if has posix; then
  mkdir -p d
  { cc $I -DP="\"$P/posix.c\"" -o tp "$P/test-posix.c" && ./tp d > posix.out 2>&1; st=$?; chmod 755 d/none 2>/dev/null || true; exit $st; } &
  pid_posix=$!
fi
if has iconv; then ./ti > iconv.out 2>&1 & pid_iconv=$!; fi
if has snappy; then ./ts "$F/libsnappy.1.2.2.dylib" > snappy.out 2>&1 & pid_snappy=$!; fi
if has krb5; then ./tk "$W/kt.bin" "$K/krb-816.keytab" > krb5.out 2>&1 & pid_krb5=$!; fi
if has gnutls; then
  { sh "$P/mkkeys.sh" "$W/keys" && ./tg "$F/libgnutls.30.dylib" --rsa-suite && ls "$K"/*.p12 "$K"/*.key "$K"/*.p8 "$W"/keys/* 2>/dev/null | xargs -P 5 -n 5 ./tg "$F/libgnutls.30.dylib"; } > gnutls.out 2>&1 &
  pid_gnutls=$!
fi
rc=0
if [ -n "$pid_iconv" ]; then
  if [ "$want_all" -eq 1 ]; then wait "$pid_iconv" || true; else wait "$pid_iconv" || rc=1; fi
fi
if [ -n "$pid_snappy" ]; then wait "$pid_snappy" || rc=1; fi
if [ -n "$pid_krb5" ]; then wait "$pid_krb5" || rc=1; fi
if [ -n "$pid_gnutls" ]; then wait "$pid_gnutls" || rc=1; fi
if [ -n "$pid_posix" ]; then wait "$pid_posix" || rc=1; fi
for t in $tests; do echo "== $t"; tail -${LINES_EACH:-6} "$t.out" | cut -c1-200; done
exit "$rc"
