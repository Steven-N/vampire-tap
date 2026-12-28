#!/bin/sh
# mkkeys.sh: generates synthetic RSA/EC/Ed25519 keys, certs, and PKCS#12 bundles
# for test-gnutls.c into the directory given as $1 (so no private keys are committed).
set -eu

D="${1:?usage: mkkeys.sh OUTDIR}"
mkdir -p "$D"
OSSL="${OPENSSL:-openssl}"

# OpenSSL 3 requires -traditional for PKCS#1 RSA/EC headers and -legacy for RC2/RC4/3DES PBE.
TRAD=""
if "$OSSL" genrsa -traditional 512 >/dev/null 2>&1; then
  TRAD="-traditional"
fi

LEGACY=""
if "$OSSL" pkcs12 -help 2>&1 | grep -q -- '-legacy'; then
  LEGACY="-legacy"
fi

# RSA keys (512, 1024, 1025 [non-byte-aligned], 2048) in PKCS#1, PKCS#8, and encrypted PKCS#8
for bits in 512 1024 1025 2048; do
  "$OSSL" genrsa $TRAD "$bits" > "$D/r$bits.key" 2>/dev/null
  "$OSSL" pkcs8 -topk8 -nocrypt -in "$D/r$bits.key" -out "$D/r$bits.p8" 2>/dev/null
  "$OSSL" pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 2048 \
    -passout pass:secret -in "$D/r$bits.key" -out "$D/r$bits-enc.p8" 2>/dev/null
done
"$OSSL" pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 2048 \
  -passout pass:secret -in "$D/r1024.key" -out "$D/old-enc.key" 2>/dev/null

# EC (P-256) and Ed25519 keys
"$OSSL" ecparam -name prime256v1 -genkey -noout -out "$D/ec.key" 2>/dev/null
"$OSSL" pkcs8 -topk8 -nocrypt -in "$D/ec.key" -out "$D/ec.p8" 2>/dev/null
"$OSSL" genpkey -algorithm ED25519 -out "$D/ed.p8" 2>/dev/null

# Self-signed certs for PKCS#12 packaging
"$OSSL" req -x509 -new -key "$D/r1024.key" -subj "/CN=test-rsa" -days 1 -out "$D/c.pem" 2>/dev/null
"$OSSL" req -x509 -new -key "$D/ec.key" -subj "/CN=test-ec" -days 1 -out "$D/ce.pem" 2>/dev/null

# Modern PKCS#12 bundles
"$OSSL" pkcs12 -export -inkey "$D/r1024.key" -in "$D/c.pem" -passout pass:secret \
  -keypbe aes-128-cbc -certpbe aes-256-cbc -macalg sha256 -iter 2048 -out "$D/aes.p12" 2>/dev/null
"$OSSL" pkcs12 -export -inkey "$D/r1024.key" -in "$D/c.pem" -passout pass:secret \
  -keypbe aes-192-cbc -certpbe des-ede3-cbc -macalg sha256 -iter 2048 -out "$D/des3v2.p12" 2>/dev/null
"$OSSL" pkcs12 -export -inkey "$D/ec.key" -in "$D/ce.pem" -passout pass:secret \
  -macalg sha256 -iter 2048 -out "$D/ec.p12" 2>/dev/null
"$OSSL" pkcs12 -export -inkey "$D/r1024.key" -in "$D/c.pem" -passout pass: \
  -macalg sha256 -iter 2048 -out "$D/empty.p12" 2>/dev/null
"$OSSL" pkcs12 -export -inkey "$D/r1024.key" -in "$D/c.pem" -passout "pass:Zoë€" \
  -macalg sha256 -iter 2048 -out "$D/utf.p12" 2>/dev/null
"$OSSL" pkcs12 -export -inkey "$D/r1024.key" -nocerts -passout pass:secret \
  -macalg sha256 -iter 2048 -out "$D/keyonly.p12" 2>/dev/null
"$OSSL" pkcs12 -export -inkey "$D/r1024.key" -in "$D/c.pem" -passout pass:secret \
  -keypbe NONE -certpbe NONE -macalg sha256 -iter 2048 -out "$D/none.p12" 2>/dev/null

# Legacy PKCS#12 PBE bundles (3DES, RC2-40, RC4-128)
"$OSSL" pkcs12 -export $LEGACY -inkey "$D/r1024.key" -in "$D/c.pem" -passout pass:secret \
  -keypbe pbeWithSHA1And3-KeyTripleDES-CBC -certpbe pbeWithSHA1And3-KeyTripleDES-CBC \
  -macalg sha256 -iter 2048 -out "$D/3des.p12" 2>/dev/null
"$OSSL" pkcs12 -export $LEGACY -inkey "$D/r1024.key" -in "$D/c.pem" -passout pass:secret \
  -keypbe pbeWithSHA1And3-KeyTripleDES-CBC -certpbe pbeWithSHA1And40BitRC2-CBC \
  -macalg sha1 -iter 2048 -out "$D/rc2.p12" 2>/dev/null
"$OSSL" pkcs12 -export $LEGACY -inkey "$D/r1024.key" -in "$D/c.pem" -passout pass:secret \
  -keypbe pbeWithSHA1And40BitRC2-CBC -certpbe pbeWithSHA1And40BitRC2-CBC \
  -macalg sha1 -iter 2048 -out "$D/rc2k.p12" 2>/dev/null
"$OSSL" pkcs12 -export $LEGACY -inkey "$D/r1024.key" -in "$D/c.pem" -passout pass:secret \
  -keypbe pbeWithSHA1And128BitRC4 -certpbe pbeWithSHA1And128BitRC4 \
  -macalg sha1 -iter 2048 -out "$D/rc4.p12" 2>/dev/null
