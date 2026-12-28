#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Builds a Fedora/RHEL/openSUSE .rpm package from built binaries in out/ (or dist/)
# using packaging/linux/vampire-tap.spec with %post setcap on vamptap-dumpcap.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
cd "$repo"

VERSION=${VERSION:-$(sed -n 's/^ *version: "\(.*\)",*$/\1/p' package.blood | head -n 1)}
if [ -z "$VERSION" ]; then
    echo "error: could not determine version from package.blood" >&2
    exit 1
fi

if ! command -v rpmbuild >/dev/null 2>&1; then
    echo "error: rpmbuild is required to build .rpm packages" >&2
    exit 1
fi

TMPDIR_WORK=$(mktemp -d)
trap 'rm -rf "$TMPDIR_WORK"' EXIT

SRC_VAMPTAP=""
SRC_DUMPCAP=""
SRC_SHARE=""

if [ -x "$repo/out/vamptap" ]; then
    SRC_VAMPTAP="$repo/out/vamptap"
    if [ -x "$repo/out/vamptap-dumpcap" ]; then
        SRC_DUMPCAP="$repo/out/vamptap-dumpcap"
    fi
elif ls "$repo"/dist/vamptap-*-linux-*.tar.gz >/dev/null 2>&1; then
    TARBALL=$(ls -t "$repo"/dist/vamptap-*-linux-*.tar.gz | head -n 1)
    mkdir -p "$TMPDIR_WORK/dist-extract"
    tar -xzf "$TARBALL" -C "$TMPDIR_WORK/dist-extract"
    EXTRACT_ROOT=$(find "$TMPDIR_WORK/dist-extract" -mindepth 1 -maxdepth 1 -type d | head -n 1)
    if [ -x "$EXTRACT_ROOT/bin/vamptap" ]; then
        SRC_VAMPTAP="$EXTRACT_ROOT/bin/vamptap"
    fi
    if [ -x "$EXTRACT_ROOT/libexec/vamptap/vamptap-dumpcap" ]; then
        SRC_DUMPCAP="$EXTRACT_ROOT/libexec/vamptap/vamptap-dumpcap"
    elif [ -x "$EXTRACT_ROOT/bin/vamptap-dumpcap" ]; then
        SRC_DUMPCAP="$EXTRACT_ROOT/bin/vamptap-dumpcap"
    fi
    if [ -d "$EXTRACT_ROOT/share/vamptap" ]; then
        SRC_SHARE="$EXTRACT_ROOT/share/vamptap"
    fi
fi

if [ -z "$SRC_VAMPTAP" ] || [ ! -x "$SRC_VAMPTAP" ]; then
    echo "error: out/vamptap (or dist/vamptap-*-linux-*.tar.gz) not found; run 'sh make.sh' first" >&2
    exit 1
fi

if [ -z "$SRC_DUMPCAP" ]; then
    SRC_DUMPCAP="$SRC_VAMPTAP"
fi

if [ -z "$SRC_SHARE" ]; then
    SRC_SHARE="$repo/share/vamptap"
fi

STAGE="$TMPDIR_WORK/stage"
TOPDIR="$TMPDIR_WORK/rpmbuild"
mkdir -p \
    "$TOPDIR/BUILD" "$TOPDIR/RPMS" "$TOPDIR/SOURCES" "$TOPDIR/SPECS" "$TOPDIR/SRPMS" \
    "$STAGE/usr/bin" \
    "$STAGE/usr/libexec/vamptap" \
    "$STAGE/usr/libexec/extcap" \
    "$STAGE/usr/share/vamptap" \
    "$STAGE/usr/share/applications" \
    "$STAGE/usr/share/mime/packages" \
    "$STAGE/usr/share/icons/hicolor/scalable/apps" \
    "$STAGE/usr/share/doc/vampire-tap"

install -m 0755 "$SRC_VAMPTAP" "$STAGE/usr/bin/vamptap"
install -m 0755 "$SRC_DUMPCAP" "$STAGE/usr/libexec/vamptap/vamptap-dumpcap"

CLI_LINKS="tshark capinfos captype editcap mergecap reordercap text2pcap randpkt rawshark sharkd dftest mmdbresolve"
for tool in $CLI_LINKS; do
    ln -sf vamptap "$STAGE/usr/bin/$tool"
done
ln -sf ../libexec/vamptap/vamptap-dumpcap "$STAGE/usr/bin/dumpcap"
ln -sf ../libexec/vamptap/vamptap-dumpcap "$STAGE/usr/bin/vamptap-dumpcap"

CATCHERS="androiddump ciscodump randpktdump sshdump udpdump wifidump"
for ext in $CATCHERS; do
    ln -sf ../../bin/vamptap "$STAGE/usr/libexec/extcap/$ext"
done

(cd "$SRC_SHARE" && tar -cf - --exclude=image.bin.gz .) | tar -xf - -C "$STAGE/usr/share/vamptap"
if [ ! -f "$STAGE/usr/share/vamptap/image.bin" ] && [ -f "$repo/share/vamptap/image.bin.gz" ]; then
    if command -v pigz >/dev/null 2>&1; then
        pigz -dc "$repo/share/vamptap/image.bin.gz" > "$STAGE/usr/share/vamptap/image.bin"
    else
        gzip -dc "$repo/share/vamptap/image.bin.gz" > "$STAGE/usr/share/vamptap/image.bin"
    fi
fi

install -m 0644 "$here/vampire-tap.desktop" "$STAGE/usr/share/applications/vampire-tap.desktop"
install -m 0644 "$here/vampire-tap-mime.xml" "$STAGE/usr/share/mime/packages/vampire-tap.xml"
install -m 0644 "$repo/assets/icon.svg" "$STAGE/usr/share/icons/hicolor/scalable/apps/vampire-tap.svg"
install -m 0644 "$repo/LICENSE" "$STAGE/usr/share/doc/vampire-tap/LICENSE"
install -m 0644 "$repo/README.md" "$STAGE/usr/share/doc/vampire-tap/README.md"
install -m 0644 "$repo/THIRD_PARTY_LICENSES.md" "$STAGE/usr/share/doc/vampire-tap/THIRD_PARTY_LICENSES.md"
cp -R "$repo/LICENSES" "$STAGE/usr/share/doc/vampire-tap/LICENSES"

rpmbuild -bb \
    --define "_topdir $TOPDIR" \
    --define "_vt_version $VERSION" \
    --define "_vt_stage $STAGE" \
    "$here/vampire-tap.spec"

RPM_FILE=$(find "$TOPDIR/RPMS" -name '*.rpm' -type f | head -n 1)
if [ -z "$RPM_FILE" ] || [ ! -f "$RPM_FILE" ]; then
    echo "error: rpmbuild did not produce an .rpm file" >&2
    exit 1
fi

mkdir -p "$repo/dist"
OUT_RPM="$repo/dist/$(basename "$RPM_FILE")"
cp "$RPM_FILE" "$OUT_RPM"
(cd "$repo/dist" && { sha256sum "$(basename "$OUT_RPM")" 2>/dev/null || shasum -a 256 "$(basename "$OUT_RPM")"; } > "$(basename "$OUT_RPM").sha256")
echo "$OUT_RPM"
