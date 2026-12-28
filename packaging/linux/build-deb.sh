#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Builds a Debian/Ubuntu .deb package from built binaries in out/ (or an extracted dist/ tarball),
# installing privilege-separated vamptap-dumpcap with setcap cap_net_raw,cap_net_admin=eip in postinst.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
cd "$repo"

VERSION=${VERSION:-$(sed -n 's/^ *version: "\(.*\)",*$/\1/p' package.blood | head -n 1)}
if [ -z "$VERSION" ]; then
    echo "error: could not determine version from package.blood" >&2
    exit 1
fi

if [ -n "${DEB_ARCH:-}" ]; then
    ARCH=$DEB_ARCH
else
    case "$(uname -m)" in
        x86_64|amd64) ARCH=amd64 ;;
        aarch64|arm64) ARCH=arm64 ;;
        *) ARCH=$(uname -m) ;;
    esac
fi

if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "error: dpkg-deb is required to build .deb packages" >&2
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
    # Fallback when standalone vamptap-dumpcap binary is absent: install a dedicated
    # copy so setcap applies only to the capture helper, never to /usr/bin/vamptap.
    SRC_DUMPCAP="$SRC_VAMPTAP"
fi

if [ -z "$SRC_SHARE" ]; then
    SRC_SHARE="$repo/share/vamptap"
fi

ROOT="$TMPDIR_WORK/pkg"
mkdir -p \
    "$ROOT/DEBIAN" \
    "$ROOT/usr/bin" \
    "$ROOT/usr/libexec/vamptap" \
    "$ROOT/usr/libexec/extcap" \
    "$ROOT/usr/share/vamptap" \
    "$ROOT/usr/share/applications" \
    "$ROOT/usr/share/mime/packages" \
    "$ROOT/usr/share/icons/hicolor/scalable/apps" \
    "$ROOT/usr/share/doc/vampire-tap"

install -m 0755 "$SRC_VAMPTAP" "$ROOT/usr/bin/vamptap"
install -m 0755 "$SRC_DUMPCAP" "$ROOT/usr/libexec/vamptap/vamptap-dumpcap"

CLI_LINKS="tshark capinfos captype editcap mergecap reordercap text2pcap randpkt rawshark sharkd dftest mmdbresolve"
for tool in $CLI_LINKS; do
    ln -sf vamptap "$ROOT/usr/bin/$tool"
done
ln -sf ../libexec/vamptap/vamptap-dumpcap "$ROOT/usr/bin/dumpcap"
ln -sf ../libexec/vamptap/vamptap-dumpcap "$ROOT/usr/bin/vamptap-dumpcap"

CATCHERS="androiddump ciscodump randpktdump sshdump udpdump wifidump"
for ext in $CATCHERS; do
    ln -sf ../../bin/vamptap "$ROOT/usr/libexec/extcap/$ext"
done

(cd "$SRC_SHARE" && tar -cf - --exclude=image.bin.gz .) | tar -xf - -C "$ROOT/usr/share/vamptap"
if [ ! -f "$ROOT/usr/share/vamptap/image.bin" ] && [ -f "$repo/share/vamptap/image.bin.gz" ]; then
    if command -v pigz >/dev/null 2>&1; then
        pigz -dc "$repo/share/vamptap/image.bin.gz" > "$ROOT/usr/share/vamptap/image.bin"
    else
        gzip -dc "$repo/share/vamptap/image.bin.gz" > "$ROOT/usr/share/vamptap/image.bin"
    fi
fi

install -m 0644 "$here/vampire-tap.desktop" "$ROOT/usr/share/applications/vampire-tap.desktop"
install -m 0644 "$here/vampire-tap-mime.xml" "$ROOT/usr/share/mime/packages/vampire-tap.xml"
install -m 0644 "$repo/assets/icon.svg" "$ROOT/usr/share/icons/hicolor/scalable/apps/vampire-tap.svg"
install -m 0644 "$repo/LICENSE" "$ROOT/usr/share/doc/vampire-tap/copyright"
install -m 0644 "$repo/README.md" "$ROOT/usr/share/doc/vampire-tap/README.md"
install -m 0644 "$repo/THIRD_PARTY_LICENSES.md" "$ROOT/usr/share/doc/vampire-tap/THIRD_PARTY_LICENSES.md"
cp -R "$repo/LICENSES" "$ROOT/usr/share/doc/vampire-tap/LICENSES"

INSTALLED_SIZE=$(du -sk "$ROOT/usr" | awk '{print $1}')

cat > "$ROOT/DEBIAN/control" <<EOF
Package: vampire-tap
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Installed-Size: $INSTALLED_SIZE
Depends: libc6, libcap2-bin
Recommends: xdg-utils
Maintainer: Steven Neville <steven44121@gmail.com>
Homepage: https://github.com/Steven-N/vampire-tap
Description: Network capture viewer and protocol analyzer
 Vampire Tap is a fast network capture viewer and protocol analyzer
 powered by a Wireshark-compatible dissection engine with native
 Linux AF_PACKET live capture and privilege-separated dumpcap.
EOF

cat > "$ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -eu
case "${1:-}" in
    configure)
        if command -v setcap >/dev/null 2>&1 && [ -f /usr/libexec/vamptap/vamptap-dumpcap ]; then
            setcap cap_net_raw,cap_net_admin=eip /usr/libexec/vamptap/vamptap-dumpcap || true
        fi
        if command -v update-mime-database >/dev/null 2>&1; then
            update-mime-database /usr/share/mime || true
        fi
        if command -v update-desktop-database >/dev/null 2>&1; then
            update-desktop-database /usr/share/applications || true
        fi
        if command -v gtk-update-icon-cache >/dev/null 2>&1; then
            gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
        fi
        ;;
esac
EOF
chmod 0755 "$ROOT/DEBIAN/postinst"

cat > "$ROOT/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -eu
case "${1:-}" in
    remove|purge)
        if command -v update-mime-database >/dev/null 2>&1; then
            update-mime-database /usr/share/mime || true
        fi
        if command -v update-desktop-database >/dev/null 2>&1; then
            update-desktop-database /usr/share/applications || true
        fi
        if command -v gtk-update-icon-cache >/dev/null 2>&1; then
            gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
        fi
        ;;
esac
EOF
chmod 0755 "$ROOT/DEBIAN/postrm"

mkdir -p "$repo/dist"
OUT_DEB="$repo/dist/vampire-tap_${VERSION}_${ARCH}.deb"
if dpkg-deb --help 2>&1 | grep -q -- '--root-owner-group'; then
    dpkg-deb --root-owner-group --build "$ROOT" "$OUT_DEB"
else
    dpkg-deb --build "$ROOT" "$OUT_DEB"
fi

(cd "$repo/dist" && { sha256sum "$(basename "$OUT_DEB")" 2>/dev/null || shasum -a 256 "$(basename "$OUT_DEB")"; } > "$(basename "$OUT_DEB").sha256")
echo "$OUT_DEB"
