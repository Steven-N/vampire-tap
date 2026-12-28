#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Installs a release of vamptap.
#
#   curl -fsSL https://raw.githubusercontent.com/Steven-N/vampire-tap/main/install.sh | sh
#   VAMPTAP_VERSION=v0.2.0 sh install.sh
#
# On a Mac it puts the app in ~/Applications, elsewhere the program in ~/.local/lib/vamptap; and a link to it in
# ~/.local/bin. VAMPTAP_HOME and VAMPTAP_DIR name other places. With VAMPTAP_LINKS=1 there are links for
# tshark, capinfos, editcap and the other programs as well; they would hide the ones of an installed Wireshark.
set -eu

REPO=${VAMPTAP_REPO:-Steven-N/vampire-tap}
DIR=${VAMPTAP_DIR:-$HOME/.local/bin}
[ "$(uname -s)" = Darwin ] && usual=$HOME/Applications || usual=$HOME/.local/lib
HOME_DIR=${VAMPTAP_HOME:-$usual}
VERSION=${VAMPTAP_VERSION:-latest}

die() { printf 'vamptap install: %s\n' "$*" >&2; exit 1; }

case "$(uname -sm)" in
  "Darwin arm64") target=macos-arm64 ;;
  "Darwin x86_64") target=macos-x86_64 ;;
  "Linux x86_64") target=linux-x86_64 ;;
  "Linux aarch64") target=linux-arm64 ;;
  *) die "there is no release for $(uname -sm). Build it from source instead." ;;
esac

if [ "$(uname -s)" = Darwin ] && command -v sw_vers >/dev/null 2>&1; then
  macos_ver=$(sw_vers -productVersion 2>/dev/null || true)
  macos_major=${macos_ver%%.*}
  case "$macos_ver" in
    *.*) macos_rest=${macos_ver#*.}; macos_minor=${macos_rest%%.*} ;;
    *) macos_minor=0 ;;
  esac
  case "$macos_major:$macos_minor" in
    *[!0-9:]*) ;;
    *)
      if [ -n "$macos_major" ] && [ -n "$macos_minor" ]; then
        if [ "$macos_major" -lt 14 ] || { [ "$macos_major" -eq 14 ] && [ "$macos_minor" -lt 4 ]; }; then
          die "Vampire Tap requires macOS 14.4 or newer (this Mac is running macOS $macos_ver)."
        fi
      fi
      ;;
  esac
fi

if [ "$VERSION" = latest ]; then
  url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest") || die "could not find the latest release of $REPO"
  VERSION=${url##*/}
  [ "$VERSION" != releases ] || die "$REPO has no releases yet"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
archive=vamptap-${VERSION#v}-$target.tar.gz
base=https://github.com/$REPO/releases/download/$VERSION
printf 'Downloading vamptap %s for %s...\n' "$VERSION" "$target"
curl -fsSL "$base/$archive" -o "$work/$archive" || die "could not download $base/$archive"
curl -fsSL "$base/$archive.sha256" -o "$work/sums" || die "could not download $base/$archive.sha256"

want=$(awk -v f="$archive" '$2 == f { print $1; exit }' "$work/sums")
if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$work/$archive"); else got=$(shasum -a 256 "$work/$archive"); fi
[ -n "$want" ] && [ "$want" = "${got%% *}" ] || die "the checksum of $archive is wrong"

mkdir "$work/new" "$work/old"
tar -xzf "$work/$archive" -C "$work/new"
mkdir -p "$DIR" "$HOME_DIR"
if [ -d "$work/new/Vampire Tap.app" ]; then place="$HOME_DIR/Vampire Tap.app" bin=Contents/MacOS new="$work/new/Vampire Tap.app"
else place=$HOME_DIR/vamptap bin=bin new=$(ls -d "$work"/new/vamptap-*); fi
[ -x "$new/$bin/vamptap" ] || die "$archive has no program in it"
# Only an earlier vamptap is ever replaced.
if [ -e "$place" ]; then
  [ -x "$place/$bin/vamptap" ] || die "$place is in the way and is not a vamptap"
  mv "$place" "$work/old/"
fi
mv "$new" "$place"
ln -sf "$place/$bin/vamptap" "$DIR/vamptap"
if [ -x "$place/$bin/vamptap-dumpcap" ]; then
  ln -sf "$place/$bin/vamptap-dumpcap" "$DIR/vamptap-dumpcap"
fi
if [ -n "${VAMPTAP_LINKS:-}" ]; then
  for f in "$place/$bin"/*; do [ ! -L "$f" ] || ln -sf "$f" "$DIR/${f##*/}"; done
  if [ -x "$place/$bin/vamptap-dumpcap" ]; then
    ln -sf "$place/$bin/vamptap-dumpcap" "$DIR/dumpcap"
  fi
fi
printf 'Installed vamptap %s in %s\n' "$VERSION" "$place"
if [ "$(uname -s)" = Linux ] && [ -x "$place/$bin/vamptap-dumpcap" ]; then
  printf 'For non-root live capture: sudo setcap cap_net_raw,cap_net_admin=eip %s\n' "$place/$bin/vamptap-dumpcap"
fi
case ":$PATH:" in
  *":$DIR:"*) ;;
  *) printf 'Add it to your PATH:\n  export PATH="%s:$PATH"\n' "$DIR" ;;
esac
