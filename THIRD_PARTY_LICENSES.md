# Third-Party Licenses

Vampire Tap translates Wireshark 5.0.1 and the portions of its 25 supporting C libraries used by the dissection and capture engine into Blood under `src/ws/`.

## Combined Work License (`GPL-3.0-or-later`)

Individual source files in Vampire Tap and Wireshark 5.0.1 are licensed under `GPL-2.0-or-later` (see [LICENSES/GPL-2.0-or-later.txt](LICENSES/GPL-2.0-or-later.txt)). Because the combined work includes translated components under `GPL-3.0-or-later` (`bcg729`) and `Apache-2.0` (`libmaxminddb`, `opencore-amr`), which are compatible with GPLv3 but not GPLv2-only, the combined Vampire Tap distribution as a whole is licensed under **GPL-3.0-or-later** (see [LICENSE](LICENSE)).

All translated upstream libraries retain their original copyright notices, license texts, and required `NOTICE` attributions verbatim in [`LICENSES/`](LICENSES/).

## Wireshark

| Project | Version | License (SPDX) | Upstream URL | License File |
|---|---|---|---|---|
| Wireshark | 5.0.1 | `GPL-2.0-or-later` | https://www.wireshark.org | [LICENSES/GPL-2.0-or-later.txt](LICENSES/GPL-2.0-or-later.txt) |

## Translated Third-Party Libraries (25)

| Library | Version | License (SPDX) | Upstream URL | License / Notice File(s) |
|---|---|---|---|---|
| bcg729 | 1.1.1 | `GPL-3.0-or-later` | https://gitlab.linphone.org/BC/public/bcg729 | [bcg729-LICENSE.txt](LICENSES/bcg729-LICENSE.txt) |
| Brotli | 1.2.1 | `MIT` | https://github.com/google/brotli | [brotli-LICENSE.txt](LICENSES/brotli-LICENSE.txt) |
| c-ares | 1.34.9 | `MIT` | https://c-ares.org | [c-ares-LICENSE.txt](LICENSES/c-ares-LICENSE.txt) |
| GLib | 2.88.3 | `LGPL-2.1-or-later` | https://gitlab.gnome.org/GNOME/glib | [glib-LICENSE.txt](LICENSES/glib-LICENSE.txt) |
| Libgcrypt | 1.12.4 | `LGPL-2.1-or-later` (selected files `MIT` / `BSD-3-Clause`) | https://gnupg.org/software/libgcrypt/ | [libgcrypt-LICENSE.txt](LICENSES/libgcrypt-LICENSE.txt) |
| Libgpg-error | 1.61 | `LGPL-2.1-or-later` | https://gnupg.org/software/libgpg-error/ | [libgpg-error-LICENSE.txt](LICENSES/libgpg-error-LICENSE.txt) |
| libilbc | 2.0.2 | `BSD-3-Clause` | https://github.com/TimothyGu/libilbc | [libilbc-LICENSE.txt](LICENSES/libilbc-LICENSE.txt) |
| libmaxminddb | 1.12.2 | `Apache-2.0` | https://github.com/maxmind/libmaxminddb | [libmaxminddb-LICENSE.txt](LICENSES/libmaxminddb-LICENSE.txt), [libmaxminddb-NOTICE.txt](LICENSES/libmaxminddb-NOTICE.txt) |
| libpcap | 1.10.1 | `BSD-3-Clause` | https://www.tcpdump.org | [libpcap-LICENSE.txt](LICENSES/libpcap-LICENSE.txt) |
| libsmi | 0.4.8 | `TCL` (Tcl/Tk BSD-style) | https://www.ibr.cs.tu-bs.de/projects/libsmi/ | [libsmi-LICENSE.txt](LICENSES/libsmi-LICENSE.txt) |
| libssh | 0.12.2 | `LGPL-2.1-or-later` (selected files `LGPL-2.1-only`) | https://www.libssh.org | [libssh-LICENSE.txt](LICENSES/libssh-LICENSE.txt) |
| libxml2 | 2.15.3 | `MIT` | https://gitlab.gnome.org/GNOME/libxml2 | [libxml2-LICENSE.txt](LICENSES/libxml2-LICENSE.txt) |
| Lua | 5.5.1 | `MIT` | https://www.lua.org | [lua-LICENSE.txt](LICENSES/lua-LICENSE.txt) |
| LZ4 | 1.10.0 | `BSD-2-Clause` | https://lz4.org | [lz4-LICENSE.txt](LICENSES/lz4-LICENSE.txt) |
| nghttp2 | 1.71.0 | `MIT` | https://nghttp2.org | [nghttp2-LICENSE.txt](LICENSES/nghttp2-LICENSE.txt) |
| nghttp3 | 1.19.0 | `MIT` | https://nghttp2.org/nghttp3/ | [nghttp3-LICENSE.txt](LICENSES/nghttp3-LICENSE.txt) |
| opencore-amr | 0.1.6 | `Apache-2.0` | https://sourceforge.net/projects/opencore-amr/ | [opencore-amr-LICENSE.txt](LICENSES/opencore-amr-LICENSE.txt), [opencore-amr-NOTICE.txt](LICENSES/opencore-amr-NOTICE.txt) |
| Opus | 1.5.2 | `BSD-3-Clause` | https://opus-codec.org | [opus-LICENSE.txt](LICENSES/opus-LICENSE.txt) |
| PCRE2 | 10.47 | `BSD-3-Clause WITH PCRE2-exception` | https://www.pcre.org | [pcre2-LICENSE.txt](LICENSES/pcre2-LICENSE.txt) |
| SBC | 2.1 | `LGPL-2.1-or-later` | https://git.kernel.org/pub/scm/bluetooth/sbc.git | [sbc-LICENSE.txt](LICENSES/sbc-LICENSE.txt) |
| SpanDSP | 0.0.6 | `LGPL-2.1-only` | https://www.soft-switch.org | [spandsp-LICENSE.txt](LICENSES/spandsp-LICENSE.txt) |
| SpeexDSP | 1.2.1 | `BSD-3-Clause` | https://www.speex.org | [speexdsp-LICENSE.txt](LICENSES/speexdsp-LICENSE.txt) |
| xxHash | 0.8.3 | `BSD-2-Clause` | https://xxhash.com | [xxhash-LICENSE.txt](LICENSES/xxhash-LICENSE.txt) |
| zlib-ng | 2.2.4 | `Zlib` | https://github.com/zlib-ng/zlib-ng | [zlib-ng-LICENSE.txt](LICENSES/zlib-ng-LICENSE.txt) |
| Zstandard | 1.5.7 | `BSD-3-Clause OR GPL-2.0-only` | https://facebook.github.io/zstd/ | [zstd-LICENSE.txt](LICENSES/zstd-LICENSE.txt) |
