# cenv: Wireshark 5.0.1's C, ready to be read as syntax trees

3,183 C files parse with clang for a 32-bit target without a system: all of Wireshark's own C that the official macOS
app ships (2,361 files) and the parts of its libraries that it reaches (822 files). **No file fails.**

    ./ast.sh epan/proto.c        clang's JSON tree on standard output
    ./ast.sh -c epan/proto.c     only: does it parse?
    ./ast.sh -l epan/proto.c     offset and size of every struct member (the tree does not have them)
    ./ast.sh -p epan/proto.c     the preprocessed text
    ./ast.sh -n epan/proto.c     the clang command

## What is here

This folder has what was written by hand. `sh port/all.sh` copies it to `$VT_REF/cenv` and makes the rest there.

| | |
|---|---|
| `include/` | small libc and POSIX headers with macOS's values. `glib-2.0` and `libs` are added by `tools/mklibheaders.sh` |
| `overlay/` | stands in for files of Wireshark: `wsutil/plugins.c` (plugins are built in), `wsutil/version_info.c`. `overlay.yaml`, `wide/` and `widegen/` are added by `tools/mkwide.sh`: Wireshark's sources with a `long` of 8 bytes |
| `units.lib` | the files of the libraries that Wireshark reaches, with clang options. Found once by reading every tree, and kept as a list |
| `window.c` | includes every header that the window needs places of members from (`c2blood layout`) |
| `tools/port/` | C for functions of GnuTLS, Kerberos, iconv, snappy and POSIX that Wireshark calls and that are not translated from the original |
| `tools/patches/` | small changes to Wireshark and the libraries |

and what is made in `$VT_REF/cenv`:

| | |
|---|---|
| `units.txt` | one line per C file: unit id, library, extra clang options, with tabs between. The id is a path under `gen/`, `../src/` or `lib/`, looked up in that order |
| `gen/` | what Wireshark's build writes: `config.h`, scanners, parsers, `dissectors.c` and so on |
| `libcfg/`, `flags/` | the `config.h` and the clang options of each library for this target |
| `lib/`, `dl/` | the libraries' sources and the archives they came from |

## The scripts

`tools/all.sh` runs them in this order, in about three minutes. It needs clang, flex, bison, python3 (only for Wireshark's own
generators) and Apple's SDK (the Kerberos headers come from there).

| script | what it does |
|---|---|
| `unpack.sh` | downloads what `tools/sources.txt` lists, checks the sha256, unpacks, applies `tools/patches/` |
| `mkconfig.sh` | `config.h` and `ws_version.h`; `tools/config.on` names the features of the official build |
| `mklibheaders.sh` | public headers of the libraries |
| `mkflags.sh` | `flags/`, with the paths of this machine. `__FILE__` gives the same short paths as in the official build |
| `gen.sh` | Wireshark's generated sources |
| `mkwide.sh` | writes `long long` where Wireshark says `long` (`port widen`) |
| `mklibunits.sh` | config headers, options and candidate units of the libraries (`units.lib.all`) |
| `mkunits.sh` | `units.txt` |
| `check.sh` | does every unit parse? |

`tools/put.sh` moves each changed file into place, so that others can read the folder meanwhile. `tools/strict.sh` turns on clang's
warnings about wrong prototypes, as a second look at the headers written by hand. `overlay/plugins.c` is made by
`overlay/make-plugins.sh` from Wireshark's own file and the list `plug2.lst`; `all.sh` does not run it.

`tools/strict.sh` finds two lines in all 3,183 files besides harmless macro warnings: libsmi's `parser-sming.y`, 2164 and 2165,
puts an `int` into a pointer. That is libsmi's own code.

## The target

`wasm32-unknown-unknown`: `int`, `long`, `size_t` and pointers have 4 bytes, `long long`, `time_t` and `off_t` 8, `char` is
signed. This differs from the real Mac in ways that code can see:

- `long` has 4 bytes, not 8. Where that would change results it is repaired: Wireshark's own sources, libssh and libsmi are read
  with `long long` in its place (`port widen`), and patches keep 8 bytes in Lua (`string.pack` with `l`, `L`, `T`, `s`). The other
  libraries were searched for it; nothing else changes a result. What stays: `collectgarbage("count")` in Lua says less.
- Pointers and `size_t` have 4 bytes. Three places use such a size as a number (HDFS, ELF, Lua's `Struct` with `T`), and `tvb_memcpy` and
  `tvb_memdup` refuse a negative length only when it is 8 bytes wide: `tools/patches/wireshark.patch` gives all of them the Mac's 8.
- `long double` has 16 bytes here and 8 on the Mac. Read it as a plain `double`. Only 5 units have it.
- Hash tables keyed by pointers may list their entries in another order.
- LZ4 and gzip files have the same bytes as on the Mac: a patch gives LZ4 its 64-bit steps, and zlib-ng writes "macOS" in the header.
- Codec arithmetic in `float` may differ in the last bits from the shipped builds, which use NEON.

## Reading clang's JSON

- `file` and `line` are left out when they have not changed since the last printed place. Do not count the `file` inside
  `includedFrom`.
- A missing child is `{}`. There is no newline after the last brace.
- `OffsetOfExpr` does not say which member. `include/stddef.h` therefore wraps `__builtin_offsetof` in `sizeof(char[__builtin_offsetof(t, m) + 1]) - 1` so Clang folds it to a constant integer.
- A record declared inside `sizeof` or `offsetof` is not in the tree at all. Three files had one; `tools/patches/` gives it a
  name (glib `gvariant-serialiser.c`, libpcap `sf-pcap.c` and `sf-pcapng.c`).
- The size of an array of variable length is not in the tree, only its text in the type (`uint16_t[(len + 1) / 2]`). Two files of
  libgcrypt (`sntrup761.c`, `mceliece6688128f.c`) had such sizes; `tools/patches/` writes `alloca` there. `clang -Wvla` finds them.
- The values of `#pragma pack` and `aligned`, and the text of `asm`, are missing. Use `ast.sh -l`.
- C99 `inline`: if any declaration in the file lacks `inline` or says `extern`, the function is visible outside. So it is for
  `tvb_captured_length`, `dissector_table_supports_decode_as` and `dissector_table_allow_decode_as_internal`.
  With a `GNUInlineAttr` child it is the other way round: `extern inline` is a copy for that file only (libgcrypt's
  `_gcry_mpih_*`, in 27 units; `mpi-inline.c`, which would hold the public copies, is not needed and not a unit).
- Trees are large: 124.5 GB for all units, 90.7 million nodes, 2.3 GB for `packet-nr-rrc.c` alone. Read them from a pipe.
  Clang needs 0.2 s for `packet-dns.c`, 0.4 s for `proto.c`, 3.8 s for `packet-nr-rrc.c`.
