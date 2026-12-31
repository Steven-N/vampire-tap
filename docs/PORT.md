# How Wireshark is ported

Wireshark 5.0.1 is 6.5 million lines, 5.4 million of them protocol code. Nobody can retype that. So [`c2blood`](https://github.com/Steven-N/c2blood)
(with Vampire Tap's `port/` preprocessing and LP64 `long` widener) turns Wireshark's C into Blood, function by function, keeping names and comments. What the C stands on (libc,
files, memory, processes, the network) is written by hand in `src/rt`. Wireshark's window is C++ with Qt; ours is written by hand
in `src/gui`. Everything is compared with the real programs.

    Wireshark's C ──clang──▶ syntax tree (JSON) ──c2blood──▶ src/ws/*.blood + image.bin (linked static data & relocations)
                                                                 │ calls
                                    src/rt, src/over (by hand: memory, libc, the system, what is faster or different here)

3,183 C files are translated: all of Wireshark's own that its app for macOS has, and the parts of glib, libgcrypt, GnuTLS's
place holders, libpcap, Lua, PCRE2, libsmi, libssh, zlib, zstd and others that it reaches. Native C/Objective-C glue is limited to
`src/native` (macOS menu bar, dock icon, window geometry and dark mode, file open/drop hooks) and `pkg/audio` (cross-platform audio
output); file dialogs are handled by Blood's `ui.desktop`.

## Where things are

| | |
|---|---|
| `port/src` | LP64 `long`-to-`long long` source widener (`port widen`), a small Blood package of its own |
| `port/cenv` | what makes clang read Wireshark's C without a system: headers, patches, options. See its `README.md` |
| `port/all.sh` | translates and links Wireshark's source into `src/ws`, `image.bin.gz`, and `at_of.blood` via `c2blood` |
| `port/upgrade.sh` | isolated Wireshark upgrade & CVE triage pipeline (`--to <VERSION>`, `--dry-run`, `--keep-going`, `--apply`); also driven by `.github/workflows/port-wireshark.yml` |
| `src/ws/` | translated code. **Never edit it**: fix `c2blood` or `port/`, or write the function by hand in `src/rt` or `src/over` |
| `src/rt/` | the machine (`rt.Cx`) and libc |
| `src/over/` | functions of Wireshark's that are written by hand: starting programs, filters on all processor cores |
| `src/gui/desk/` | the library's side of the window |
| `src/gui/` | the window |
| `src/*.blood` | `vamptap fast`: the quick command line of the first version, for the most common protocols |
| `share/vamptap/image.bin.gz` | linked static `.ro`/`.rw` data and relocations of all translated C units (protocols register at startup via `epan_init`) |
| `port/profile.proftext.gz` | portable LLVM text profile of a run over a few hundred captures, indexed by the host's `llvm-profdata` |
| `docs/LEDGER.md` | what Wireshark can do, what we have, and how it was compared |

## Translating again

    sh port/all.sh                      # from nothing: 15 minutes, 3 GB of disk (requires `c2blood` on PATH or C2BLOOD=...)
    sh port/all.sh epan/tvbuff.c        # one file again, after a change to c2blood or patches
    sh port/all.sh link                 # after a change to a function written by hand that C calls
    sh port/upgrade.sh --to 5.0.2 --dry-run   # triage a new Wireshark release in an isolated work directory

It uses a local cache directory (default `~/Library/Caches/vampire-tap`) and needs `c2blood`, clang, flex, bison, and python3 for Wireshark's own generators. You can also trigger `.github/workflows/port-wireshark.yml` in GitHub Actions with a target Wireshark version to run `c2blood` + `port/upgrade.sh`, upload `upgrade-report.md` and logs, and open or update a draft PR on `port/wireshark-<version>`. The result is the same
files, byte for byte, as the ones that are kept here.

## The machine

Translated code runs on a flat memory of 32-bit addresses, like WebAssembly's.

- `rt.Cx` is one machine: its memory, its shadow stack, the exception that is on its way.
- A C pointer is a `u32`, an address in `c.m`. `NULL` is 0. The memory covers every address of 32 bits, so nothing can read or
  write outside it; the system gives a page only when something is written to it.
- `int`, `size_t` and pointers have 4 bytes, `long long` and `time_t` 8, `char` is signed. Where Wireshark says `long` it gets
  8 bytes, as on a Mac (`port widen`).
- Integers have their C type (`i8` to `u64`), `double` is `f64`. Every function is `@overflow(wrap)`.
- C locals are Blood locals. Those whose address is taken, and arrays and structs, live on the shadow
  stack: `let fp = c.enter(48u32)` at the start, `c.leave(fp)` before every return.
- `image.bin` stores the linked static `.ro` and `.rw` data of all translated C units together with their static relocations
  (built by `c2blood link` and mapped into `rt.Cx` at startup). C constructors and protocol registration run at startup via
  `run_constructors` and `epan_init`, and OS resources (files, sockets, times) are queried from `rt.Os` as needed.

Every C function looks like this, translated or written by hand:

    @overflow(wrap)
    pub fn rt.Cx.tvb_get_ntohs(mut c: rt.Cx, tvb: u32, offset: i32) -> u16 needs { rt.World } fails { rt.Thrown } { .. }

- `extern` functions are methods of `rt.Cx`, called `c.tvb_get_ntohs(tvb, offset)?`. `static` ones are plain functions in the
  namespace of their file.
- `rt.Thrown` carries C non-local jumps (`setjmp`/`longjmp`, including Wireshark's real `epan/except.c` `TRY`/`CATCH`/`CLEANUP` machinery) and `exit()`. The link step finds out
  which functions can throw, and only those say `fails`.
- `rt.Os` is the service for the outside world. Only `src/rt` and `src/over` use it.
- Variadic functions take a last argument `va: u32`, the address of 8-byte slots, one for each argument.
- A pointer to a function is a number. `src/ws/call*.blood` has the table.
- **By hand beats translated:** the link step leaves out every C function for which `src/rt`, `src/over` or `src/gui/desk` has a
  `pub fn rt.Cx.<same name>`.

## The window

The library works on a thread of its own, the desk (`src/gui/desk/desk.blood`). The window sends it questions (`ask.blood`: this file,
this filter, these lines, this report) and never waits: it draws what it has, and what the desk tells it (`data.blood`) when it
comes. A new question of the same kind puts an old one aside.

Filters and sorting run on all processor cores: the desk makes copies of its process (`fork`), each takes a part of the
packets, and the answers come back through pipes (`src/over/many.blood`). `VAMPTAP_CORES=1` turns that off.

## What differs from the real program, on purpose or because it must

- Wireshark's official build for Apple's processors joins `a * b + c` into one step with one rounding. We round twice, like its
  build for Intel processors. In the 8,030 captures of the comparison that changed a last digit in two of 1.3 million packets.
- Plugins compiled for Wireshark (`.so`) cannot be loaded: they are machine code for another program. The ones that come with
  Wireshark are built in. Plugins in Lua work.
- `idl2wrs`, a script for developers of CORBA protocols, is not here.
