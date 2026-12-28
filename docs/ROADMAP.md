# Vampire Tap Roadmap

This document tracks what is already in Blood, what we can build directly in Vampire Tap (and standalone Blood packages) on unmodified [Blood](https://github.com/anomalyco/blood), and what depends on future releases from upstream `anomalyco/blood`.

## Where Things Stand

- **Codebase in Blood:** 3,674 `.blood` files in the root package (`src/` 3,621 files / 4.14M lines + `tests/` 53 files / 17.1k lines), 6 files across standalone workspace packages (`pkg/audio/`, `pkg/dumpcap/`), and 15 files in `port/src/`.
  - **135,159 lines** of hand-written idiomatic Blood across `src/gui/` (96.9k), `src/*.blood` (`vamptap fast`, 12.8k), `src/rt/` (13.0k), and `src/over/` (12.4k).
  - **4,008,994 lines** of translated Blood (`src/ws/`, 3,195 files) covering all 3,250 Wireshark 5.0.1 protocols, `epan`, `wiretap`, `dfilter`, `wslua`, CLI tools, extcaps, and 822 third-party library units (GLib, libgcrypt, libssh, c-ares, libxml2, PCRE2, Lua 5.5.1, compression libraries, all 7 audio codec libraries + SpeexDSP, and the 6 translated crypto/compat shims).
- **Performance vs Wireshark 5.0.1 (Apple Silicon, 100% SHA-256 identical output):** **1.67×–5.1× faster than Wireshark across all 7 CLI benchmarks** — Startup `0.015s` (`0.26×`), List 100k `0.172s` (`0.42×`), Filter `tcp.port==80&&http` `0.102s` (`0.20×`), Filter `dns` `0.138s` (`0.28×`), Conv TCP 100k `0.156s` (`0.45×`), Details `-V` `0.299s` (`0.60×`), JSON `-T json` `0.363s` (`0.60×`).
- **Remaining shipped C / Objective-C in `src/native/`:** **898 lines** — four hardened macOS `.m` files (799 lines: menu bar, all-window file drop/open, `blood_mac_nswindow` placement + KVO dark mode, dock icon) and four `*_none.c` stubs (99 lines, zero POSIX headers). Audio output now lives in the standalone cross-platform Blood package `pkg/audio/` (CoreAudio, runtime-loaded PipeWire/PulseAudio/ALSA, WASAPI, plus an in-memory test host).
- **Parity:** 8,752 / 8,755 captures (99.97%) and 7,116 / 7,117 CLI runs (99.99%) match Wireshark 5.0.1. Of the 2,719 rows in [LEDGER.md](LEDGER.md), **2,644 are `done` (97.2%)**, 42 `differs`, 11 `not proven`, and 22 `left out`.

## Guiding Principles

1. **Stay on official Blood — do not fork the compiler or `pkg/ui`.** Upstream `anomalyco/blood` ships the compiler, `std`, `ui`, and `ui.desktop` and does not accept external PRs. We build everything we own on unmodified Blood releases and adopt upstream improvements as they land.
2. **Keep `rt.Cx` and translated Wireshark protocols.** The 4 GiB flat-memory sandbox is both the memory-safety boundary and the mechanism that preserves 99.97% Wireshark parity and mechanical security/CVE updates through `port/`.
3. **Zero `dlopen` inside the `rt.Cx` VM.** Loading arbitrary native `.so`/`.dylib` plugins into the process breaks the flat-memory sandbox guarantee. Built-in dissectors and Lua plugins remain the extension model.

---

## Part 1: What We Build Directly (No Upstream Blood Changes Needed)

### Phase 1: Immediate Cleanup, Bug Fixes & macOS Verification — **DONE**
All Phase 1 items are implemented, merged, and verified on `main` (`616/616` GUI + `pkg/audio` tests, `130/130` engine/runtime tests, `86/86` live macOS BPF checks, `16/16` translator stress-tests, `6/6` `vamptap fast` parity):
- Fixed `src/over/many.blood` (`std.os.cpu_count()` + OS thread-count guard preventing `fork(2)` inside multi-threaded `PoolTasks`).
- Deleted 15 GUI FFI symbols total across Phase 1 + `pkg/audio` (29 → 15, switching PNG copy to `ui.desktop.clipboard_write_png` and POSIX pipe/poll/signal helpers to `std`), deleted `_exit` from the engine, and added `VTWIRE` + `image.bin` integrity checks.
- Fixed all 10 quick-win parity bugs (`X-WS-48`, `X-WS-40`, `X-DUMP-36`, `X-RAW-04`, `C-RUN-04`, `X-WS-51`, `P-PAGE-24`, `C-IF-06`, `P-PAGE-40`, `P-PAGE-47`), wired `P-PAGE-64` RSA keyfile verification + interactive password prompt via `secrets_verify_key`, and fixed two live-BPF bugs uncovered during testing (Capture Options extcap `take_text` interior-pointer free + macOS `/dev/bpf*` idle `BIOCSRTIMEOUT` hang).
- Verified 36 live macOS BPF rows via `tests/live_bpf.sh`, updated stale docs/summary counts across `docs/LEDGER.md`, `docs/ui/DESIGN.md`, and `docs/PORT.md`, hardened `src/native/*.m` (`blood_mac_nswindow`, all-window drops, KVO dark-mode observer), added Linux Phase-0 fallbacks (in-window file chooser, `xdg-open`, `lpr`), and hardened `port/run.sh`, `port/all.sh`, `port/cenv/MANIFEST.txt`, and CI translator stress-tests.

---

### Separate Release Track: Apple Developer ID Signing & Notarization
*Decoupled from Phase 1 so Apple Developer account/certificate setup never blocks engineering work.*

**What it changes:**
- Adds Developer ID Application signing (`Vampire Tap.app`), Developer ID Installer signing (`Install ChmodBPF.pkg` / `Uninstall ChmodBPF.pkg`), and `notarytool` notarization + stapling to `make.sh` and GitHub release workflows.

**What it solves:**
- Removes the `xattr -dr com.apple.quarantine` browser-download workaround on macOS and eliminates "unidentified developer" warnings on the ChmodBPF installer.

**Done when:**
- A browser-downloaded macOS archive and its bundled `Install ChmodBPF.pkg` launch cleanly under default Gatekeeper settings with no quarantine workaround.

---

### Phase 2: Wireshark Upgrade Pipeline & Linux Live Capture — **DONE**
All Phase 2 items are implemented, merged, rebuilt, and verified on `main` (`620/620` GUI + `pkg/audio` + `pkg/dumpcap` tests, `139/139` engine/runtime/Linux-capture tests, `86/86` live macOS BPF checks on packed `Vampire Tap.app`, `16/16` translator stress-tests, `8/8` `port/` tests, `6/6` saved parity captures, `dumpcap_split.sh`, `window.sh`, and exact TLS RSA + Kerberos decryption parity against Wireshark 5.0.1):
- **Repeatable Wireshark upgrades (`port/`):** added `port/src/link_cache.blood` (SHA-256 incremental `port link` cache + per-unit diff summaries + `link_tests.blood`), restored reachability pruning (`port/cenv/tools/needed.sh`, exact match keeping 822/1,033 library units) and `wide.lst` generation (`mkwide.sh`, exact 3,479-file match), removed Apple-SDK path assumptions in `port/cenv/tools/*.sh`, and added `port/upgrade.sh` (`--to X.Y.Z`, `--dry-run`, provenance triage report).
- **Crypto shim gaps (`port/cenv/tools/port/` → `src/ws/`):** added Kerberos RFC 8009 AES-SHA2 enctypes 19 (`aes128-cts-hmac-sha256-128`) & 20 (`aes256-cts-hmac-sha384-192`) in `krb5.c` (with constant-time MAC compare and key zeroization, passing all 8 official RFC 8009 Appendix A vectors and 44,124 differential decryptions), and hardened GnuTLS RSA decryption in `gnutls.c` (CRT + RSA blinding + fault check + branchless constant-time PKCS#1 v1.5 unpad + buffer zeroization, passing 87,152 + 1,411 differential RSA checks); delivered into `src/ws/port_krb5.blood` and `src/ws/port_gnutls.blood` with verified live `tshark` parity on `rsasnakeoil2.pcap` and `krb-816.pcap.gz`.
- **Standalone `vamptap-dumpcap` executable (`pkg/dumpcap/`):** emitted zero-UI `out/vamptap-dumpcap` as a separate binary (distinct inode, linking only `libSystem` on macOS / zero GUI or audio deps) with `dumpcap` symlinked to `vamptap-dumpcap`, `src/over/spawn.blood` sibling dispatch, `make.sh`/`install.sh` integration, and `tests/dumpcap_split.sh`.
- **Linux live capture & packaging:** implemented pure-Blood Linux `AF_PACKET` live capture (`src/rt/linux_capture.blood`, `src/over/pcap_linux.blood`, zero-relink dispatch in `src/ws/libpcap_1_10_1_pcap_bpf.blood`, Linux `SIOC*` `ioctl`/`setsockopt`/`recvfrom` in `src/rt/`), real Linux capture-permission probing (`AF_PACKET` + `/proc/self/status` `CapEff`) in `src/gui/desk/interfaces_scan.blood`, `.desktop`/MIME XML/`.deb`/`.rpm` packaging with `setcap` on `vamptap-dumpcap` under `packaging/linux/`, and a Linux CI loopback capture job in `.github/workflows/ci.yml`.
- **Build speed & live progress (`make.sh`):** set `BLOOD_QUERY_CACHE_MB=4096`, `BLOOD_CACHE_MAX_GB=0`, `BLOOD_CPU=-mno-outline`, automatic `.engine` `k2-cache` reset on `src/rt/` changes (avoiding Blood `0.0.24`'s 35+ min stale-memo cliff while keeping `.o` cache warm; full engine rebuild down to ~3m15s), and a 15-second live progress/RSS ticker.

---

### Runtime Performance Initiative (Waves 1–4: Beat Wireshark Across All Workloads) — **DONE**
All four optimization waves (informed by 20 research scouts and controlled A/B benchmarking; one negative experiment, Wave 2A cross-shard `Ptr<[u8;N]>`, was cleanly reverted after measuring a 2.7× regression) are implemented, verified (`620/620` GUI/pkg tests, `190/190` engine tests, `15/15` `port/` tests, `16/16` translator stress-tests, `86/86` live macOS BPF checks, `300/300` corpus differential guard runs, `60/60` forced-parallel corpus checks, `6/6` saved parity, `window.sh`, `dumpcap_split.sh`, TLS RSA & Kerberos parity, and 7/7 SHA-256-exact benchmarks), and shipped on `main`:
- **Wave 1 (`src/rt/` + `src/over/` devirtualized hot paths):** single-slice SIMD/SWAR memory, string, bit-op, and fast `printf`/`snprintf` paths (`src/rt/`); devirtualized `wmem_block_fast`, scalar-register `XXH3_64bits`/`GHashTable`/`wmem_map`, `GLib` primitives, `proto_tree`/`tvbuff`/`fvalue` fast paths, and SIMD JSON/string escaping (`src/over/{wmem,hash,glib_fast,proto_fast,tvbuff,json_fast}.blood`).
- **Wave 3 (`port/` codegen, whole-program `fails` fixpoint, PGO & Mach-O `-order_file`):** propagated C `inline`/`always_inline`/`noinline` attributes, pure-register `__builtin_*_overflow`, `WS_NORETURN` dead-code trimming, direct unaligned `pntohu*`/`pletohu*` loads, whole-program `fails { rt.Thrown }` fixpoint stripping 12,485 non-throwing functions, weighted steady-state `--opt 2` PGO (`port/profile.proftext.gz`, 22× lower discard bound), and automatic macOS Mach-O `-order_file` packing the top 2,500 hot symbols into L1 ITLB.
- **Wave 4A (Post-`epan_init` `MAP_PRIVATE` Snapshot `epan.snap`):** deterministic build-time snapshot (`src/rt/snapshot.blood`, `src/over/snapshot.blood`) including `wtap_init`, static plugins, and bundled data dictionaries with clean runtime cache/RNG/plugin-path refresh and zero leaked host paths; cuts startup from `0.053s` to **`0.015s`** (**3.9× faster than Wireshark**).
- **Wave 4B (Sound Conservative `may-match` Display-Filter Guard + GUI Row Cache):** single-pass PCAP/PCAPNG guard with full 5-tuple conversation closure, live dissector-table/heuristics introspection, fragment/tunnel/ICMP-error fail-open (`src/over/guard.blood`), lazy `wlan_radio_timeline` tap registration, and in-VM GUI first-pass row cache; cuts `Filter tcp.port==80&&http` to **`0.102s` (5.1× faster)**, `Filter dns` to **`0.138s` (3.6× faster)**, and GUI 100k filters by **3.5×–5.7×**.
- **Wave 4C (Multi-Core CoW-Clone GUI Workers + Strictly Gated Flow-Sharded Parallel `tshark`):** replaced `fork(2)` in `src/over/many.blood` with cross-platform CoW-cloned worker threads (`src/rt/cow_clone.blood`) + parallel stable `merge_sort_texts` (`src/gui/desk/list.blood`), and added strictly gated flow-sharded parallel `tshark` (`src/over/tshark_parallel.blood`) with LPT flow balancing, runtime protocol-layer bitmap verification, exact `COL_DELTA_TIME_DIS` ROB patch-up, and additive `conv,tcp`/`conv,udp` merging; cuts `List 100k` to **`0.172s` (2.4× faster)** and `Conv TCP 100k` to **`0.156s` (2.2× faster)**.

---

### Phase 3: Cross-Platform Audio Package & Full Linux Desktop Experience *(Audio Package DONE; Linux Portals Pending)*
*Built on unmodified Blood `0.0.24` without waiting for or forking `anomalyco/blood`.*

**What it changes:**
- **Standalone reusable Blood audio package (`pkg/audio/`) — DONE:** extracted `src/native/sound_mac.m` into `pkg/audio/` with typed Blood `audio.Host` (`Host.Live`, `Host.Null`, `Host.Memory`), CoreAudio (macOS), runtime-`dlopen` PipeWire/PulseAudio/ALSA (Linux, zero extra `-dev` packages), and WASAPI (Windows), passing 7/7 tests under normal, ASan, UBSan, and TSan. `src/native/sound_mac.m`, `sound_none.c`, and `src/gui/sound.blood` are deleted.
- **Complete Linux desktop integration (remaining):** implement Linux XDG Desktop Portal / DBus support (native file open/save dialogs, open URL, reveal file, PNG/file clipboard) on top of the Phase-1 in-window/`xdg-open` fallbacks so Linux users get a full native desktop experience today — ready to swap to official `ui.desktop` whenever Blood adds Linux portals.
- **Linux GA verification (remaining):** automated GUI smoke tests, live capture tests, and audio playback checks across ≥2 Linux distributions (Wayland window placement and global menu bars remain documented platform differences).

**What it solves:**
- Turns Linux from "CLI + crippled GUI" into a first-class desktop application with working file dialogs, clipboard, URLs, live capture, and RTP audio playback.
- Contributes a clean, reusable cross-platform audio package to the Blood ecosystem and removes audio C/ObjC from Vampire Tap's `src/native/`.

**Done when:**
- RTP playback works on both macOS (done) and Linux via the standalone `pkg/audio/` package (with headless unit tests passing via the fake host; `src/native/sound_*` is already deleted).
- Linux file open/save, URL opening, reveal-in-file-manager, and PNG clipboard all work without `Unsupported` errors on `.deb`/`.rpm` installs.

---

### Phase 4: Windows Port (Gated)
*Starts with a timeboxed Go/No-Go feasibility spike after Linux GA.*

**What it changes:**
- **Go/No-Go Spike:** scope Win32 `HostOs` PAL, overlapped pipes in `client.blood`, Windows `blood_ui_watch_fd` workaround (or upstream availability), non-`fork` parallel worker model (`CreateProcess` re-exec vs single-core fallback), Npcap OEM/user-install licensing, and Blood's experimental Windows `ui` maturity.
- **Full Windows Release (if greenlit):** POSIX-free Win32 OS layer, Win32 pipes/events, non-`fork` `many.blood` workers, Npcap live-capture backend, WASAPI audio via the `audio` package, and a signed MSI installer (Authenticode).
- **Optional parallel extras:** `rpcap` remote capture (`D-CAP-32..41`), live macOS `pktap` (`C-IF-10`), and Linux `nl80211` wireless toolbar (`M-VIEW-03`, `M-TB-07`).

**What it solves:**
- Brings the full Vampire Tap desktop app, CLI suite, and live capture to Windows without complicating the macOS/Linux codebase.

**Done when:**
- Written Go/No-Go decision on Npcap licensing and worker model, followed by green Windows CI builds, parity tests, Npcap live capture, WASAPI playback, and signed MSI install.

---

### Phase 5: Selective Speedups & Pure-Blood Protocol DSL (Optional / Ongoing)
**What it changes:**
- **Pure-Blood `vamptap fast` & parity-exempt Protocol DSL:** expand the 22× faster pure-Blood `vamptap fast` engine and add a Blood protocol DSL strictly for `fast` and new non-Wireshark protocols.
- **Strictly bounded leaf overrides:** optionally override at most ~25–40 small, standalone extern hot functions (`g_direct_hash`, `wmem_block_fast_*`, `val_to_str_compar`, integer `tvb_get_*`) — **never** security surface (crypto, regex, compression, parsers), only when clearing a **≥15% end-to-end speedup** on `tests/speed.sh`, and protected by CI upstream signature checks that automatically revert the override if upstream Wireshark changes it.

**What it solves:**
- Broadens pure-Blood high-speed dissection and speeds up proven hot paths without breaking automatic Wireshark upgrades or inheriting manual security maintenance for 3,250 dissectors.

**Done when:**
- Every hot-path override demonstrates ≥15% end-to-end improvement, passes full parity, and auto-reverts cleanly on upstream drift.

---

## Part 2: Upstream Blood Wishlist (Adopt as `anomalyco/blood` Ships Them)

Because `anomalyco/blood` does not accept external PRs, the items below are **tracked as upstream dependencies** rather than forked locally. As new Blood releases ship these capabilities, Vampire Tap adopts them and deletes the corresponding local glue/workarounds:

### 1. Compiler Speed, Memory & Package Graph (F1–F8)
- **Cache & Daemon (F1, F2, F6a/c):** indexed background cache pruning (removes `BLOOD_CACHE_MAX_GB=0`), daemon env allowlist + release-build eligibility, and PGO/cdylib receipt keys.
- **Large-Workspace Test Catalog (F3):** fix `blood test` failing on ≥3,000-file packages (`invalid mounted test catalog`) → deletes `stage_engine_test()` and its 20,838 `awk`-generated stub functions in `make.sh`.
- **Incremental Partitioning & Streaming Emit (F4, F8):** per-layout `plan-stamps` (kills 4-minute GUI struct-edit replanning), validate-only no-op path (kills 19–82 s no-op floor), per-shard `shared_rt` + streaming emit, and ownership-partitioned CGUs (eliminating 122/122 mixed `ws`+GUI shards).
- **First-Class `StaticLib` Dependencies & Sub-Packaging (F5a/b):** `Dep { kind: .StaticLib }` with link metadata sidecar, allowing the 3,399-file engine to split into 4–6 sub-packages of ≤850–1,000 files each → cuts peak compiler RAM from **24 GB down to ≤7 GB** (unblocking standard GitHub macOS arm64 CI runners) and deletes `.engine/`, 147 `unloaded:` entries, and `assets/engine_*_stub.in`.

### 2. Compiler PGO Symbol Stability (F6b) & ThinLTO
- **What it is:** Today, Blood appends an optimization-sensitive hash/suffix to compiled function names, causing **1,879 functions** to receive slightly different internal names between the PGO training build (`--opt 1`) and the final optimized build (`--opt 2`). When LLVM loads `port/profile.profdata`, it cannot match those names and discards **~49 million execution counts** (including major hot paths like `wmem_block_fast` at 23M calls and `dissect_ip_v4` at 12M calls).
- **What we adopt when fixed:** Deterministic, source-stable symbol naming across `--pgo generate` and `--pgo use` (recovering free runtime performance with zero Vampire Tap code changes), plus re-evaluating `--lto thin` once Blood `0.0.25+` ships the `#8301` fix (`#8352`).

### 3. Official `ui` & `ui.desktop` Desktop APIs (Final Deletion of `src/native/`)
- **`ui.desktop`:** Linux XDG Desktop Portal backend (retires our Phase-3 Linux portal shim), `set_app_icon`, `clipboard_write_as` (HTML/raw), optional `print_pdf`.
- **`ui`:** native `ui.Menu` (macOS + Windows), `CAP_FILE_DROP` + OS open-files/AppleEvents, unified `Frame` window-geometry API (macOS + Windows + X11), `ui.system_appearance()` + push event, `ui.fonts()` enumeration + runtime pane font-family rendering (`P-PAGE-17`/`P-KEY-50`), and Windows `blood_ui_watch_fd`.
- **Payoff:** Once these land in official Blood, Vampire Tap deletes the remaining ~500 lines of macOS AppKit glue (`menu_mac.m`, `open_mac.m`, `screen_mac.m`, `icon_mac.m`), reaching **0 lines of C/Objective-C** in `src/`.

### 4. `std.os` / `std.sys` / `std.net` Primitives
- `getrlimit`/`setrlimit`, `pipe`, arbitrary-length `poll([]PollFd)` (kills the 2 ms sleep loop in `src/rt/os.blood:643`), `setsockopt_bytes`/`getsockopt_bytes`, `mmap_rw_shared`, macOS FIFO-EOF `wait_readable`, `mkfifo`, `Process.ppid`, `sysinfo`, full `Dns.lookup`/`reverse`, `std.net.interfaces()`, and cross-platform `Process.{list,name,path,args}`.

---

## Explicitly Out of Scope (Do Not Rewrite)

- **All 3.04M lines of translated dissectors, `epan`, `wiretap`, `dfilter`, and `wslua`** — stay mechanically translated via `port/`.
- **Translated third-party libraries** (GLib, libgcrypt, libssh, c-ares, libxml2, PCRE2, Lua 5.5.1, compression libs, all 7 audio codecs + SpeexDSP) and the **6 translator-input C shims** (`port/cenv/tools/port/*.c`) as a parity-neutral rewrite campaign.
- **Self-hosted C frontend** in `port/` (keep pinned `clang` AST dump) and **any protocol DSL replacing upstream Wireshark dissectors**.
- **Ambient `dlopen`, compiled Wireshark `.so` plugins, and in-VM PKCS#11** (breaks the `rt.Cx` memory sandbox; if PKCS#11 is ever required, run an out-of-process helper).
- **Blood `rt_safe` compiler callbacks as an audio blocker** (a host-backed `audio` package solves cross-platform audio with zero C→Blood callbacks).
- **Wayland protocol-impossible features** (client window placement and global OS menu bars) and unfunded product deferrals (built-in auto-updater, full i18n, RTP disk mode).
