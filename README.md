<p align="center"><img src="assets/icon.svg" width="128" alt=""></p>
<h1 align="center">Vampire Tap</h1>
<p align="center">Wireshark 5.0.1, rewritten in Blood.</p>

![The window of Vampire Tap with a web capture](assets/window.png)

Vampire Tap records network traffic and shows what is in it, down to the last bit. It is a rewrite of the whole of
[Wireshark](https://www.wireshark.org) in [Blood](https://github.com/anomalyco/blood): all 3,250 protocols, all 274,857 filter
fields, the statistics, the dialogs, and the command-line programs. The window is new.

It is named after the [vampire tap](https://en.wikipedia.org/wiki/Vampire_tap), the clamp that bit
through the cable of an early Ethernet to listen in.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/Steven-N/vampire-tap/main/install.sh | sh
```

On macOS (Apple silicon or Intel, macOS 14.4+) this puts **Vampire Tap** in `~/Applications`. On Linux it goes to `~/.local`. Both also get the
command `vamptap`. You can also download archives from the [releases](https://github.com/Steven-N/vampire-tap/releases) page.

> **macOS note:** `install.sh` uses `curl`, so Gatekeeper lets the app open directly. If you download a `.tar.gz` through a browser instead, clear macOS's quarantine flag before opening it: `xattr -dr com.apple.quarantine ~/Applications/"Vampire Tap.app"`. To capture live on local interfaces on macOS, click **Install ChmodBPF…** on the welcome page — interfaces appear automatically once installation finishes, without restarting the app.

## Use

```sh
vamptap                    # the window: choose a file, or a network interface to record from
vamptap capture.pcapng     # the window with a file
```

**Filter** with Wireshark's display filters. Fields are suggested as you type.

```
http.request.method == "POST"
tcp.port == 443 && ip.addr == 10.0.0.0/8
dns.qry.name contains "example"
tcp.analysis.retransmission
```

**Click a detail** and its bytes light up. Click a byte and its detail does. **Double-click a packet** to open it in its own window.
Light, dark, and custom `.jsonc` themes can be edited live in the built-in **Theme Designer**. Everything else is where Wireshark has it: the menus have the same entries, the same names and the same keys.

![Conversations, a graph over time, and a flow](assets/windows.png)

### On the command line

The same file is also `tshark`, `dumpcap`, `editcap`, `mergecap`, `capinfos`, `text2pcap`, `sharkd` and the others:

```sh
vamptap tshark -r capture.pcap -Y dns -T json
vamptap editcap -F pcapng old.pcap new.pcapng
```

`VAMPTAP_LINKS=1 sh install.sh` makes links with those names. They would hide the ones of an installed Wireshark, so this is not done
unless you ask.

There is one more program, for large files and simple questions. `vamptap fast` knows only the most common protocols (Ethernet, IP,
TCP, UDP, ICMP, DNS and a few others), and prints the same lines as a tshark that has only those switched on.

```sh
vamptap fast -r capture.pcap -Y 'tcp.port == 443'
```

## Is it the same?

The aim is that every program prints exactly what Wireshark's prints. It was compared with Wireshark 5.0.1's own programs:

| | the same |
| --- | ---: |
| Packets of 8,755 captures: list, details, JSON and PDML | 8,752 of 8,755 (99.97%) |
| Runs of the command-line programs with all their options | 7,116 of 7,117 (99.99%) |

[What differs](#what-is-different) is listed below. `tests/port/compare.sh` compares any capture with the tshark on your machine. What
each window and each option was compared with is written down in [docs/LEDGER.md](docs/LEDGER.md).

## How fast

Measured on Apple silicon (best of five runs on a quiet machine, Wireshark 5.0.1 vs Vampire Tap, 100% SHA-256 identical output):

| | Wireshark 5.0.1 | Vampire Tap | Speedup |
| --- | ---: | ---: | ---: |
| Startup (1-packet capture) | 0.059 s | **0.015 s** | **3.9× faster** |
| List 100,000 packets | 0.413 s | **0.172 s** | **2.4× faster** |
| List 100,000 packets with `vamptap fast` | — | **0.02 s** | — |
| Display filter (`tcp.port == 80 && http`), 100,000 packets | 0.519 s | **0.102 s** | **5.1× faster** |
| Display filter (`dns`), 100,000 packets | 0.497 s | **0.138 s** | **3.6× faster** |
| TCP conversations (`-z conv,tcp`), 100,000 packets | 0.346 s | **0.156 s** | **2.2× faster** |
| Full details (`-V`), 15,000 packets | 0.499 s | **0.299 s** | **1.67× faster** |
| JSON (`-T json`), 15,000 packets | 0.607 s | **0.363 s** | **1.67× faster** |

Opening a 15,000-packet capture in the desk and applying `tcp.port == 80 && http` takes **0.076 s** (down from 0.40 s).

## How it was made

Wireshark is 6.5 million lines of C, most of it protocols that hundreds of people wrote over 28 years. Nobody can retype that. So
[`c2blood`](https://github.com/Steven-N/c2blood) (driven by [`port/`](port)) reads Wireshark's C and writes Blood: one file for each C file,
with the same names and comments. What the C stands on, from `malloc` to processes and the network, is written by hand in
[`src/rt`](src/rt). The window, which is C++ in Wireshark, is written by hand in [`src/gui`](src/gui).

Native C/Objective-C glue is limited to [`src/native`](src/native) (macOS menu bar, dock icon, window geometry and dark mode, file open/drop hooks) and [`pkg/audio`](pkg/audio) (cross-platform audio output); file dialogs are handled by Blood's `ui.desktop`.
The translated code cannot read or write outside its own memory, whatever a packet says.
[docs/PORT.md](docs/PORT.md) explains how it works.

## What is different

- The window. It has everything that Wireshark's has, but it is not a copy.
- Filters and sorting use all processor cores.
- Plugins that were compiled for Wireshark cannot be loaded. The ones that come with it are built in, and Lua plugins work.
- It reads and writes the same settings as Wireshark (`~/.config/wireshark`), so both have the same profiles, filters and colours.
- On Macs with Apple silicon, Wireshark rounds some decimal numbers in the last digit differently from its own version for Intel. Vampire
  Tap prints what the Intel version does.
- `idl2wrs`, a script for people who write CORBA protocols, is left out.
- The 3 differing captures out of 8,755 each differ by one unit in the last place on a single decimal field (`vlp16_position.position.temp`, `nfapi.transmission_power_pcfich`, `fp.ul-sir-target`), from that rounding difference. The 1 differing command-line case out of 7,117 is `tshark -G folders`, which prints `share/vamptap` where Wireshark prints `share/wireshark`.
- Live capture on macOS uses static upstream libpcap, so Apple's `pktap` interface cannot be opened live (reading `pktap` captures matches Wireshark). Hardware capture needs `/dev/bpf*` permission, which Vampire Tap's bundled `Install ChmodBPF.pkg` (launched from the welcome page, with `Uninstall ChmodBPF.pkg` in `Vampire Tap.app/Contents/Resources/Extras/`) sets up; live 802.11 monitor mode (`-I`) and Linux/Windows-only capture features remain `not proven` or `left out` in the ledger.
- The interface is English-only, without an auto-updater, Wireshark 4 colour migration, or PKCS #11 hardware token loading (RSA key files verify and prompt for passwords normally).

Of the 2,719 rows in [docs/LEDGER.md](docs/LEDGER.md), 2,644 are `done` (97.2%), 42 `differs`, 11 `not proven`, and 22 `left out` (macOS has no remote `rpcap` or Linux/Windows-only extcaps).

## Build and contribute

You need [Blood](https://github.com/anomalyco/blood) 0.0.28, `clang`, and 16 GB of memory (`pigz` is optional and speeds up packaging).

```sh
sh make.sh              # out/vamptap (~85 s clean; ~4–10 s after window edits)
sh make.sh dist         # and the app / release archive
sh make.sh dist-x86_64  # cross-compile Intel macOS (macos-x86_64, macOS 14.4+) on Apple silicon
sh make.sh test         # window and GUI unit tests
sh make.sh test-engine  # runtime (src/rt) and desk unit tests
```

`sh tests/window.sh FILE.pcap` checks the whole window without a screen against `tshark`, and `sh tests/parity.sh --saved` checks `vamptap fast`.
The library in `src/ws` is already translated (do not edit it directly); [docs/PORT.md](docs/PORT.md) explains the architecture and how to re-translate from Wireshark's source, [docs/LEDGER.md](docs/LEDGER.md) tracks feature parity, and [docs/ROADMAP.md](docs/ROADMAP.md) lays out what comes next across Vampire Tap and upstream Blood.

## Thanks

To Gerald Combs and all the authors of Wireshark, and to the authors of the libraries translated alongside it (GLib, libgcrypt, libpcap, Lua, PCRE2, libsmi, libssh, zlib, zstd, and others). What this program knows is their work, translated. It is not
affiliated with Wireshark or the Wireshark Foundation: please do not send them reports of faults in this program.

The capture in the pictures is `smallFlows.pcap` from the
[sample captures of Tcpreplay](https://tcpreplay.appneta.com/wiki/captures.html).

## License

Vampire Tap as a whole is distributed under **GPL-3.0-or-later**. Vampire Tap's original code and Wireshark's dissectors are GPL-2.0-or-later, and the combined distribution is GPL-3.0-or-later because `src/ws/` statically includes translated `bcg729` (GPL-3.0-or-later) and `opencore-amr` / `libmaxminddb` (Apache-2.0). See [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
