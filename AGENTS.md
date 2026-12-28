This is a Blood package (`package.blood` + `.blood` files).
Run `blood guide` for syntax/laws, `blood guide std` for typed stdlib signatures, and `blood guide list` for all topics.
Run `blood check` and `blood test` after edits (both auto-sync disk).

The output must be the same as Wireshark's, byte for byte: every program, every window.

- `src/ws` is written by the translator in `port/` from Wireshark's C. **Never edit it.** Change `port/src`, or write the
  function by hand in `src/rt` or `src/over`: a hand-written `pub fn rt.Cx.NAME` replaces C's `NAME`. Then
  `sh port/all.sh link`. How it works: `docs/PORT.md`.
- `src/gui` is the window, by hand. `src/gui/desk` runs on the library's thread and answers questions (`ask.blood`);
  `src/gui/main` and `src/gui/screen` only draw what it answered. `src/gui/block` holds the parts: tables, graphs, forms.
- `src/*.blood` is `vamptap fast`, the quick command line for the most common protocols. It does not use the library.
- `docs/LEDGER.md` lists everything Wireshark 5.0.1 can do, and how each thing was compared. Keep it true.

Building takes about 85 seconds clean (`sh make.sh`, prebuilding `out/libvamptap_engine.a`) and 4–10 seconds after GUI edits; `blood check` takes under 5 seconds (0.1 s warm).
Run `sh make.sh test` for window/GUI unit tests and `sh make.sh test-engine` for runtime/desk unit tests.
After a change to what is printed, build and compare:

    sh tests/parity.sh --saved       # `vamptap fast` with the output of tshark kept in tests/data
    sh tests/desk.sh FILE.pcap       # the window's answers with the tshark on this machine
    sh tests/window.sh FILE.pcap     # the window itself, without a screen
    sh tests/port/compare.sh         # `vamptap tshark` with tshark, over all captures

These tests must never touch the user's own settings: set `WIRESHARK_CONFIG_DIR`.

Files ported from Wireshark carry its copyright line. Keep it, and add one to any new ported file.
