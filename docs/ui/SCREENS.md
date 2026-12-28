# How to write a screen

A screen is a window other than the main one. It is one file, `src/gui/screen/NAME.blood`, in a namespace of its own,
`vamptap.screen.NAME`. All 54 files exist and are wired in: opening, closing, messages, answers of the desk, place and size.
**You fill in your file and touch no other.** [`credentials.blood`](../../src/gui/screen/credentials.blood) is the worked example, with a test.

## What is in the file

```blood
pub const ALONE: bool = false              // true: only one window of this kind (settings, rules)
pub const PLACE: str = "CredentialsDialog" // Wireshark's name; place and size are kept under it

pub struct State { … }                     // what the reader did, what the desk sent last, the blocks' states
pub enum Act { … }                         // what can be done in the window

pub fn open(about: str, here: Here) -> Opened<State>            // title, size, and the report to watch
pub fn draw(s: State, here: Here, mut v: ui.View<Act>)
pub fn hear(mut s: State, here: Here, move act: Act) -> Vec<Effect>   // something was done
pub fn told(mut s: State, here: Here, move t: vamptap.desk.Told) -> Vec<Effect>   // the desk answered
pub fn tick(mut s: State, here: Here) -> Vec<Effect>                  // only after Effect.Tick { on: true }
```

`Here`, `Opened` and `Effect` are in `vamptap.windows` ([`windows.blood`](../../src/gui/windows.blood)); write the names in full.

- **`about`** is what the window was opened for: `conv,tcp`, a packet's number, a preference page. The same kind for the same thing is one window. A window with
  `ALONE` that is open already is told `Told.Text { verb: "about", text }` with the new one.
- **`here`** has the window's number, size and title line, the colours (`here.look`), and the state of the main window: file, counts, filter,
  the selected packet, and all packets selected (`here.picked`).
- **`Opened.report`** is a name as `tshark -z` has it. The desk is asked to watch it, and to stop when the window closes. To change the
  report or its filter later, give back `.Ask { ask: .Watch { win: here.win, … } }`: a newer one takes the place of the older.
- **Effects:** `Ask` the desk, `Open` another window, `Close`, `Copy` text, `Paste` (the clipboard comes back as `Told.Text`
  with your verb), `Save` bytes, `Picture` (a graph or a ladder as PNG, JPEG or BMP),
  `Choose` a file or a folder, `Go` to a packet, `Filter` the list,
  `Title`, `Focus`, `Tick`, `Page` (opens a web page or a file), `Reveal` (shows a file in the Finder), `Pixels` (a picture to draw with `v.image`), `Sound`. `[]` means nothing. Never wait, never read a file: ask.
- **`Opened.first`** are effects wanted at once, such as `.Ask { ask: .Packet { win: here.win, frame } }`.
- **`told`** gets the answers for this window, and what goes to every window: `File`, `Shown` with an empty list of packets (the number is
  in `here.shown`), `Settings`, `Columns`, `Interfaces`, `Traffic`, `Filters`, `CaptureFilters`, `Profiles`, `Recent` and `Facts`. A window that
  opens later is told the last of each at once, except `Traffic`; `Settings` are then all of them, afterwards only those that changed. A window outlives its file, so keep what you show.
- **Size.** Right after opening, and whenever the reader has changed the size, `told` gets `Told.Text { verb: "sized" }`: give your blocks their
  room from `here.w` and `here.h` there, because `draw` cannot. In a test, `b.size(w, h)`.

## A block inside

Each block has a namespace of its own (`vamptap.table`, `vamptap.graph`, `vamptap.talk` …) with its own `State` and `Act`, a `draw` and a `hear`.
Keep its state in yours, wrap its `Act` in one of yours, and draw it in a `v.scope`:

```blood
pub enum Act { Table { act: vamptap.table.Act } }

// in draw
v.scope("table", |move act: vamptap.table.Act| -> Act { .Table { act } }, |mut v: ui.View<vamptap.table.Act>| -> () {
    vamptap.table.draw(mut v, "table", s.sheet, s.table, here.look)
})

// in hear
.Table { act } => { s.table.hear(s.sheet, move act); return s.wanted() }
```

What a block cannot do itself it leaves in `s.table.wants`. Take that out after every `hear`, and give it back as effects: text to copy is `Copy`,
bytes to save are `Save`, a packet is `Go`, a filter is `Filter`, a tick is `Tick`. The exact names are in the block's file.

## Filters

`here.books` holds every name a filter can use, the last filters and the saved ones, for display filters (`.display`) and capture filters
(`.capture`). There is one collection for the whole program, over 8 MB: it is lent to your window for as long as `hear`, `told` or `tick` runs, and
empty in `open` and `draw`. Hand it on to the block and never clone it:

```blood
.Form { act } => { s.form.hear(mut s.page, here.books, move act); return s.wanted() }

// the block wants the clipboard
.Paste { id } => out.push(.Paste { verb: "paste $id" })
// and in told
.Text { verb, text, .. } if verb.starts_with("paste ") => { s.form.pasted(mut s.page, here.books, verb[6u64..verb.len()], text) }
```

In a test, `b.clip = "tcp.port == 80"` fills the clipboard; the bench then answers every `Paste` at once.

## How it looks

You draw everything inside the window: the 44-high title line (`here.title`, `here.about`; on a Mac its first `vamptap.GUTTER` points belong
to the window's own buttons), the block, and the 34-high foot with facts at the left and actions at the right. `block/window.blood` draws the
title line and the foot for you. `vamptap.parts` ([`block/form_parts.blood`](../../src/gui/block/form_parts.blood)) has the
buttons, switches, ticks, segments and pills: use them, so that all windows look alike. Colours come only from `here.look`, letters from `vamptap.face`. When there is nothing to show, say why in one sentence.

## Tests

Write them at the end of your own file. `vamptap.windows.Bench` stands in for the window:

```blood
test "a click on a name goes to its packet" {
    let b = vamptap.windows.Bench.open(.Credentials, "")
    assert b.asked("credentials")                                  // the report was asked for
    b.told(.Body { win: b.id, rev: 1u64, part: 0u16, body: … })    // a made-up answer
    assert b.shows("anna")                                         // these words are in the window
    b.click(100.0, 33.0)
    assert b.went_to() is .Some(31u32)
}
```

There are also `drag`, `press`, `type`, `wheel`, `put`, `tick`, `copied`, and `did`, the list of all effects. **Look at your window**, in dark and in light:
in a test, `provide { ui.WindowHost } { let _ = b.picture("out/credentials.png", true, 760.0, 420.0) }`, then read the PNG. Take the picture out again before you give.

Run only your own tests with `blood test src/gui/screen/NAME.blood`. Do not run a check and a test in the same copy at once: one stops the other.
