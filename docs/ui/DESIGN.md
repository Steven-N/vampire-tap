# The window: everything in Wireshark, in a calm place

This is a proposal. [The ledger](../LEDGER.md) says what the program must be able to do; this page says
what it looks like, what it is built from, and who can build which part without waiting for the
others. Ids such as `D-STAT-32` are rows of the ledger.

![The main window](main.svg)

The two pictures here are drawings, not screenshots.

**The idea in five lines**

1. The window keeps the look v0.1 has: one bar, a filter, a time line, three panes, one foot line.
2. Wireshark's 100 dialog files become **six building blocks** and 54 short files that say what
   goes into them.
3. The translated library runs on **one thread of its own**, the desk. The window never calls it. It
   sends a question and later gets plain Blood values back. So the window never stops moving.
4. The desk names its reports as `tshark -z` does. What a table shows can then be compared with
   `tshark`, by a script, without opening a window.
5. The plain data between the two sides is fixed first (section 4). After that, blocks, screens and
   desk files can be written at the same time.

---

## 1. The main window

What makes it calm is not that things are missing. It is that they wait until they are wanted.

| From the top | Height | What is there | Ledger |
|---|---:|---|---|
| **Bar** | 52 | File name and counts, the filter field, filter buttons, and four small signs: capture, find, go to, menu | M-TB, M-FLT |
| **Time line** | 62 | The whole capture. Dim: all packets. Red: what the filter found. Click or drag to go there | M-LIST-40 |
| **Slip** | 40 | Only when asked for, one at a time: find, go to packet, edit a column, a setting, a filter button, an address name, build a filter. Esc closes it | M-FIND, M-GO |
| **Packets** | rest | 22 to a row. Heading 26 | M-LIST |
| **Details, bytes, diagram** | rest | Any of Wireshark's six arrangements | M-DET, M-BYT, M-DIA, M-LAY |
| **Foot** | 28 | Expert light, comment sign, the field and its name, counts, profile | M-BAR |

**Bar.** The field turns its edge green, red or yellow; the inside stays dark, so the text stays easy to
read. The message for a fault is one line under the field, with the faulty part underlined. Bookmarks
and history are behind the ribbon sign. Filter buttons are pills to the right; those that do not fit
go behind `›`. The capture sign is a red ring, and a square while capturing. Wireshark's main toolbar
of 19 buttons is still there under View, off at first: a 32-high strip of the same commands (M-TB-01).

**Packets.**
- *Colour.* Wireshark fills every row with the colours of its rule. We show the rule as a 4-wide edge
  and give the row's text or ground a hint of it. View > Colours has three steps: Edge, Soft and Full.
  **Full is exactly Wireshark's row** with the profile's own colours. Edge is the start. Where several
  rules match (M-LIST-18) the edge is cut into that many parts.
- *Red means selected or found, and nothing else.* No protocol and no graph line is this red.
- *Related packets* are a thin line with dots, left of the number (M-LIST-20).
- *Marked* rows get a small filled flag and a lighter ground; *ignored* rows are faint; a *time reference*
  has a line above it, as a new beginning (M-LIST-19).
- *Tags* are small pills at the right end of Info (M-LIST-22).
- *Pinned* rows stand still at the top, with a line under them (M-LIST-24).
- The scroll strip at the right is a small picture of the whole list (M-LIST-21).

**Details.** Labels are grey, values are bright: the eye finds the value. Links are blue. The head line
offers the two things people do most: follow the stream, show only the conversation.

**Bytes.** One tab for each source (M-BYT-02). The selected field has the red ground, its protocol a
fainter one.

**Welcome.** Two columns on an empty page: the last files at the left; at the right the interfaces,
each with its small traffic line and its capture filter. Nothing moves except the traffic lines. News
slides and the shark are there, but off at first (M-WEL).

**Colours.** `Look` in `theme.blood` grows from 22 colours to what Wireshark's `theme.schema.json` names,
and reads the same files, so the 12 themes that come with Wireshark and a user's own work here (M-LAY-08). Ours,
Night and Day, are two more themes. Graph lines take these in order and never the red. Both rows were
checked for colour-blind readers and for contrast on our two page colours:

| | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|---|
| Night | `#4C8FE0` | `#E0702E` | `#2BA58E` | `#B98A12` | `#C45A9E` | `#6F9A3A` | `#9B7BE8` |
| Day | `#257DE0` | `#D9601F` | `#0A9C80` | `#B67C00` | `#D1548F` | `#4A8A1C` | `#6A4CE2` |

An eighth line gets colour 1 again with a dashed stroke. Colours a user has set in `io_graphs` are kept.
Every graph with more than one line has a legend with names, because no seven colours are told apart by everyone.

**Letters.** Inter 12.5 for rows, 11.5 for headings and foot, 13.5 half-bold for titles; the
fixed-width face for bytes, filters and streams. All sizes are multiplied by the zoom (M-LAY-06).

**Movement.** Slips and menus appear in 120 ms. Lists, graphs and selection never glide: they are where
you put them. All of it is off if the system asks for less movement.

## 2. The other windows

![Four of the building blocks](windows.svg)

All windows have the same three parts: a 44-high title line with the name and what it is about; the block;
a 34-high foot with facts at the left and actions at the right. There is no OK button where nothing has to be
agreed to. A change in a table of graphs, columns or rules is seen at once. Where Wireshark has Cancel,
we have it too, and it puts back what was there.

- **Reports are windows** (M-WIN-02): many can be open, they follow the file and the filter, and they stay
  when the file is closed.
- **Settings and rules are windows** as well, but only one of each.
- **Questions are sheets** inside the window they concern: save before closing, a name for a rule, a
  number of lines. They use `ui.kit.dialog`.
- Each window keeps its place and size under Wireshark's own name in `recent_common` (M-WIN-04).
- On an empty report the window says why in one sentence: "No TCP in what the filter shows."

## 3. Two sides

    main thread                                          the desk: one thread, one rt.Cx
    ───────────                                          ─────────────────────────────
    ui.app.Runner, all windows   ── Ask ──▶  queue  ──▶  file.c, epan, taps, settings
    App, Table, Graph, … (state) ◀── Told ──  queue  ◀──  reads c.m, makes plain Blood values
    v0.1's own list and filter                           dumpcap as a child process

**Rules**

- Only files in `src/gui/desk/` may use `rt.Cx`. No address (`u32` into `c.m`) ever leaves the desk. Rows
  are named by a key that the desk makes and understands.
- One desk is one Wireshark: the library keeps its state in global data, so it cannot be split between threads.
- **Checked:** a thread of its own can make an `rt.Cx`, use it and send answers back. **One thing stands in the way:** `rt.HostOs` needs
  `std.sys.Env`, for the environment and the name of the computer, and Blood lets no worker thread reach that. `rt` needs a second
  layer without it, which gets both from what the main thread read at the start. With that change the same test ran.
- The desk answers in this order: stop, then the packet looked at, then visible lines, then reports.
  A newer question of the same kind from the same window takes the place of the older one.
- The window looks into the answer queue with `sh.every` each 8 ms while it waits for something, and not at
  all when it does not. `sh.fd` would be better, but it needs a pipe, and I found none in `std`.
- Stop is one atomic flag. The desk copies it to `cf->stop_flag` when the library reports progress, which it
  does many times a second.

**What the library expects from a window.** All of Wireshark's `file.c`, `sharkd.c`, `ui/*.c`, `ui/cli/*.c` and `capture/*.c` that
apply to macOS and Linux are in the translator's list of units, so the calls named on this page will exist. What nothing defines is what Wireshark's
own window defines. The linker's report lists these functions (`report.txt`); they are written in Blood, in `src/over/window.blood`, and turn into
`Told` messages:

| C function | becomes |
|---|---|
| `delayed_create_progress_dlg`, `update_progress_dlg`, `destroy_progress_dlg`, `packets_bar_update` | `Told.Progress`; also where stop is looked at |
| `packet_list_append`, `packet_list_clear`, `packet_list_freeze`, `packet_list_thaw`, `packet_list_recreate_visible_rows`, `packet_list_need_recreate_visible_rows`, `packet_list_queue_draw` | `Told.Shown` when the job is done |
| `packet_list_select_row_from_data`, `packet_list_select_finfo`, `packet_list_multi_select_active` | `Told.Go`, or answered from what the window last said |
| `packet_list_recent_write_all`, `menu_recent_file_write_all`, `dfilter_recent_write_all`, `dfilter_recent_add` | column widths, last files and last filters, as the window last said them |
| `statusbar_push_temporary_msg` | `Told.Trouble` with no title: a line in the foot |
| `fileset_dlg_begin_add_file`, `fileset_dlg_add_file`, `fileset_dlg_end_add_file` | `Told.Body` for the File Set window |
| `capture_info_ui_create`, `capture_info_ui_update`, `capture_info_ui_destroy` | `Told.Body` for the Capture Information window |
| `simple_dialog_format_message`, `vsimple_warning_message_box`, `exit_application` | `Told.Trouble`; quit |
| the 28 functions of `funnel_ops_t`, given with `funnel_set_funnel_ops` | windows, menus and dialogs made by Lua scripts |

One trap: `simple_dialog`, `simple_message_box` and `vsimple_error_message_box` do exist, from `ui/cli/simple_dialog.c`, and print to standard error. All
programs are one program here, so the window needs its own, which print when there is no window and send `Told.Trouble` when there is.

`cf_callback_add` tells the desk when a file is opened, read, saved or closed; all reports hang on it.

**Reports (taps).** `Ask.Watch { win, report: "conv,tcp", filter }`:

1. The desk finds the report by its `-z` name, makes its C data and calls `register_tap_listener`. A
   fault in the filter comes back as text and is shown under the window's filter field.
2. If a file is open it runs all taps once (`cf_retap_packets`). Watches that arrive together share one
   run. While capturing there is no extra run: the taps see new packets as they come.
3. When the library calls the report's draw function, the desk copies the numbers out of `c.m` into a
   `Sheet`, `Graph`, `Ladder` or `Talk` and sends it. No more often than `statistics.update_interval` while capturing.
4. `Ask.Unwatch` calls `remove_tap_listener`.

A tap written by hand needs a function number that `c.call` knows. The linker (`port/src/link.blood`) gives a number only to a function
whose address some C code takes. **So it needs a list of our own functions as well.** Wireshark's window has listeners of its own on 18
taps, and those we write by hand.

**What the v0.1 code is for.** It stays, and it is what makes opening feel instant. It shows the
list, the time line and the first packet while the library is still reading. When the library's lines arrive they
take the place of ours; for the protocols v0.1 knows, both must be the same, and `tests/parity.sh` already checks that.
While the desk is busy with a long job, lines not seen yet come from v0.1's code if it knows the protocol, and
stay faint if it does not. If that is not good enough, the next step is a second desk: a copy of the machine's memory made
after the first read, that only answers for lines and packets. It costs that much memory again.

**Limits to remember.** One machine has 4 GB of addresses, so the capture file itself must stay outside `c.m` and be read
in pieces. A sort by a column needs the text of every line, so it reads every packet once; it is a
job with progress, as in Wireshark (M-LIST-04).

## 4. The data between them

One file, `src/gui/data.blood`, no `rt` and no `ui` in it. **It is written first and changed only by agreement.** This text has
been through `blood check` inside a copy of this package, and a test sent a `Told.Packet` with a `vamptap.Tree` in it, and a `Told.Body`, from one thread to another.

```blood
namespace vamptap.data

/// How a number is meant, so that it can be printed, summed and put on an axis.
pub enum Unit { Text, Count, Bytes, BitsPerSecond, Seconds, Share, Real { digits: u8 } }

/// A colour by its job, so that a change of theme or contrast changes them all.
pub enum Ink { Plain, Series { n: u8 }, Kind { k: u8 }, Level { severity: u8 }, Exact { fg: u32, bg: u32 } }

// ---- table and tree ----

pub struct Column {
    /// Never changes: widths, order and what is shown are kept under it.
    id: str
    title: str
    unit: Unit = .Text
    width: f32 = 120.0
    shown: bool = true
}

/// The cells of one column. `text` is what the library printed, `num` what to sort by. Either may be empty.
pub struct Cells { ends: Vec<u32>, text: Vec<u8>, num: Vec<f64> }

pub struct Sheet {
    columns: Vec<Column>
    cells: Vec<Cells>
    /// Names a row for good, so that it stays selected when the table is filled again.
    keys: Vec<u64>
    /// How deep each row is, in tree order. Empty for a flat table.
    depth: Vec<u8>
    ink: Vec<Ink>
    /// The packet a row stands for, 0 for none.
    frame: Vec<u32>
    note: str
}

// ---- graph ----

pub enum Mark { Line, Steps, Impulse, Bar, StackedBar, Dot, Square, Diamond, Cross, Circle, Plus, Span }

pub struct Series {
    key: u64
    name: str
    mark: Mark
    ink: Ink
    shown: bool = true
    x: Vec<f64>
    y: Vec<f64>
    /// The other end of each span; empty for every other mark.
    to: Vec<f64>
    frame: Vec<u32>
}

pub struct Axis { title: str, unit: Unit = .Count, log: bool = false, clock: bool = false }

pub struct Graph { across: Axis, up: Axis, series: Vec<Series>, note: str }

// ---- sequence ----

pub struct Arrow {
    frame: u32
    time: str
    from: u16
    to: u16
    from_port: u32
    to_port: u32
    label: str
    comment: str
    ink: Ink
    /// A stream of packets, drawn as a band.
    wide: bool = false
}

pub struct Ladder { lanes: Vec<str>, arrows: Vec<Arrow>, note: str }

// ---- text stream ----

pub struct Turn { at: u64, len: u64, side: u8, frame: u32, time: f64 }

pub struct Talk { bytes: Vec<u8>, turns: Vec<Turn>, sides: Vec<str>, note: str }

// ---- form ----

pub enum Control {
    Heading, Note, Switch, Number, Line, Secret, Lines, Choice { names: Vec<str> }, Many { names: Vec<str> }
    File { save: bool }, Folder, Colour, Font, Range, Filter { capture: bool }, Time, Rows { table: str }, Button
}

/// The value is text, written as Wireshark's preferences file writes it.
pub struct Item { id: str, label: str, help: str, control: Control, value: str, first: str, fault: str, on: bool = true }

pub struct Form { title: str, items: Vec<Item>, ok: str }

// ---- what a window can hold ----

pub enum Body {
    Sheet { of: Sheet }
    Graph { of: Graph }
    Ladder { of: Ladder }
    Talk { of: Talk }
    Form { of: Form }
}
```

And the questions and answers, `src/gui/desk/ask.blood`:

```blood
namespace vamptap.desk

/// A packet of the list, as the library sees it.
pub struct Line { frame: u32, cells: Vec<str>, inks: Vec<vamptap.data.Ink>, flags: u16, related: u8 }

/// One array of bytes: the frame, or what was put together, decrypted or unpacked.
pub struct Source { name: str, bytes: Vec<u8> }

/// A line of the tree that leads to another packet or to a web page.
pub struct Link { line: u32, frame: u32, url: str }

/// The details, bytes and diagram of one packet.
pub struct Parts {
    tree: vamptap.Tree
    sources: Vec<Source>
    /// For each line of the tree, the source its bytes are in.
    source_of: Vec<u8>
    links: Vec<Link>
}

/// What the window asks of the library. `win` is the window that wants the answer.
pub enum Ask {
    Open { path: str, as_type: u32 }
    Close
    Filter { text: str }
    /// Sorts the list by a column; .None goes back to the order of the file.
    Order { column: Option<u16>, down: bool }
    Lines { win: u32, first: u32, count: u32 }
    Packet { win: u32, frame: u32 }
    /// Starts a report, named as `tshark -z` names it, and keeps it up to date.
    Watch { win: u32, report: str, filter: str }
    Unwatch { win: u32 }
    /// A menu entry on a row of a report, or a button of its window.
    Do { win: u32, verb: str, keys: Vec<u64>, value: str }
    Set { name: str, value: str }
    Mark { frames: Vec<u32>, what: u8, on: bool }
    Capture { args: Vec<str> }
}

pub enum Told {
    File { name: str, count: u32, shown: u32, dropped: u32 }
    /// The packets shown, in the order shown: after a filter, a sort or new packets.
    Shown { picks: Vec<u32>, filter: str }
    Lines { win: u32, first: u32, lines: Vec<Line> }
    Packet { win: u32, frame: u32, parts: Parts }
    Body { win: u32, rev: u64, part: u16, body: vamptap.data.Body }
    /// The filter for a row, text to copy, a file that was written.
    Text { win: u32, verb: str, text: str }
    /// Select this packet, and this field in it.
    Go { frame: u32, field: str }
    Progress { share: f32, what: str }
    Idle
    Trouble { win: u32, title: str, text: str }
}
```

- `picks` is what `App.picks` holds today, so filter, sort and the time line of v0.1 keep working on it.
- `Parts` holds v0.1's `Tree` (`src/tree.blood`), one byte array for each source, and the links. The desk fills the
  same `Tree` that v0.1's own readers fill, so one piece of drawing code shows both.
- Lua, extcap and user tables bring their own fields, columns and buttons. They become `Form` and `Sheet` as well; no
  screen has to be written for them.

## 5. The building blocks

Each block is one file in `src/gui/block/` with one shape: a struct for what the *reader* did (sorting,
scrolling, selection), an `Act` of its own, a draw function, and a `hear` function that can be tested without a window.
The screen gives the data and wraps the `Act` into its own.

```blood
pub fn table<Msg: std.Clone>(mut v: ui.View<Msg>, key: str, s: vamptap.data.Sheet, t: Table, send: |Act| -> Msg)
```

### 5.1 Table and tree: `block/table.blood`, `block/table_data.blood`

A tree is a table whose first column can fold. Statistics trees and Protocol Hierarchy have ten columns or so; making two blocks
would be making one twice. **Most of Wireshark's windows are this block**, so it comes first and gets the most care.

- *Does:* sort by any column (a number sorts as a number; in a tree, brothers are sorted among themselves), find as you type,
  fold, select one or many, move, resize, hide and show columns, quiet bars behind a number column, a total line, edit in place (for tables of rules).
  Row menu: Apply as Filter, Prepare as Filter, Find, Colorize (each with Wireshark's directions), Go to Packet, Copy.
  Copy and save as text, CSV, YAML, JSON, XML, HTML: the forms differ by window (see the ledger's rows).
- *From the toolkit:* `v.list` for the rows on screen, `v.row_at`, `paint_rect`, `ui.kit` tabs.
- *To write:* the header (drag, resize, sort), folding, columns by key, sideways scrolling, editing in place, copying.
- *`table_data.blood`* is pure: sort, find, fold and export work on a `Sheet` and give an order of rows. It is
  tested against `tshark -z` output with no window at all.

### 5.2 Graph: `block/graph.blood`, `block/plot_mesh.blood`

- *Does:* all marks of I/O Graphs; drag to move, wheel and box to zoom, one axis at a time; a dashed cross line with the values of every line;
  click to go to that packet; legend; linear and logarithmic; time or clock; keys as in Wireshark (`+ - 0 X Shift+X Y Shift+Y`, arrows, G, Z, T, Space; D-STAT-56 to 77).
  Save as PNG, BMP, JPEG and PDF, or the numbers as CSV.
- *From the toolkit:* `v.tris` for meshes; `v.text` for labels. **Not `v.canvas`**: it stops at 256 strokes.
- *To write:* everything else. `plot_mesh.blood` is pure: points in, triangles out. For each point of width it keeps first, lowest, highest and last, so
  a million points become at most a few thousand triangles. Lines get a half-clear edge one point wide, drawn as triangles with a clear outer corner,
  because the toolkit does not smooth triangle edges on Linux.
- *First thing to measure:* how many triangles a frame can hold on a slow machine. `v.tris` sends 64 bytes for each.

### 5.3 Sequence: `block/ladder.blood`

- *Does:* columns of addresses that stay at the top, arrows with ports and label, comment column, only lines on screen are drawn, click goes to the packet, fold SDP or
  RTP lines, playing calls in step with the player. Save as PDF, PNG, BMP, JPEG or the text that `tshark -z flow` prints.
- *From the toolkit:* `v.list` with one small `v.canvas` for each row (three strokes and a triangle: far under the limit).
- *To write:* the rest.

### 5.4 Text stream: `block/talk.blood`

- *Does:* two sides in two colours with a bar at the left, only one side, all of Follow's and Show Packet Bytes' forms (ASCII, C arrays, EBCDIC, hex dump, UTF-8, YAML, raw …), find, line
  numbers, packet under the mouse, select over lines, copy, print, save.
- *From the toolkit:* `v.list`, one text line for each row; `v.editor` where text is written (comments, Lua console), because it holds several lines.
- *To write:* **selecting text over many rows**: the toolkit selects inside one field only. This is the hard part.

### 5.5 Form: `block/form.blood`

- *Does:* lays out `Item`s in one column with the label above or at the left, shows a fault under its item, marks what differs from the first value (as Wireshark's bold does), right click puts it back.
- *From the toolkit:* `ui.kit` has nearly all: `field`, `switch`, `checkbox`, `radio_row`, `select`, `segments`, `slider`, `button`, `tabs`, `divider`.
- *To write:* number with a unit, packet range (`block/range.blood`, D-FILE-17 to 22), colour picker, font list, file and folder field, the filter field.
- One form shows all 6,000 protocol settings: `prefs_module_list_foreach` and `prefs_pref_foreach` give the items, `prefs_set_pref` takes the text back, `prefs_apply_all` makes it count.

### 5.6 Small parts

| File | What | Toolkit has |
|---|---|---|
| `block/menu.blood` | Menus with ticks, dots, signs and **menus in menus** | `ui.kit.menu_with` has labels, shortcuts and separators, no ticks and no second level |
| `block/filter_field.blood` | The filter field: validity, completion, history, bookmarks, drop. For display and for capture filters | v0.1's field and `suggest.blood` |
| `block/files.blood` | A window for choosing files with preview and filter | `ui.desktop.open_files` on macOS; nothing on Linux |
| `block/slip.blood` | The one line under the time line | nothing |
| `block/window.blood` | Title line, foot, empty text, filter field, "only what the filter shows" | `ui.app` windows |
| `block/paper.blood` | Writes PDF: text, lines, triangles. For printing and for saving graphs | nothing: the `pdf` package reads and merges |
| `block/spark.blood` | The small lines for interfaces, waves and tables | `v.tris` |
| `block/drag.blood` | A thing in the hand: a field, a cell, a column, a graph | `v.on_drag` |

## 6. Which screen is which block

A screen is one file in `src/gui/screen/`: its title, which report it watches, its actions, what its buttons do. Most are 50 to 200 lines.
"Library" is what the desk calls. Its file in `src/gui/desk/` has the same name.

### Tables and trees

| Screen | Ledger | File | Library |
|---|---|---|---|
| Conversations, Endpoints (27 kinds each) | D-STAT-32 to 47 | `traffic` | `conversation_table_iterate_tables`, `get_conversation_packet_func`, `get_endpoint_packet_func`; row menu `get_conversation_filter`, `get_endpoint_filter` |
| Statistics trees (60), simple tables (29), response times (17 and 4) | D-STAT-115 to 126, D-TEL-15, D-TEL-38 | `counters` | `stats_tree_get_cfg_list`, `stats_tree_packet`, `stats_tree_get_values_from_node`; `stat_tap_iterate_tables`, `stat_tap_get_field_data`; `srt_table_iterate_tables`; `rtd_table_iterate_tables` |
| Protocol Hierarchy | D-STAT-24 to 31 | `hierarchy` | `ph_stats_new` |
| Expert Information | D-ANA-55 to 65 | `expert` | the `expert` tap; the window's grouping by hand |
| Export Objects | D-FILE-61 to 66 | `objects` | `eo_iterate_tables`, `get_eo_packet_func` |
| File Set | D-FILE-67 to 68 | `file_set` | `fileset_add_dir` |
| Resolved Addresses, MAC Address Blocks | D-STAT-05 to 23, D-TOOL-08 to 12 | `addresses` | `epan/addr_resolv.c`, `epan/manuf.c` |
| Credentials | D-TOOL-06 to 07 | `credentials` | the `credentials` tap |
| VoIP Calls | D-TEL-01 to 13 | `voip` | `voip_calls_init_all_taps` |
| RTP Streams | D-TEL-68 to 86 | `rtp_streams` | `rtpstream_scan` |
| SCTP associations and chunks | D-ANA-29, D-TEL-141 to 159 | `sctp` | `sctp_stat_get_info`, `get_sctp_assoc_info` |
| UDP Multicast, TCP Duplication | D-STAT-190 to 193 | `multicast` | `ui/mcast_stream.c`; duplication by hand |
| 29West: LBT-RM, LBT-RU, UIM | D-STAT-194 to 228 | `lbm` | by hand, on the `lbm` taps |
| 3GPP MAC and RLC | D-TEL-42 to 45 | `lte` | by hand; `ui/cli/tap-macltestat.c` and `tap-rlcltestat.c` have the same counts |
| IMSI, DIS | D-TEL-39 to 41, D-TEL-64 to 67 | `imsi_dis` | `ui/tap-dis-common.c`; IMSI by hand |
| Bluetooth: attributes, devices, one device, HCI | D-WLAN-01 to 41 | `bluetooth` | by hand |
| WLAN Traffic | D-WLAN-42 to 44 | `wlan` | by hand |
| Supported Protocols, Dissector Tables | D-VIEW-20 to 26 | `supported` | `proto_get_first_protocol`, `dissector_all_tables_foreach_table` |
| Enabled Protocols | D-ANA-14 to 22, D-ANA-66 | `enabled` | `epan/disabled_protos.c` |
| Decode As | D-ANA-23 to 27 | `decode_as` | `decode_as_list`, `save_decode_as_entries` |
| Coloring Rules, Tagging Rules | D-VIEW-01 to 17 | `colouring` | `color_filters_clone`, `color_filters_apply`, `color_filters_write`; `epan/tag_rules.c` |
| Display and capture filters, macros | D-CAP-24, D-ANA-01 to 04 | `filters` | `wsutil/filter_files.c` |
| User tables (146) | N-UAT | `user_tables` | `uat_foreach_table`, `uat_add_record`, `uat_fld_tostr`, `uat_save` |
| Profiles | D-EDIT-13 to 21 | `profiles` | `ui/profile.c`, `copy_persconffile_profile` |
| Keyboard Shortcuts | D-VIEW-27 to 30 | `shortcuts` | none: from `commands.blood` |
| Manage Interfaces, remote | D-CAP-25 to 41 | `interfaces` | `capture_interface_list` |
| Packet window | D-VIEW-69, M-WIN-05 to 10 | `packet_window` | the main window's details and bytes, for one packet |

### Graphs

| Screen | Ledger | File | Library |
|---|---|---|---|
| I/O Graphs | D-STAT-48 to 77 | `io_graph` | `update_io_graph_item`, `get_io_graph_item`; moving averages by hand |
| Plots, Distribution | D-STAT-78 to 114 | `plots` | by hand, on the field values of each packet |
| TCP Stream Graphs (5) | D-STAT-146 to 189 | `tcp_graphs` | `graph_segment_list_get` |
| 3GPP RLC Graph | D-TEL-46 to 63 | `rlc_graph` | `rlc_graph_segment_list_get` |
| SCTP graphs (3) | D-TEL-160 to 178 | `sctp_graphs` | `get_sctp_assoc_info` |
| RTP and IAX2 Analysis: a table over a graph | D-TEL-20 to 37, D-TEL-87 to 100 | `stream_analysis` | `rtppacket_analyse`, `ui/tap-iax2-analysis.c` |
| RTP Player: wave forms over a table | D-TEL-101 to 140 | `player` | `decode_rtp_packet`; sound and the outside codecs by hand |

### Sequence, text

| Screen | Ledger | File | Library |
|---|---|---|---|
| Flow Graph, VoIP flow | D-STAT-127 to 145, D-TEL-14 | `flow` | `sequence_analysis_list_sort`, `sequence_analysis_get_nodes`, `sequence_analysis_dump_to_file` |
| Follow Stream (15 protocols) | D-ANA-30 to 42 | `follow` | `get_follow_by_name`, `get_follow_tap_handler` |
| Show Packet Bytes | D-ANA-43 to 54 | `show_bytes` | none: decoding and finding by hand |
| Capture File Properties, GSM MAP, MTP3, compiled filter, hash tables | D-STAT-01 to 04, D-TEL-16 to 19, D-CAP-42 to 43, D-VIEW-18 to 19 | `summaries` | `summary_fill_in`; GSM MAP and MTP3 by hand, on their taps; `dumpcap -d` for the compiled filter |
| Firewall ACL Rules | D-TOOL-01 to 05 | `firewall` | `ui/firewall_rules.c` |
| About, help, updates | D-HELP-01 to 14 | `about` | `topic_action_url`; the lists by hand |
| Lua console, text windows, dialogs, progress | D-ANA-28, D-TOOL-18 to 20, D-TOOL-49 to 53 | `lua_windows` | `funnel_ops_t` |

### Forms

| Screen | Ledger | File | Library |
|---|---|---|---|
| Open, Merge, Save As | D-FILE-01 to 14 | `open` | `cf_open`, `cf_read`, `cf_save_records`, `cf_merge_files_to_tempfile` |
| Export packets, dissections, print | D-FILE-15 to 39, D-FILE-69 to 73 | `export` | `cf_export_specified_packets`, `cf_print_packets`, `cf_write_pdml_packets`, `cf_write_csv_packets` |
| Import from Hex Dump | D-FILE-40 to 53 | `hex_dump` | `text_import` |
| Export PDUs, Strip Headers, TLS keys | D-FILE-54 to 60 | `export_pdus` | `ui/export_pdu_ui_utils.c`, `ui/tap_export_pdu.c` |
| Comments, secrets | D-EDIT-01 to 07 | `comments` | `cf_set_modified_block`, `cf_update_section_comments` |
| Time Shift | D-EDIT-08 to 12 | `time_shift` | `ui/time_shift.c` |
| Preferences: 15 pages, and one for each protocol | D-EDIT-22 to 28, P-PAGE, P-KEY | `preferences` | `prefs_module_list_foreach`, `prefs_pref_foreach`, `prefs_set_pref`, `prefs_apply_all` |
| Capture Options, Capture Information | D-CAP-01 to 23, D-CAP-50 to 52 | `capture` | `capture/`, `ui/capture_opts.c` |
| Extcap options | D-CAP-44 to 49 | `extcap` | `extcap_get_if_configuration`; 15 argument kinds become `Control`s |
| Display Filter Expression | D-ANA-05 to 13 | `expression` | `proto_get_first_protocol`, `ftype_can_eq` and its brothers |
| TLS Keylog Launcher | D-TOOL-13 to 17 | `tls_launcher` | none |

### Two that are more than a block

| Screen | Ledger | File | Made of |
|---|---|---|---|
| Theme Designer | D-VIEW-31 to 68 | `theme_designer` | a tree of colours, a form, and the real main window as its picture |
| Lua Debugger | D-TOOL-21 to 48 | `lua_debugger` | five tables, `v.editor` with break marks at the left, a console |

## 7. The main window's files

v0.1's `draw.blood` (816 lines) and `state.blood` (739) are cut into parts that different people can own. The first step moves code and
changes nothing that can be seen; `tests/window_tests.blood` and the pictures from `--picture` prove it.

| File | Holds | Ledger |
|---|---|---|
| `window.blood` | the loop, all windows, clipboard, dialogs of the system | M-WIN |
| `windows.blood` | `Win { id, kind }`, opening, closing, place and size | M-WIN |
| `commands.blood` | every command as data: ledger id, words, menu, keys for both systems, when it can be used | M-FILE to M-HELP |
| `menus.blood` | the menu, context menus, the command finder: all from `commands.blood` | M-APP |
| `theme.blood`, `icon.blood`, `picture.blood`, `suggest.blood` | as now, and Wireshark's theme files | M-LAY |
| `main/state.blood` | `App`: what is open, selected and shown | |
| `main/bar.blood` | the top bar, toolbar, filter buttons | M-TB, M-FLT |
| `main/list.blood`, `main/header.blood`, `main/strip.blood` | packets, columns, scroll picture | M-LIST |
| `main/details.blood` | the tree of one packet | M-DET |
| `main/bytes.blood` | bytes and tabs | M-BYT |
| `main/diagram.blood` | packet diagram | M-DIA |
| `main/timeline.blood`, `main/foot.blood`, `main/layout.blood` | as named | M-LIST-40, M-BAR, M-LAY |
| `main/slips.blood` | find, go to, column, setting, name, button | M-FIND, M-GO |
| `main/welcome.blood` | the first page | M-WEL |
| `desk/desk.blood`, `desk/ask.blood`, `desk/taps.blood` | the thread, the messages, reports in general | |
| `desk/file.blood` | open, read, filter, sort, save | F |
| `desk/lines.blood`, `desk/packet.blood` | a line; a packet as `Parts` | M-LIST, M-DET |
| `desk/settings.blood` | preferences, profiles, recent | P |
| `desk/live.blood` | dumpcap as a child, its messages (`capture/sync_pipe.h`), extcap | C |

Calls for the two busiest desk files:
- *A line:* `wtap_seek_read`, `epan_dissect_run`, `epan_dissect_fill_in_columns`, `color_filters_colorize_packet_all`. Only for lines on screen, and kept.
- *A packet:* `epan_dissect_run` with a visible tree, then `proto_tree_children_foreach`; the text of a line is the item's own, or `proto_item_fill_label`; its filter is `proto_construct_match_selected_string`. The desk
  keeps the last packet of each window ready, because menus ask about it.

## 8. What the toolkit has, and what is missing

`ui` 0.0.24, read in its sources and guide.

| Need | State | What we do |
|---|---|---|
| Rows of any number | `v.list` | use it |
| Many windows | `ui.app.Runner` | use it |
| Right and middle click, wheel, keys with modifiers | `v.on_input` | use it |
| Fields, switches, lists, tabs, tooltips, dialogs | `ui.kit` | use it, with our colours |
| Tests without a screen | `ui.FakeShell`, `--picture` | use it for every block |
| Large drawings | `v.tris` | write the graph on it |
| Nested menus, ticks | missing in `ui.kit` | write |
| **Our own entries in the Mac's menu bar** | **missing**: the shell makes App, Edit, View, Window | our own bar in its place, `src/native/menu_mac.m`; see section 11 |
| **⌘W, ⌘M reach us** | the shell's own Window menu takes them | they reach us, because that menu is no longer in the bar; see section 11 |
| **Files dropped on the window** | a number is reserved for it (`CAP_FILE_DROP`), nothing sends it | ask for it; until then Open and paste of files (`clipboard_read_files`) |
| Choosing files on Linux | `ui.desktop` answers `Unsupported` | `block/files.blood` |
| Printing | missing | write PDF, then `lpr` |
| Selecting text over many rows | missing | write in `talk.blood` |
| List of fonts | not found | a field for the name, and a short list we ship |
| Playing sound | standalone cross-platform audio package (`pkg/audio/`) | see section 11 |
| Screen reader and composed letters on Linux (Wayland), sideways wheel on Linux | missing | say so in the README |

Not the toolkit, but the same kind of thing: `package.blood` allows `.Fs .Env .Stdio .Clock .Scheduler`. dumpcap, extcap and `lpr` need `.Process`;
asking DNS, remote capture and sharkd need `.Net`.

## 9. Keys

**The rule:** the ledger has every shortcut in Wireshark's menus, and we take them all as they are. Qt's Ctrl is ⌘ on macOS and Alt is ⌥.
In the toolkit both ⌘ and Linux's Ctrl are `cmd`, so one entry serves both. These are not made by the rule:

| | macOS | Linux |
|---|---|---|
| Reset Colorization | ⌃Space | Ctrl+Space |
| Next, previous packet in the conversation | ⌃. ⌃, | Ctrl+. Ctrl+, |
| Next, previous pane | ⌃Tab ⌃⇧Tab | Ctrl+Tab Ctrl+Shift+Tab |
| Full screen | ⌃⌘F | F11 |
| Recent file 1 to 10 | ⌃0 to ⌃9 | none |
| Find in the packet's own window | ⌥⌘F | Ctrl+Alt+F |

**Second keys**, which Wireshark's menus do not show. The first key of a command is the one shown in ours:

| | |
|---|---|
| Preferences | ⌘, on a Mac, where every program has it. ⇧⌘P works too |
| Go to the filter | ⌘L (Ctrl+L), from v0.1 |
| Zoom in | ⌘= (Ctrl+=), so that ⇧ is not needed |
| Next, previous packet | F8 and F7, as in Wireshark's code |

**What changes from v0.1:**

| Key | v0.1 | Now, as in Wireshark |
|---|---|---|
| ⌘F | filter | Find Packet. The filter is ⌘/, and ⌘L stays as a second way |
| ⌘D | dark or light | Ignore packet. Dark or light is in View |
| ⌘↑ ⌘↓ | first, last packet | previous, next packet, from any pane. First and last are ⌘Home and ⌘End |
| Double-click, Enter on a packet | its conversation | the packet in its own window. The conversation is a button in the details' head, and in the menu |
| A letter typed in the list | nothing | starts the filter (M-FLT-22) |

**One more, our own:** ⇧⌘/ (Ctrl+Shift+/) finds any command by its words and shows its key. No Wireshark menu uses it. With
some 360 menu entries this is the fastest menu.

**While the filter field has the keyboard** it takes arrows, delete, undo, copy and paste before `v.key` sees them. The keys that go from packet to
packet work from every pane (M-LIST-39), so ⌘↑ ⌘↓ ⌘Home ⌘End need `v.on_key` on each field of the main window. ⌘← and ⌘→ stay with the field.

A test walks through the ledger's `M-` rows and fails if a shortcut is missing in `commands.blood`, or used twice.

## 10. The order of building

Each line is one person's work, on files nobody else touches. The desk can be built with a made-up library, and the screens with made-up data, so
nobody waits for the translator until step 3.

**Step 0: one person, short.** `data.blood`, `desk/ask.blood`, `commands.blood` from the ledger, the cut of `draw.blood` and `state.blood`, and an empty file for every screen, so that the list of screens in `windows.blood` never
has to be touched again. Also: ask for the missing parts of the toolkit.

**Step 1: the blocks.** Six people at once.

| | Files | Tested with |
|---|---|---|
| A | `block/table*.blood` | the output of `tshark -z conv,tcp` and `-z http,tree` read into a `Sheet` |
| B | `block/graph.blood`, `block/plot_mesh.blood`, `block/spark.blood` | a sine, a million points, one point, none |
| C | `block/form.blood`, `block/range.blood`, `block/filter_field.blood` | `tshark -G currentprefs` read into a `Form` |
| D | `block/talk.blood`, `block/ladder.blood`, `block/paper.blood` | `tshark -z follow…`, `-z flow…` |
| E | `block/menu.blood`, `block/window.blood`, `block/slip.blood`, `block/files.blood`, `block/drag.blood`, `menus.blood`, `windows.blood` | `ui.FakeShell` |
| F | `desk/desk.blood`, `desk/taps.blood`, `src/over/window.blood` | a pretended library that answers slowly |

**Step 2: the main window.** Four people: list and header; details, bytes, diagram; bar, slips, foot, layout; welcome and theme. They need A, C and E.

**Step 3: the library arrives.** `desk/file.blood`, `desk/lines.blood`, `desk/packet.blood`, `desk/settings.blood`. **The first real proof:** open a file with HTTP in it and see the same list and tree as `tshark` and `tshark -V`.

**Step 4: screens, in groups that share nothing.** In this order, because it is how often people use them:

1. `traffic`, `follow`, `expert`, `hierarchy`, `summaries`
2. `open`, `export`, `preferences`, `profiles`, `filters`, `colouring`, `decode_as`, `enabled`
3. `io_graph`, `tcp_graphs`, `flow`, `counters`
4. `objects`, `show_bytes`, `comments`, `time_shift`, `export_pdus`, `hex_dump`, `packet_window`, `user_tables`, `addresses`
5. `capture`, `interfaces`, `extcap` with `desk/live.blood`. One person can begin this in step 1: dumpcap's side does not need the window
6. `voip`, `rtp_streams`, `stream_analysis`, `player`, `sctp`, `sctp_graphs`
7. `plots`, `lte`, `rlc_graph`, `bluetooth`, `wlan`, `lbm`, `multicast`, `imsi_dis`
8. `lua_windows`, `lua_debugger`, `theme_designer`, `credentials`, `firewall`, `supported`, `tls_launcher`, `file_set`, `expression`, `shortcuts`, `about`

**A screen is done when** its numbers equal those of the program named in its ledger row, on three captures; it
has a window test for its actions and a picture in dark and light; and the ledger row says so.

**What to hold on to**

| | Goal |
|---|---|
| File on screen | v0.1's time (97 ms for 791,615 packets), whatever the library does |
| Any key or wheel | drawn in the next frame: the main thread never waits for the desk |
| Sort or find in 100,000 rows | under 100 ms |
| Graph with ten lines of a million points | moves without a missed frame |
| Nothing happens | no wake-ups at all |

These are goals, not measurements, except the first.

## 11. Questions for whoever leads

1. **The Mac's menu bar.** Decided: real menus. `src/native/menu_mac.m` puts a bar of our own in the place of the toolkit's; `src/gui/menu_bar.blood` fills it from
   `commands.blood` through `menus.blood`, so the bar, the menu in the window (Linux) and the command finder can never differ. How the two live together:
   - *What is the toolkit's stays the toolkit's.* Its entries are moved into our bar with their targets: Hide, Hide Others, Show All and Quit at the end of the App menu;
     Undo, Cut, Copy, Paste and Select All at the start of Edit. Full Screen is AppKit's own entry, at Wireshark's place in View.
   - *What a Mac has elsewhere goes there.* About and Preferences… (⌘,) are in the App menu and not in Help and Edit; Quit is not in File. Wireshark's submenu Edit > Copy
     is called **Copy from Packet** here, because the usual Copy stands above it. Window has Minimize, Zoom, Bring All to Front and the list of windows, and stands before Help.
   - *Keys have one way.* The bar shows our keys and never acts on them: every key goes to the window, which knows what has the keyboard (`commands.bind`). Otherwise ⌘← would
     fold the tree while one types in the filter. Only the entries of the toolkit and of AppKit act on their keys (⌘Q, ⌘H, ⌃⌘F).
   - *While the system's own Open or Save panel is there* it is the other way round: Cut, Copy and Paste work in the panel, and our entries do nothing.
   - *The loop.* At the top of each turn: `while let run = bar.taken()`, and run it like any other command. At the end of a turn: `bar.show(facts, live)`, which sends only the
     menus that have changed. A choice wakes the loop. While a menu of the bar is open the system holds the loop, as in every Mac program: a capture goes on in dumpcap,
     and the list catches up when the menu closes.
   - *Help* has no search field of the system. It would take ⇧⌘/, which is our command finder, and the finder also knows why a command cannot be used.
2. **⌘W and ⌘M.** Decided: both are Wireshark's, and need no `tabbed`, because the toolkit's Window menu is gone from the bar.
   - ⌘W in the main window is File > Close: it closes the capture and asks first if packets would be lost. With no capture open it does nothing. In every other window it closes that window.
     File > Close from the menu does the same as the key would: it is for the window in front.
   - ⌘M is Mark/Unmark. Minimize is in the Window menu without a key, and on the yellow button. (AppKit gives ⌘M by itself to every entry with the action
     `performMiniaturize:`, so ours has an action of its own. A test holds this.)
3. **Colour at the start.** Edge is calm; people who come from Wireshark expect full rows. I propose Edge, and Full by itself when the profile has its own `colorfilters` file.
4. **Sound** for the RTP Player is implemented: decoding, SpeexDSP resampling, mixing, and WAV/AU export run in Blood, and live playback uses the standalone cross-platform audio package (`pkg/audio/`).
5. **Compiled plugins** (`N-PLG`) cannot be loaded into translated code. The ones that come with Wireshark are translated with the rest; others never work. The README should say so.
6. **Outside libraries.** Decided and implemented: c-ares, libssh, SpeexDSP, and all 11 audio codec plugins are translated in `port/cenv`, while GnuTLS (RSA keys and PKCS #12 over libgcrypt), Kerberos, and Snappy are provided by translated C shims (`port/cenv/tools/port/`). Only PKCS #11 tokens and external compiled `.so` plugins remain out of scope because Blood has no `dlopen`.
