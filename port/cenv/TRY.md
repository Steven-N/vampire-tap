# TRY, CATCH, FINALLY, and setjmp under `c2blood`

Vampire Tap translates Wireshark's **real upstream** `epan/except.c` and `epan/exceptions.h` directly via `c2blood` — there is no custom `overlay/exceptions.h` and no hand-written `except_*` reimplementation in `src/rt/`.

## How `TRY` / `CATCH` / `FINALLY` / `CLEANUP` work

Wireshark's `epan/exceptions.h` expands `TRY`/`CATCH`/`FINALLY`/`ENDTRY` and `CLEANUP_PUSH`/`CLEANUP_POP` onto `epan/except.c`'s linked-list exception stack (`except_setup_try`, `except_setup_clean`, `except_pop`, `except_throw`, `except_rethrow`), using standard C `setjmp` / `longjmp` on each frame's `jmp_buf`.

`c2blood` lowers every C `setjmp` / `longjmp` onto Blood's structured `try`/`catch { rt.Thrown }` with activation-scoped marks on `rt.Cx` (`c.mark(env)`, `c.try_land(env)`, `c.landed(env, mark)`, `c.longjmp(env, val)`):

- `c.mark(env)` saves a unique activation mark for `env` (superseding any earlier active mark for the same `env` when a `TRY` block re-arms its `jmp_buf` for `CATCH`/`FINALLY` phase transitions).
- `c.longjmp(env, val)` throws `rt.Thrown` with `c.exc_group = rt.JUMP_GROUP`, `c.exc_code = env`, `c.exc_data = val`.
- Unwinding pops frames until the matching `try_land(env)` catches it and resumes at the corresponding `setjmp` return site with `val` (or `1` if `val == 0`).
- Functions with nested or non-tail `setjmp` calls (such as Wireshark's `TRY`/`CATCH`/`FINALLY` state machine) are lowered via `c2blood`'s flattened CFG dispatcher so every `longjmp` target stays inside the active `try` loop.

### Patch note (`packet-http3.c`)

Wireshark's `epan/dissectors/packet-http3.c` had three `break;` statements inside a `TRY` body (which leave the surrounding `while` loop without popping the `TRY` frame in upstream Wireshark too). `port/cenv/tools/patches/wireshark.patch` replaces those three `break;` statements with `can_continue = false;` so `ENDTRY` always executes cleanly.

### Desk save/restore

`src/gui/desk/desk.blood` saves and restores both `rt.Cx`'s `SaveMark` (`c.save_mark()` / `c.restore_mark()`) and Wireshark's `except_get_top()` / `except_set_top()` across re-entrant desk operations.

## Other `setjmp` users

- `epan/ftypes/ftype-time.c`, `libpcap-1.10.1/gencode.c`, and `libpcap-1.10.1/optimize.c` all translate directly through `c2blood`'s generic `setjmp`/`longjmp` support.

## Lua

Lua's error handling (`luaD_rawrunprotected` in `ldo.c`) still uses `libcfg/luaport.h`:

    LUAI_TRY(L, c, f, ud)   port_lua_call(f, L, ud, c)
    LUAI_THROW(L, c)        port_lua_throw(c)

`port_lua_call` and `port_lua_throw` live in `src/rt/except.blood` and use `rt.LUA_GROUP` on `rt.Thrown`, so a Wireshark exception passing through `port_lua_call` is not swallowed as a Lua error.
