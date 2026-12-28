# TRY, CATCH, FINALLY in the trees

`overlay/exceptions.h` stands in for `epan/exceptions.h`. It gets there by a clang file system overlay
(`-ivfsoverlay overlay/overlay.yaml`), not by include order: sources in `epan/` write `#include
"exceptions.h"`, and quotes look in the source's own directory first. Wireshark's source is untouched.

## The shape is a flat row of ifs, not a switch

The plan was `switch (__port_try(0)) { case 0: ... }`. That does not work, for two reasons:

- `break` and `continue` in the body must leave the *surrounding* loop, as in Wireshark's own macros. In a
  switch, `break` would silently stop at the switch. `epan/dissectors/packet-http3.c` does this for real
  (lines 2771, 2804, 2837).
- A macro cannot know whether it is the first CATCH, and `else` would attach itself to an `if` in a body
  without braces.

So this source

    TRY body
    CATCH(BoundsError) h1
    CATCH2(ReportedBoundsError, ScsiBoundsError) h2
    CATCH_ALL h3
    FINALLY f
    ENDTRY;

is read as

    {
        except_t __port_exc;
        except_t *exc = &__port_exc;
        if (__port_try(exc)) body
        if (__port_exc_is(1)) h1
        if (__port_exc_is(3) || __port_exc_is(7)) h2
        if (__port_exc_any()) h3
        if (__port_finally()) f
        __port_endtry();
    }
    ;

The tree is always one `CompoundStmt` whose `inner` is exactly:

| # | node | how to know it |
|---|---|---|
| 1 | `DeclStmt` > `VarDecl` | name `__port_exc`. **This marks a TRY block** |
| 2 | `DeclStmt` > `VarDecl` | name `exc` |
| 3 | `IfStmt` | condition: call of `__port_try`. The then-part is the body |
| 4.. | `IfStmt`, any number | condition: `__port_exc_is(code)`, or several joined by `\|\|`, or `__port_exc_any()` |
| | `IfStmt`, 0 or 1 | condition: `__port_finally()` |
| last | `CallExpr` | `__port_endtry()` |

No `else` ever occurs. Bodies are a `CompoundStmt` or one single statement. This order and nothing else was
checked for all 235 TRY blocks of Wireshark 5.0.1 (`tools/tryescapes.awk`). The empty statement after
`ENDTRY;` stands outside the block.

    CompoundStmt
    |-DeclStmt
    | `-VarDecl __port_exc 'except_t'
    |-DeclStmt
    | `-VarDecl exc 'except_t *' cinit
    |   `-UnaryOperator '&' > DeclRefExpr '__port_exc'
    |-IfStmt
    | |-CallExpr 'int' > ImplicitCastExpr <FunctionToPointerDecay> > DeclRefExpr '__port_try'; ImplicitCastExpr > DeclRefExpr 'exc'
    | `-CompoundStmt                       (body)
    |-IfStmt
    | |-BinaryOperator '||'
    | | |-CallExpr '__port_exc_is' ; ImplicitCastExpr <IntegralCast> > IntegerLiteral 3
    | | `-CallExpr '__port_exc_is' ; ImplicitCastExpr <IntegralCast> > IntegerLiteral 7
    | `-CompoundStmt                       (h2)
    |-IfStmt
    | |-CallExpr '__port_finally'
    | `-CompoundStmt                       (f)
    `-CallExpr '__port_endtry'

`RETHROW` is `{ __port_rethrow(); }`. It is only used in handlers (Wireshark asserts that).
`THROW(x)` is a call of `except_throw(1, x, NULL)`, `THROW_FORMATTED` of `except_throwf(1, x, fmt, ...)`.
`EXCEPT_CODE` is `exc->except_id.except_code` and `GET_MESSAGE` is `exc->except_message`: plain memory reads.
`except_t` is 16 bytes: `except_id.except_group` at 0, `except_id.except_code` at 4, `except_message` at 8,
`except_dyndata` at 12.

## What it must do

`pending` and `entered` belong to one TRY block and start false.

1. **Body.** If it throws X: write X to `*exc` (group, code, message, dyndata), `pending = true`. The rest of the
   body is not run.
2. **Handlers**, in order. If `pending && !entered` and the condition holds (`exc->except_id.except_code` is one of
   the codes; `__port_exc_any` always holds): `entered = true`, `pending = false`, run the handler.
   - The handler throws Y: free the old `exc->except_dyndata`, write Y to `*exc`, `pending = true`.
   - The handler does `RETHROW`: `pending = true`, `*exc` stays as it is. The rest of the handler is not run.
   - In both cases no other handler looks at it, because `entered` is true.
3. **FINALLY** runs once, whether or not anything was thrown or caught. If it throws Z: free the old dyndata, write
   Z to `*exc`, `pending = true`. The rest of FINALLY is not run, and it is not started again.
4. **`__port_endtry()`**: if `pending`, throw `*exc` onward with its message and dyndata (the next TRY outside owns
   and frees them). If not, free `exc->except_dyndata` (0 is fine). A message made by `THROW_FORMATTED` lives in
   dyndata, so it may be read until here and not later.

Locals keep the value they had when the exception was thrown. (C promises this only for `volatile` ones; Wireshark
marks those it needs.) A throw with no TRY outside goes to the handler set by `except_unhandled_catcher`, then aborts.

**Leaving by a jump.** Wireshark's comment says: "Never use 'goto' or 'return' inside the TRY, CATCH*, or FINALLY
blocks." No unit has a `return`, or a `goto` or `continue` out of a block. The `goto done` in packet-gssapi.c and
`goto bad_message` in packet-negoex.c go to labels in the same body. Three `break`s do leave:
`dissect_http3_qpack_decoder_stream` in packet-http3.c, lines 2771, 2804 and 2837, out of the body to the end of the
`while` loop around it. They must simply leave: no handler, no FINALLY (there is none), the TRY block is over.
(In the real program its entry stays on the exception stack by mistake, and a later exception can find it.
There is nothing useful to copy there.)

## Cleanup handlers

`CLEANUP_PUSH(f, a); rest; CLEANUP_CALL_AND_POP;` is read as

    { __port_cleanup_push((f), (a)); rest; __port_cleanup_pop(1); }

and `CLEANUP_POP` as `__port_cleanup_pop(0)`. The block is a `CompoundStmt` whose first statement is the call of
`__port_cleanup_push` and whose last is `__port_cleanup_pop`; the `_PFX` macros give the same. `f` is
`void (*)(void *)`, and `f` and `a` are evaluated once, at the push. If `rest` throws, call `f(a)` and let the exception
go on. At the pop, call `f(a)` if the argument is 1. In both cases `f` runs once.
Used in: epan/wscbor.c, epan/wslua/init_wslua.c, and in epan/dissectors packet-cose.c, -h245.c, -pkcs12.c, -pkinit.c, -protobuf.c, -rdp_dr.c,
-socks.c, -tcp.c, -xmpp.c, -xmpp-utils.c.

## By hand

`epan/except.c` parses, but it is the setjmp machinery itself (`do_throw` calls `longjmp`). Leave the unit out and write
these by hand: `except_init`, `except_deinit`, `except_throw`, `except_throwd`, `except_throwf`, `except_vthrowf`,
`except_rethrow`, `except_code`, `except_group`, `except_message`, `except_data`, `except_take_data`,
`except_unhandled_catcher`, `except_set_allocator`, `except_alloc`, `except_free`. `except_setup_try`,
`except_setup_clean` and `except_pop` are then called by nothing.

`epan/wslua/init_wslua.c` compares `except_get_top()` with its own `except_sn` after a Lua error, because a `longjmp` may
have skipped a TRY block. That cannot happen in the port. `overlay/exceptions.h` makes both a null pointer, so the
comparison is `0 != &*0`, always false, and its body is dead.

## setjmp elsewhere

Three units call `setjmp` themselves. In all of them the call is the whole condition of an `if`:

    if (setjmp(BUF)) A   or   if (setjmp(BUF) != 0) A        followed by the REST of the block

Read it as `try { REST } catch (error thrown by longjmp on this BUF) { A }`. `A` always leaves the function or jumps
to its end. The number given to `longjmp` is always 1 and never looked at. In the tree: an `IfStmt` whose condition is a
`CallExpr` of `setjmp`, alone or as the left side of a `BinaryOperator` `!=`. `jmp_buf` is an array of int, so BUF can be
the name of the throw.

- `epan/ftypes/ftype-time.c`: overflow in date sums. `_nstime_add` and three more functions take the `jmp_buf` as a parameter.
- `libpcap-1.10.1/gencode.c`: `cstate->top_ctx`. One `setjmp` near the start of each of the 51 functions that the grammar
  calls, and one in `pcap_compile`, in an inner block around `gen_retblk` (nothing after that block throws).
  `bpf_error` jumps to the one that ran last, which is the innermost that is still running.
- `libpcap-1.10.1/optimize.c`: `opt_state.top_ctx` and `conv_state.top_ctx`, one each.

## Lua

Lua's own errors use `setjmp` in one place, `luaD_rawrunprotected` in ldo.c. `libcfg/luaport.h` (from `tools/files/`)
replaces the two macros that Lua offers for this by two calls:

    LUAI_TRY(L, c, f, ud)   port_lua_call(f, L, ud, c)
    LUAI_THROW(L, c)        port_lua_throw(c)

`port_lua_call` runs `f(L, ud)`. `port_lua_throw` never returns: it ends the `port_lua_call` whose `c` is the same
pointer; the status is already in `c->status`. Both are written by hand in the port's `src/rt/except.blood`.
A Wireshark exception that passes through `port_lua_call` is not a Lua error and must go on.
