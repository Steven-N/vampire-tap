#pragma once
/* Lua errors: LUAI_TRY runs f in a protected call, LUAI_THROW ends it. Hand-written like the __port_* functions of exceptions.h. */
struct lua_longjmp;
struct lua_State;
#define LUAI_TRY(L,c,f,ud) port_lua_call((f), (L), (ud), (c))
#define LUAI_THROW(L,c) port_lua_throw(c)
#define luai_jmpbuf int
void port_lua_call(void (*f)(struct lua_State *, void *), struct lua_State *L, void *ud, struct lua_longjmp *c);
__attribute__((noreturn)) void port_lua_throw(struct lua_longjmp *c);
