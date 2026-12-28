/* cenv/overlay/exceptions.h
 *
 * Stands in for Wireshark's epan/exceptions.h (see overlay.yaml). The exception
 * numbers and the macros' use are Wireshark's; what the TRY family expands to is
 * for the translator. TRY.md describes it.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once
#include "except.h"
#include <wsutil/ws_assert.h>

#define XCEPT_GROUP_WIRESHARK 1

#define BoundsError		1
#define ContainedBoundsError	2
#define ReportedBoundsError	3
#define FragmentBoundsError	4
#define TypeError		5
#define DissectorError		6
#define ScsiBoundsError		7
#define OutOfMemoryError	8
#define ReassemblyError         9

#define CATCH_NONFATAL_ERRORS \
	CATCH4(ReportedBoundsError, ContainedBoundsError, ScsiBoundsError, ReassemblyError)

#define CATCH_BOUNDS_ERRORS \
	CATCH5(BoundsError, FragmentBoundsError, ReportedBoundsError, \
	       ContainedBoundsError, ScsiBoundsError)

#define CATCH_BOUNDS_AND_DISSECTOR_ERRORS \
	CATCH7(BoundsError, FragmentBoundsError, ContainedBoundsError, \
	       ReportedBoundsError, ScsiBoundsError, DissectorError, \
	       ReassemblyError)

/* Declared here, defined nowhere: the translator knows them by name. */
int __port_try(except_t *exc);
int __port_exc_is(unsigned long code);
int __port_exc_any(void);
int __port_finally(void);
void __port_endtry(void);
WS_NORETURN void __port_rethrow(void);

#define TRY \
{ \
	except_t __port_exc; \
	except_t *exc = &__port_exc; \
	if (__port_try(exc)) \
		/* user's code goes here */

#define ENDTRY \
	__port_endtry(); \
}

#define CATCH(x) \
	if (__port_exc_is(x))

#define CATCH2(x,y) \
	if (__port_exc_is(x) || __port_exc_is(y))

#define CATCH3(x,y,z) \
	if (__port_exc_is(x) || __port_exc_is(y) || __port_exc_is(z))

#define CATCH4(w,x,y,z) \
	if (__port_exc_is(w) || __port_exc_is(x) || __port_exc_is(y) || __port_exc_is(z))

#define CATCH5(v,w,x,y,z) \
	if (__port_exc_is(v) || __port_exc_is(w) || __port_exc_is(x) || __port_exc_is(y) || \
	    __port_exc_is(z))

#define CATCH6(u,v,w,x,y,z) \
	if (__port_exc_is(u) || __port_exc_is(v) || __port_exc_is(w) || __port_exc_is(x) || \
	    __port_exc_is(y) || __port_exc_is(z))

#define CATCH7(t,u,v,w,x,y,z) \
	if (__port_exc_is(t) || __port_exc_is(u) || __port_exc_is(v) || __port_exc_is(w) || \
	    __port_exc_is(x) || __port_exc_is(y) || __port_exc_is(z))

#define CATCH_ALL \
	if (__port_exc_any())

#define FINALLY \
	if (__port_finally())

#define THROW(x) \
	except_throw(XCEPT_GROUP_WIRESHARK, (x), NULL)

#define THROW_ON(cond, x) G_STMT_START { \
	if ((cond)) \
		except_throw(XCEPT_GROUP_WIRESHARK, (x), NULL); \
} G_STMT_END

#define THROW_MESSAGE(x, y) \
	except_throw(XCEPT_GROUP_WIRESHARK, (x), (y))

#define THROW_MESSAGE_ON(cond, x, y) G_STMT_START { \
	if ((cond)) \
		except_throw(XCEPT_GROUP_WIRESHARK, (x), (y)); \
} G_STMT_END

#define THROW_FORMATTED(x, ...) \
	except_throwf(XCEPT_GROUP_WIRESHARK, (x), __VA_ARGS__)

#define VTHROW_FORMATTED(x, format, args) \
	except_vthrowf(XCEPT_GROUP_WIRESHARK, (x), format, args)

#define GET_MESSAGE			except_message(exc)

#define RETHROW				{ __port_rethrow(); }

#define EXCEPT_CODE			except_code(exc)

/* { __port_cleanup_push(f, a); ... __port_cleanup_pop(call); } */
void __port_cleanup_push(void (*func)(void *), void *context);
void __port_cleanup_pop(int call);

#define CLEANUP_PUSH(f,a)		{ __port_cleanup_push((f),(a))
#define CLEANUP_POP			__port_cleanup_pop(0); }
#define CLEANUP_CALL_AND_POP		__port_cleanup_pop(1); }

#define CLEANUP_PUSH_PFX(pfx,f,a)	{ __port_cleanup_push((f),(a))
#define CLEANUP_POP_PFX(pfx)		__port_cleanup_pop(0); }
#define CLEANUP_CALL_AND_POP_PFX(pfx)	__port_cleanup_pop(1); }

/* epan/wslua/init_wslua.c compares the exception stack with its own cleanup entry after a Lua error, because a longjmp
 * may have skipped a TRY block. That cannot happen in the port, so the two are always equal here. */
#define except_sn			(*(struct except_stacknode *)0)
#define except_get_top()		((const struct except_stacknode *)0)
#define except_set_top(node)		((void)0)
