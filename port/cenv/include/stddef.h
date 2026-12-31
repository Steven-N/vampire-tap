/* cenv/include/stddef.h: written by hand for the 32-bit target of the port. Constants and layouts follow macOS. */
#pragma once
/* Clang's JSON AST omits the member name from OffsetOfExpr; wrapping in sizeof(char[...+1])-1 folds it to an integer constant. */
#include "_types.h"
typedef __PTRDIFF_TYPE__ ptrdiff_t;
typedef union { long long ll; double d; } max_align_t;
#undef offsetof
#define offsetof(t, m) (sizeof(char[__builtin_offsetof(t, m) + 1]) - 1)
