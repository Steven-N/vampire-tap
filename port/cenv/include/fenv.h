/* cenv/include/fenv.h: written by hand for the 32-bit target of the port. Constants and layouts follow macOS. */
#pragma once
typedef unsigned long long fexcept_t;
typedef struct { unsigned long long __fpsr; unsigned long long __fpcr; } fenv_t;
#define FE_INVALID 0x0001
#define FE_DIVBYZERO 0x0002
#define FE_OVERFLOW 0x0004
#define FE_UNDERFLOW 0x0008
#define FE_INEXACT 0x0010
#define FE_ALL_EXCEPT 0x009f
#define FE_TONEAREST 0
int feclearexcept(int);
int feraiseexcept(int);
int fetestexcept(int);
int fegetround(void);
int fesetround(int);
