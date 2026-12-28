/* cenv/include/wctype.h: written by hand for the 32-bit target of the port. Constants and layouts follow macOS. */
#pragma once
#include "_types.h"
typedef unsigned int wctype_t;
typedef int wctrans_t;
#ifndef WEOF
#define WEOF ((wint_t)-1)
#endif
int iswalnum(wint_t); int iswalpha(wint_t); int iswblank(wint_t); int iswcntrl(wint_t); int iswdigit(wint_t);
int iswgraph(wint_t); int iswlower(wint_t); int iswprint(wint_t); int iswpunct(wint_t); int iswspace(wint_t);
int iswupper(wint_t); int iswxdigit(wint_t); int iswctype(wint_t, wctype_t);
wint_t towlower(wint_t);
wint_t towupper(wint_t);
wctype_t wctype(const char *);
