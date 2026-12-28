/* cenv/include/xlocale.h: written by hand for the 32-bit target of the port. Constants and layouts follow macOS. */
#pragma once
#include <locale.h>
#include <stdarg.h>
double strtod_l(const char *, char **, locale_t);
int snprintf_l(char *, size_t, locale_t, const char *, ...);
long long strtoll_l(const char *, char **, int, locale_t);
unsigned long long strtoull_l(const char *, char **, int, locale_t);
