/* cenv/include/iconv.h: written by hand for the 32-bit target of the port. Constants follow macOS. */
#pragma once
#include "_types.h"
typedef struct __iconv *iconv_t;
iconv_t iconv_open(const char *, const char *);
size_t iconv(iconv_t, char **, size_t *, char **, size_t *);
int iconv_close(iconv_t);
