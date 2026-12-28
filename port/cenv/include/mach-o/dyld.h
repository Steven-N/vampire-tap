/* cenv/include/mach-o/dyld.h: written by hand for the 32-bit target of the port. Constants follow macOS. */
#pragma once
#include <stdint.h>
int _NSGetExecutablePath(char *, uint32_t *);
