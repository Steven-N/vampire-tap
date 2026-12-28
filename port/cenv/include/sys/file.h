/* cenv/include/sys/file.h: written by hand for the 32-bit target of the port. Constants and layouts follow macOS. */
#pragma once
#include <fcntl.h>
#define LOCK_SH 1
#define LOCK_EX 2
#define LOCK_NB 4
#define LOCK_UN 8
int flock(int, int);
