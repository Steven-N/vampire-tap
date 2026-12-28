/* cenv/include/sys/utsname.h: written by hand for the 32-bit target of the port. Constants and layouts follow macOS. */
#pragma once
struct utsname { char sysname[256], nodename[256], release[256], version[256], machine[256]; };
int uname(struct utsname *);
