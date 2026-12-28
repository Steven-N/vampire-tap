/* cenv/include/libproc.h: written by hand for the 32-bit target of the port. Constants follow macOS. */
#pragma once
#include <sys/proc_info.h>
int proc_listallpids(void *, int);
int proc_pidinfo(int, int, uint64_t, void *, int);
int proc_pidfdinfo(int, int, int, void *, int);
int proc_name(int, void *, uint32_t);
int proc_pidpath(int, void *, uint32_t);
