/* cenv/include/sys/sysctl.h: written by hand for the 32-bit target of the port. Constants and layouts follow macOS. */
#pragma once
#include <sys/types.h>
#define CTL_KERN 1
#define CTL_VM 2
#define CTL_HW 6
#define KERN_OSTYPE 1
#define KERN_OSRELEASE 2
#define KERN_PROC 14
#define HW_MACHINE 1
#define HW_MODEL 2
#define HW_NCPU 3
#define HW_PHYSMEM 5
#define HW_MEMSIZE 24
int sysctl(int *, unsigned int, void *, size_t *, void *, size_t);
int sysctlbyname(const char *, void *, size_t *, void *, size_t);
int sysctlnametomib(const char *, int *, size_t *);
/* Only the members that Wireshark reads. */
#define KERN_PROC_PID 1
#define KERN_PROCARGS2 49
#define KERN_ARGMAX 8
#define MAXCOMLEN 16
struct extern_proc { struct timeval p_starttime; pid_t p_pid; char p_comm[MAXCOMLEN + 1]; };
struct kinfo_proc { struct extern_proc kp_proc; struct { struct { uid_t p_ruid; } e_pcred; pid_t e_ppid; } kp_eproc; };
