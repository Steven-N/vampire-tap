/* cenv/include/_types.h: written by hand for the 32-bit target of the port. Constants and layouts follow macOS. */
#pragma once
typedef __SIZE_TYPE__ size_t;
typedef long ssize_t;
typedef __WCHAR_TYPE__ wchar_t;
typedef __WINT_TYPE__ wint_t;
typedef long long off_t;
typedef long long time_t;
typedef unsigned long clock_t;
typedef int pid_t;
typedef unsigned int uid_t;
typedef unsigned int gid_t;
typedef unsigned short mode_t;
typedef int dev_t;
typedef unsigned long long ino_t;
typedef unsigned short nlink_t;
typedef long long blkcnt_t;
typedef int blksize_t;
typedef unsigned int id_t;
typedef int suseconds_t;
typedef unsigned int useconds_t;
typedef int key_t;
typedef unsigned int socklen_t;
typedef unsigned char u_char;
typedef unsigned short u_short;
typedef unsigned int u_int;
typedef unsigned long u_long;
typedef unsigned short ushort;
typedef unsigned int uint;
typedef char *caddr_t;
typedef int errno_t;
typedef size_t rsize_t;
struct timespec { time_t tv_sec; long tv_nsec; };
struct timeval { time_t tv_sec; suseconds_t tv_usec; };
#ifndef NULL
#define NULL ((void *)0)
#endif
