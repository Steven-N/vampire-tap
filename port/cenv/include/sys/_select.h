/* cenv/include/sys/_select.h: written by hand for the 32-bit target of the port. Constants and layouts follow macOS. */
#pragma once
#define FD_SETSIZE 1024
typedef struct fd_set { int fds_bits[32]; } fd_set;
#define FD_SET(n, p) ((p)->fds_bits[(n) >> 5] |= (int)(1u << ((n) & 31)))
#define FD_CLR(n, p) ((p)->fds_bits[(n) >> 5] &= ~(int)(1u << ((n) & 31)))
#define FD_ISSET(n, p) (((p)->fds_bits[(n) >> 5] & (int)(1u << ((n) & 31))) != 0)
#define FD_ZERO(p) __builtin_bzero((p), sizeof(*(p)))
int select(int, fd_set *, fd_set *, fd_set *, struct timeval *);
