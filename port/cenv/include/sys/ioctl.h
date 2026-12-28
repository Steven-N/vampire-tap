/* cenv/include/sys/ioctl.h: written by hand for the 32-bit target of the port. Constants and layouts follow macOS. */
#pragma once
#include <sys/types.h>
#define _IOC(d, g, n, l) ((unsigned long)(d) | (((l) & 0x1fff) << 16) | ((g) << 8) | (n))
#define _IO(g, n) _IOC(0x20000000, (g), (n), 0)
#define _IOR(g, n, t) _IOC(0x40000000, (g), (n), sizeof(t))
#define _IOW(g, n, t) _IOC(0x80000000, (g), (n), sizeof(t))
#define _IOWR(g, n, t) _IOC(0xc0000000, (g), (n), sizeof(t))
struct winsize { unsigned short ws_row, ws_col, ws_xpixel, ws_ypixel; };
#define TIOCGWINSZ _IOR('t', 104, struct winsize)
#define FIONREAD _IOR('f', 127, int)
#define FIONBIO _IOW('f', 126, int)
int ioctl(int, unsigned long, ...);
struct ifreq;
#define SIOCGIFFLAGS 0xc0206911UL
#define SIOCGIFMTU 0xc0206933UL
#define SIOCGIFADDR 0xc0206921UL
#define SIOCGIFCONF 0xc00c6924UL
#define SIOCGIFNETMASK 0xc0206925UL
#define SIOCGIFDSTADDR 0xc0206922UL
#define SIOCGIFBRDADDR 0xc0206923UL
#define SIOCSIFMEDIA 0xc0206937UL
#define SIOCGIFMEDIA 0xc02c6938UL
#define SIOCIFCREATE2 0xc020697aUL
#define SIOCIFDESTROY 0x80206979UL
