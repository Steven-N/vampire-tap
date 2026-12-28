/* cenv/include/net/if.h: written by hand for the 32-bit target of the port. Constants and layouts follow macOS. */
#pragma once
#include <sys/socket.h>
#define IFNAMSIZ 16
#define IF_NAMESIZE 16
#define IFF_UP 0x1
#define IFF_BROADCAST 0x2
#define IFF_LOOPBACK 0x8
#define IFF_POINTOPOINT 0x10
#define IFF_RUNNING 0x40
struct ifreq { char ifr_name[IFNAMSIZ]; union { struct sockaddr ifru_addr, ifru_dstaddr, ifru_broadaddr; short ifru_flags; int ifru_metric, ifru_mtu, ifru_phys, ifru_media, ifru_intval; char *ifru_data; } ifr_ifru; };
#define ifr_addr ifr_ifru.ifru_addr
#define ifr_dstaddr ifr_ifru.ifru_dstaddr
#define ifr_flags ifr_ifru.ifru_flags
#define ifr_mtu ifr_ifru.ifru_mtu
#define ifr_data ifr_ifru.ifru_data
unsigned int if_nametoindex(const char *);
char *if_indextoname(unsigned int, char *);
