/* cenv/include/net/if_media.h: written by hand for the 32-bit target of the port. Constants follow macOS. */
#pragma once
#include <net/if.h>
struct ifmediareq {
	char ifm_name[IFNAMSIZ];
	int ifm_current, ifm_mask, ifm_status, ifm_active, ifm_count;
	int *ifm_ulist;
};
#define IFM_ETHER 0x00000020
#define IFM_IEEE80211 0x00000080
#define IFM_AUTO 0
#define IFM_NMASK 0x000000e0
#define IFM_OMASK 0x0000ff00
#define IFM_GMASK 0x0ff00000
#define IFM_AVALID 0x00000001
#define IFM_ACTIVE 0x00000002
#define IFM_TYPE(x) ((x) & IFM_NMASK)
