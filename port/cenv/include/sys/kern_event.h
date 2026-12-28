/* cenv/include/sys/kern_event.h: written by hand for the 32-bit target of the port. Constants follow macOS. */
#pragma once
#include <sys/types.h>
#include <sys/ioctl.h>
#define SYSPROTO_EVENT 1
#define KEV_VENDOR_APPLE 1
#define KEV_NETWORK_CLASS 1
#define KEV_DL_SUBCLASS 2
#define KEV_DL_SIFFLAGS 1
#define KEV_DL_IF_DETACHING 8
#define KEV_DL_IF_ATTACHED 9
#define KEV_DL_IF_DETACHED 11
#define KEV_DL_LINK_OFF 12
#define KEV_DL_LINK_ON 13
struct kev_request { uint32_t vendor_code, kev_class, kev_subclass; };
struct kern_event_msg { uint32_t total_size, vendor_code, kev_class, kev_subclass, id, event_code, event_data[1]; };
#define KEV_MSG_HEADER_SIZE (6 * sizeof(uint32_t))
#define SIOCSKEVFILT _IOW('e', 2, struct kev_request)
struct net_event_data { uint32_t if_family, if_unit; char if_name[16]; };
