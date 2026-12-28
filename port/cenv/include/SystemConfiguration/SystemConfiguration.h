/* cenv/include/SystemConfiguration/SystemConfiguration.h: written by hand for the 32-bit target of the port. Constants follow macOS. */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
typedef const struct __SCNetworkInterface *SCNetworkInterfaceRef;
CFArrayRef SCNetworkInterfaceCopyAll(void);
CFStringRef SCNetworkInterfaceGetBSDName(SCNetworkInterfaceRef);
CFStringRef SCNetworkInterfaceGetInterfaceType(SCNetworkInterfaceRef);
CFStringRef SCNetworkInterfaceGetLocalizedDisplayName(SCNetworkInterfaceRef);
extern const CFStringRef kSCNetworkInterfaceTypeBluetooth, kSCNetworkInterfaceTypeModem, kSCNetworkInterfaceTypePPP, kSCNetworkInterfaceTypeWWAN, kSCNetworkInterfaceTypeIEEE80211;
