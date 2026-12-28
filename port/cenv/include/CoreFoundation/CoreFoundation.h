/* cenv/include/CoreFoundation/CoreFoundation.h: written by hand for the 32-bit target of the port. Constants follow macOS. */
#pragma once
#include <stdint.h>
#include <sys/types.h>
typedef const void *CFTypeRef;
typedef const struct __CFString *CFStringRef;
typedef const struct __CFDictionary *CFDictionaryRef;
typedef const struct __CFArray *CFArrayRef;
typedef const struct __CFURL *CFURLRef;
typedef const struct __CFError *CFErrorRef;
typedef struct __CFReadStream *CFReadStreamRef;
typedef const struct __CFAllocator *CFAllocatorRef;
typedef CFTypeRef CFPropertyListRef;
typedef long CFIndex;
typedef unsigned long CFOptionFlags;
typedef unsigned long CFTypeID;
typedef unsigned char Boolean;
typedef unsigned char UInt8;
typedef uint32_t CFStringEncoding;
typedef CFIndex CFPropertyListFormat;
typedef CFIndex CFComparisonResult;
#define kCFCompareEqualTo 0
#define kCFPropertyListImmutable 0
#define kCFStringEncodingUTF8 0x08000100
extern const CFAllocatorRef kCFAllocatorDefault;
CFStringRef __CFStringMakeConstantString(const char *);
#define CFSTR(s) __CFStringMakeConstantString(s)
void CFRelease(CFTypeRef);
CFTypeID CFGetTypeID(CFTypeRef);
CFTypeID CFDictionaryGetTypeID(void);
CFTypeID CFStringGetTypeID(void);
CFIndex CFArrayGetCount(CFArrayRef);
const void *CFArrayGetValueAtIndex(CFArrayRef, CFIndex);
const void *CFDictionaryGetValue(CFDictionaryRef, const void *);
CFComparisonResult CFStringCompare(CFStringRef, CFStringRef, CFOptionFlags);
CFStringRef CFStringCreateWithCString(CFAllocatorRef, const char *, CFStringEncoding);
Boolean CFStringGetCString(CFStringRef, char *, CFIndex, CFStringEncoding);
CFIndex CFStringGetLength(CFStringRef);
CFIndex CFStringGetMaximumSizeForEncoding(CFIndex, CFStringEncoding);
CFURLRef CFURLCreateFromFileSystemRepresentation(CFAllocatorRef, const UInt8 *, CFIndex, Boolean);
CFReadStreamRef CFReadStreamCreateWithFile(CFAllocatorRef, CFURLRef);
Boolean CFReadStreamOpen(CFReadStreamRef);
void CFReadStreamClose(CFReadStreamRef);
CFPropertyListRef CFPropertyListCreateWithStream(CFAllocatorRef, CFReadStreamRef, CFIndex, CFOptionFlags, CFPropertyListFormat *, CFErrorRef *);
