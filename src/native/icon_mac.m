// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later

#import <AppKit/AppKit.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

// Sets the icon in the Dock and the app switcher from straight RGBA pixels, 8 bits each.
void vamptap_set_icon(const uint8_t *rgba, size_t len, uint32_t w, uint32_t h) {
    if (!rgba || w == 0u || h == 0u || w > 4096u || h > 4096u) return;
    size_t size = (size_t)w * (size_t)h * 4u;
    if (len < size) return;

    @autoreleasepool {
        NSBitmapImageRep *rep = [[NSBitmapImageRep alloc]
            initWithBitmapDataPlanes:NULL
                          pixelsWide:(NSInteger)w
                          pixelsHigh:(NSInteger)h
                       bitsPerSample:8
                     samplesPerPixel:4
                            hasAlpha:YES
                            isPlanar:NO
                      colorSpaceName:NSDeviceRGBColorSpace
                        bitmapFormat:NSBitmapFormatAlphaNonpremultiplied
                         bytesPerRow:(NSInteger)w * 4
                        bitsPerPixel:32];
        unsigned char *to = [rep bitmapData];
        if (!to) return;
        memcpy(to, rgba, size);
        NSImage *image = [[NSImage alloc] initWithSize:NSMakeSize((CGFloat)w, (CGFloat)h)];
        [image addRepresentation:rep];
        [[NSApplication sharedApplication] setApplicationIconImage:image];
    }
}
