// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// What Blood's toolkit does not know about the screen: custom clipboard types, the place of a window, and whether the
// system is dark. src/gui/native.blood asks for them. Only from the thread of the windows.

#import <AppKit/AppKit.h>
#include <dispatch/dispatch.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

extern void *blood_mac_nswindow(uint64_t host);

static _Atomic int32_t vt_dark_state = -1;
static void *vt_appearance_ctx = &vt_appearance_ctx;

static void vt_wake_app(void) {
    if (NSApp == nil) return;
    NSEvent *wake = [NSEvent otherEventWithType:NSEventTypeApplicationDefined
                                       location:NSZeroPoint
                                  modifierFlags:0
                                      timestamp:0
                                   windowNumber:0
                                        context:nil
                                        subtype:0
                                          data1:0
                                          data2:0];
    if (wake != nil) [NSApp postEvent:wake atStart:NO];
}

static uint32_t vt_appearance_is_dark(NSAppearance *ap) {
    if (ap == nil) return 0u;
    NSAppearanceName match = [ap bestMatchFromAppearancesWithNames:@[
        NSAppearanceNameAqua,
        NSAppearanceNameDarkAqua
    ]];
    return [match isEqualToString:NSAppearanceNameDarkAqua] ? 1u : 0u;
}

@interface VTAppearanceObserver : NSObject
- (void)refresh;
@end

@implementation VTAppearanceObserver
- (void)refresh {
    if (NSApp == nil) return;
    uint32_t dark = vt_appearance_is_dark(NSApp.effectiveAppearance);
    int32_t prev = atomic_exchange_explicit(&vt_dark_state, (int32_t)dark, memory_order_acq_rel);
    if (prev >= 0 && (uint32_t)prev != dark) {
        vt_wake_app();
    }
}
- (void)observeValueForKeyPath:(NSString *)keyPath
                      ofObject:(id)object
                        change:(NSDictionary<NSKeyValueChangeKey, id> *)change
                       context:(void *)context {
    if (context != vt_appearance_ctx) {
        [super observeValueForKeyPath:keyPath ofObject:object change:change context:context];
        return;
    }
    (void)keyPath;
    (void)object;
    (void)change;
    if ([NSThread isMainThread]) {
        [self refresh];
    } else {
        dispatch_async(dispatch_get_main_queue(), ^{ [self refresh]; });
    }
}
- (void)themeChanged:(NSNotification *)note {
    (void)note;
    dispatch_async(dispatch_get_main_queue(), ^{ [self refresh]; });
}
@end

static VTAppearanceObserver *vt_dark_observer = nil;

// Bytes under the name of their kind (`public.html`), and a text beside them. 1 if they are on the clipboard.
uint32_t vamptap_copy_as(const uint8_t *kind, size_t kind_len, const uint8_t *data, size_t len, const uint8_t *text, size_t text_len) {
    if (kind == NULL || kind_len == 0u || (data == NULL && len > 0u) || (text == NULL && text_len > 0u)) return 0u;
    @autoreleasepool {
        NSString *name = [[NSString alloc] initWithBytes:kind length:kind_len encoding:NSUTF8StringEncoding];
        if (name == nil) return 0u;
        NSPasteboardItem *item = [[NSPasteboardItem alloc] init];
        NSData *payload = len > 0u ? [NSData dataWithBytes:data length:len] : [NSData data];
        BOOL ok = [item setData:payload forType:name];
        if (ok && text_len > 0u) {
            NSString *words = [[NSString alloc] initWithBytes:text length:text_len encoding:NSUTF8StringEncoding];
            if (words != nil) {
                ok = [item setString:words forType:NSPasteboardTypeString];
            }
        }
        if (!ok) return 0u;
        NSPasteboard *board = [NSPasteboard generalPasteboard];
        [board clearContents];
        return [board writeObjects:@[ item ]] ? 1u : 0u;
    }
}

static NSWindow *vt_window(uint64_t host, const uint8_t *title, size_t len) {
    if (host != 0uLL) {
        void *raw = blood_mac_nswindow(host);
        if (raw != NULL) return (__bridge NSWindow *)raw;
    }
    if (title == NULL || NSApp == nil) return nil;
    NSString *want = [[NSString alloc] initWithBytes:title length:len encoding:NSUTF8StringEncoding];
    if (want == nil) return nil;
    NSWindow *key = NSApp.keyWindow;
    if (key != nil && [key.title isEqualToString:want]) return key;
    NSWindow *main = NSApp.mainWindow;
    if (main != nil && [main.title isEqualToString:want]) return main;
    for (NSWindow *w in NSApp.windows) {
        if ([w.title isEqualToString:want]) return w;
    }
    return nil;
}

// Places are counted from the upper left corner of the first screen, as Wireshark's are; macOS counts from below.
static CGFloat vt_height(void) { return NSScreen.screens.count > 0 ? NSMaxY(NSScreen.screens.firstObject.frame) : 0; }

// Writes x, y, width, height and whether the window fills the screen: five numbers of 32 bits. 0 if there is no such window.
uint32_t vamptap_window_place(uint64_t host, const uint8_t *title, size_t title_len, uint8_t *to, size_t room) {
    if (to == NULL || room < 5u * sizeof(int32_t)) return 0u;
    @autoreleasepool {
        NSWindow *w = vt_window(host, title, title_len);
        if (w == nil) return 0u;
        NSRect f = w.frame;
        BOOL full = (w.styleMask & NSWindowStyleMaskFullScreen) != 0 || w.isZoomed;
        int32_t n[5] = {(int32_t)f.origin.x, (int32_t)(vt_height() - NSMaxY(f)), (int32_t)f.size.width, (int32_t)f.size.height, full ? 1 : 0};
        memcpy(to, n, sizeof n);
        return 1u;
    }
}

// Moves a window. A place that is on no screen any more is not used. 1 if it was moved.
uint32_t vamptap_window_move(uint64_t host, const uint8_t *title, size_t title_len, int32_t x, int32_t y, uint32_t width, uint32_t height) {
    if (width == 0u || height == 0u) return 0u;
    @autoreleasepool {
        NSWindow *w = vt_window(host, title, title_len);
        if (w == nil) return 0u;
        NSRect f = NSMakeRect(x, vt_height() - y - (CGFloat)height, width, height);
        // Enough of the title has to be there to take hold of it.
        NSRect top = NSMakeRect(NSMinX(f), NSMaxY(f) - 28, NSWidth(f), 28);
        for (NSScreen *s in NSScreen.screens) {
            NSRect seen = NSIntersectionRect(top, s.visibleFrame);
            if (NSWidth(seen) >= 80 && NSHeight(seen) >= 14) {
                [w setFrame:f display:YES];
                return 1u;
            }
        }
        return 0u;
    }
}

// 1 if the system is dark now, whatever the program shows.
uint32_t vamptap_system_dark(void) {
    if (NSApp != nil) {
        if (vt_dark_observer == nil && [NSThread isMainThread]) {
            @autoreleasepool {
                vt_dark_observer = [VTAppearanceObserver new];
                [NSApp addObserver:vt_dark_observer
                        forKeyPath:@"effectiveAppearance"
                           options:NSKeyValueObservingOptionNew | NSKeyValueObservingOptionInitial
                           context:vt_appearance_ctx];
                [[NSDistributedNotificationCenter defaultCenter]
                    addObserver:vt_dark_observer
                       selector:@selector(themeChanged:)
                           name:@"AppleInterfaceThemeChangedNotification"
                         object:nil];
            }
        }
        int32_t cached = atomic_load_explicit(&vt_dark_state, memory_order_acquire);
        if (cached >= 0) return (uint32_t)cached;
    }
    @autoreleasepool {
        NSString *style = [[NSUserDefaults standardUserDefaults] stringForKey:@"AppleInterfaceStyle"];
        return [style.lowercaseString isEqualToString:@"dark"] ? 1u : 0u;
    }
}
