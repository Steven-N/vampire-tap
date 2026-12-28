// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Files that are opened with the app: a double-click in the Finder, "Open With", a file dropped on the icon in the Dock.
// macOS sends them as Apple events, also the file that the app was started with. Files dropped on any toolkit window come
// here too. src/gui/opened.blood asks for all of them.

#import <AppKit/AppKit.h>
#import <objc/runtime.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static NSMutableArray<NSString *> *vt_files = nil;
static BOOL vt_dropped = NO;
static NSHashTable<NSWindow *> *vt_hooked_windows = nil;
static NSMutableSet<NSString *> *vt_hooked_classes = nil;

// The window sleeps until something happens.
static void vt_wake(void) {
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

static NSArray<NSURL *> *vt_urls(id<NSDraggingInfo> info) {
    return [info.draggingPasteboard readObjectsForClasses:@[ NSURL.class ]
                                                  options:@{NSPasteboardURLReadingFileURLsOnlyKey : @YES}];
}

@interface VTOpener : NSObject
@end

static void vt_hook_window(NSWindow *w) {
    if (w == nil || ![w isKindOfClass:[NSWindow class]]) return;
    if ([w isKindOfClass:[NSSavePanel class]]) return;
    if (vt_hooked_windows != nil && [vt_hooked_windows containsObject:w]) return;
    id<NSWindowDelegate> to = w.delegate;
    if (to == nil) return;
    Class ui_del = NSClassFromString(@"UiWinDelegate");
    if (ui_del != Nil && ![to isKindOfClass:ui_del]) return;
    Class cls = object_getClass(to);
    if (cls == Nil) return;
    NSString *cls_name = NSStringFromClass(cls);
    if (vt_hooked_classes == nil) vt_hooked_classes = [NSMutableSet set];
    if (cls_name != nil && ![vt_hooked_classes containsObject:cls_name]) {
        for (NSString *name in @[ @"draggingEntered:", @"prepareForDragOperation:", @"performDragOperation:" ]) {
            SEL what = NSSelectorFromString(name);
            Method own = class_getInstanceMethod(VTOpener.class, what);
            if (own != NULL) {
                class_addMethod(cls, what, method_getImplementation(own), method_getTypeEncoding(own));
            }
        }
        [vt_hooked_classes addObject:cls_name];
    }
    [w registerForDraggedTypes:@[ NSPasteboardTypeFileURL ]];
    if (vt_hooked_windows == nil) vt_hooked_windows = [NSHashTable weakObjectsHashTable];
    [vt_hooked_windows addObject:w];
}

static void vt_hook_all_windows(void) {
    if (NSApp == nil) return;
    for (NSWindow *w in NSApp.windows) {
        vt_hook_window(w);
    }
}

@implementation VTOpener
- (void)ready:(NSNotification *)note {
    (void)note;
    // After NSApplication has set its own, and before the first event is handed out.
    [[NSAppleEventManager sharedAppleEventManager] setEventHandler:self
                                                       andSelector:@selector(open:reply:)
                                                     forEventClass:kCoreEventClass
                                                        andEventID:kAEOpenDocuments];
    vt_hook_all_windows();
}
- (void)open:(NSAppleEventDescriptor *)event reply:(NSAppleEventDescriptor *)reply {
    (void)reply;
    NSAppleEventDescriptor *list = [event paramDescriptorForKeyword:keyDirectObject];
    if (list == nil) return;
    if (vt_files == nil) vt_files = [NSMutableArray array];
    BOOL added = NO;
    // A single file may come without a list around it.
    NSInteger n = list.numberOfItems;
    if (n > 0) {
        for (NSInteger i = 1; i <= n; i++) {
            NSAppleEventDescriptor *one = [list descriptorAtIndex:i];
            NSURL *url = [one coerceToDescriptorType:typeFileURL].fileURLValue;
            if (url.path != nil) {
                [vt_files addObject:url.path];
                added = YES;
            }
        }
    } else {
        NSURL *url = [list coerceToDescriptorType:typeFileURL].fileURLValue;
        if (url.path != nil) {
            [vt_files addObject:url.path];
            added = YES;
        }
    }
    if (added) vt_wake();
}
// A window passes what is dragged over it on to its delegate, which is the toolkit's. Every opened toolkit window gets
// FileURL drag registration without double-swizzling its delegate class or retaining closed windows.
- (void)windowActive:(NSNotification *)note {
    if ([note.object isKindOfClass:[NSWindow class]]) vt_hook_window((NSWindow *)note.object);
    vt_hook_all_windows();
}
- (void)windowUpdated:(NSNotification *)note {
    if ([note.object isKindOfClass:[NSWindow class]]) vt_hook_window((NSWindow *)note.object);
}
- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)info {
    return vt_urls(info).count > 0 ? NSDragOperationCopy : NSDragOperationNone;
}
- (BOOL)prepareForDragOperation:(id<NSDraggingInfo>)info {
    (void)info;
    return YES;
}
- (BOOL)performDragOperation:(id<NSDraggingInfo>)info {
    if (vt_files == nil) vt_files = [NSMutableArray array];
    BOOL added = NO;
    for (NSURL *url in vt_urls(info)) {
        if (url.path != nil) {
            [vt_files addObject:url.path];
            added = YES;
        }
    }
    if (!added) return NO;
    vt_dropped = YES;
    vt_wake();
    return YES;
}
@end

static VTOpener *vt_opener = nil;

// Call it before the first window is made.
void vamptap_open_watch(void) {
    if (vt_opener != nil) {
        vt_hook_all_windows();
        return;
    }
    @autoreleasepool {
        vt_files = [NSMutableArray array];
        vt_hooked_windows = [NSHashTable weakObjectsHashTable];
        vt_hooked_classes = [NSMutableSet set];
        vt_opener = [VTOpener new];
        NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
        [center addObserver:vt_opener selector:@selector(ready:) name:NSApplicationWillFinishLaunchingNotification object:nil];
        [center addObserver:vt_opener selector:@selector(windowActive:) name:NSWindowDidBecomeMainNotification object:nil];
        [center addObserver:vt_opener selector:@selector(windowActive:) name:NSWindowDidBecomeKeyNotification object:nil];
        [center addObserver:vt_opener selector:@selector(windowUpdated:) name:NSWindowDidUpdateNotification object:nil];
        vt_hook_all_windows();
    }
}

// The path of the next file; 0 if there is none. A path that has no room is left out.
size_t vamptap_open_next(uint8_t *to, size_t room) {
    if (to == NULL || vt_files == nil) return 0u;
    @autoreleasepool {
        while (vt_files.count > 0u) {
            const char *path = vt_files.firstObject.fileSystemRepresentation;
            size_t len = path != NULL ? strlen(path) : 0u;
            BOOL fits = len > 0u && len <= room;
            if (fits) memcpy(to, path, len);
            [vt_files removeObjectAtIndex:0u];
            if (fits) return len;
        }
    }
    return 0u;
}

// 1 if files were dropped on the window since this was asked last.
uint32_t vamptap_open_dropped(void) {
    BOOL was = vt_dropped;
    vt_dropped = NO;
    return was ? 1u : 0u;
}
