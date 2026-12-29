// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Native macOS desktop integration (AppKit ARC):
// - External URL opening & Finder file reveal via NSWorkspace
// - PNG clipboard write via NSPasteboard
// - Native open/save panels via NSOpenPanel / NSSavePanel

#import <AppKit/AppKit.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int32_t vt_copy_nsstring(NSString *s, uint8_t *out, size_t cap, size_t *out_len) {
    if (out_len) *out_len = 0u;
    if (s == nil) return 1;
    NSData *utf8 = [s dataUsingEncoding:NSUTF8StringEncoding];
    if (utf8 == nil || utf8.length == 0u) return 1;
    if (out == NULL || utf8.length > cap) return -3;
    memcpy(out, utf8.bytes, utf8.length);
    if (out_len) *out_len = utf8.length;
    return 0;
}

int32_t vamptap_desktop_open_url(const uint8_t *url, size_t url_len) {
    if (url == NULL || url_len == 0u) return -2;
    @autoreleasepool {
        NSString *s = [[NSString alloc] initWithBytes:url length:url_len encoding:NSUTF8StringEncoding];
        if (s == nil) return -2;
        NSURL *u = [NSURL URLWithString:s];
        if (u == nil) return -2;
        return [[NSWorkspace sharedWorkspace] openURL:u] ? 0 : -3;
    }
}

int32_t vamptap_desktop_reveal_file(const uint8_t *path, size_t path_len) {
    if (path == NULL || path_len == 0u) return -2;
    @autoreleasepool {
        NSString *s = [[NSString alloc] initWithBytes:path length:path_len encoding:NSUTF8StringEncoding];
        if (s == nil) return -2;
        NSURL *u = [NSURL fileURLWithPath:s];
        if (u == nil) return -2;
        [[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[ u ]];
        return 0;
    }
}

int32_t vamptap_desktop_clipboard_write_png(const uint8_t *bytes, size_t len) {
    if (bytes == NULL || len == 0u) return -2;
    @autoreleasepool {
        NSData *data = [NSData dataWithBytes:bytes length:len];
        if (data == nil) return -3;
        NSPasteboard *pb = [NSPasteboard generalPasteboard];
        [pb clearContents];
        return [pb setData:data forType:NSPasteboardTypePNG] ? 0 : -3;
    }
}

int32_t vamptap_desktop_open_file(const uint8_t *dir, size_t dir_len, int32_t folder, uint8_t *out, size_t cap, size_t *out_len) {
    if (out_len) *out_len = 0u;
    @autoreleasepool {
        NSOpenPanel *panel = [NSOpenPanel openPanel];
        panel.canChooseFiles = (folder == 0);
        panel.canChooseDirectories = (folder != 0);
        panel.allowsMultipleSelection = NO;
        if (dir != NULL && dir_len > 0u) {
            NSString *d = [[NSString alloc] initWithBytes:dir length:dir_len encoding:NSUTF8StringEncoding];
            if (d != nil) panel.directoryURL = [NSURL fileURLWithPath:d];
        }
        if ([panel runModal] != NSModalResponseOK) return 1;
        NSURL *picked = panel.URLs.firstObject;
        if (picked == nil || picked.path == nil) return 1;
        return vt_copy_nsstring(picked.path, out, cap, out_len);
    }
}

int32_t vamptap_desktop_save_file(const uint8_t *dir, size_t dir_len, const uint8_t *def_name, size_t def_len, uint8_t *out, size_t cap, size_t *out_len) {
    if (out_len) *out_len = 0u;
    @autoreleasepool {
        NSSavePanel *panel = [NSSavePanel savePanel];
        if (dir != NULL && dir_len > 0u) {
            NSString *d = [[NSString alloc] initWithBytes:dir length:dir_len encoding:NSUTF8StringEncoding];
            if (d != nil) panel.directoryURL = [NSURL fileURLWithPath:d];
        }
        if (def_name != NULL && def_len > 0u) {
            NSString *n = [[NSString alloc] initWithBytes:def_name length:def_len encoding:NSUTF8StringEncoding];
            if (n != nil) panel.nameFieldStringValue = n;
        }
        if ([panel runModal] != NSModalResponseOK) return 1;
        NSURL *picked = panel.URL;
        if (picked == nil || picked.path == nil) return 1;
        return vt_copy_nsstring(picked.path, out, cap, out_len);
    }
}
