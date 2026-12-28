// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// The menu bar of macOS, filled from src/gui/commands.blood. src/gui/menu_bar.blood sends each menu as text and takes the
// choices; nothing here knows what a command does. Why it is made this way: docs/ui/DESIGN.md, section 11.
//
//   - The toolkit has made App, Edit, View and Window. Its own entries stay as they are: Hide, Quit, Undo, Cut, Copy, Paste,
//     Select All, full screen. They are moved into the new menus, with their targets.
//   - Our entries show their keys but never act on them. A key goes to the window, which knows what has the keyboard:
//     so ⌘W, ⌘M and ⌘← reach it. Only the entries of the toolkit and of AppKit act on their keys here.
//   - While a panel of the system is open (Open, Save) it is the other way round: Cut, Copy and Paste work in it, and our
//     entries do nothing.

#import <AppKit/AppKit.h>
#include <stddef.h>
#include <stdint.h>

enum { VT_MENUS = 12, VT_QUEUE = 16 };

static NSUInteger const VTKeyMods = NSEventModifierFlagCommand | NSEventModifierFlagShift | NSEventModifierFlagOption | NSEventModifierFlagControl;

@interface VTMenu : NSMenu
@end

@interface VTTaker : NSObject
- (void)vtTake:(NSMenuItem *)item;
- (void)vtMinimize:(NSMenuItem *)item;
@end

static VTMenu *vt_bar = nil;
static NSMenu *vt_old_bar = nil;                      // kept: the toolkit still holds entries of it
static VTTaker *vt_taker = nil;
static NSArray<NSMenuItem *> *vt_edit_items = nil;    // Undo to Select All
static NSArray<NSMenuItem *> *vt_app_items = nil;     // Hide to Quit
static NSMutableArray<NSMenuItem *> *vt_items[VT_MENUS];  // our entries of each menu, by number
static NSMenuItem *vt_tops[VT_MENUS];
static uint32_t vt_queue[VT_QUEUE];
static uint32_t vt_first = 0u, vt_count = 0u;

static BOOL vt_ours(NSMenuItem *item) { return item.action == @selector(vtTake:); }
static BOOL vt_panel_open(void) { return NSApp != nil && [NSApp modalWindow] != nil; }

static BOOL vt_matches(NSMenuItem *item, NSEvent *e) {
    NSString *key = item.keyEquivalent;
    if (key.length == 0 || (item.keyEquivalentModifierMask & VTKeyMods) != (e.modifierFlags & VTKeyMods)) return NO;
    // The system's own entries for placing a window have the globe key too.
    if ((item.keyEquivalentModifierMask & NSEventModifierFlagFunction) && !(e.modifierFlags & NSEventModifierFlagFunction)) return NO;
    NSString *typed = e.charactersIgnoringModifiers.lowercaseString;
    if ([typed isEqualToString:key]) return YES;
    // A keyboard that has no Latin letters gives them while ⌘ is down.
    NSString *latin = [e charactersByApplyingModifiers:NSEventModifierFlagCommand].lowercaseString;
    return latin != nil && [latin isEqualToString:key];
}

@implementation VTMenu
- (BOOL)performKeyEquivalent:(NSEvent *)e {
    BOOL panel = vt_panel_open();
    for (NSInteger k = 0; k < self.numberOfItems; k++) {
        NSMenuItem *item = [self itemAtIndex:k];
        if (item.submenu) {
            if ([item.submenu performKeyEquivalent:e]) return YES;
            continue;
        }
        if (vt_ours(item) || !vt_matches(item, e)) continue;
        // The window has ⌘C and its like for its own fields. A panel of the system needs them from here.
        if (!panel && [vt_edit_items containsObject:item]) continue;
        [self performActionForItemAtIndex:k];
        return YES;
    }
    return NO;
}
@end

@implementation VTTaker
- (void)vtTake:(NSMenuItem *)item {
    if (vt_panel_open() || vt_count >= VT_QUEUE) return;
    vt_queue[(vt_first + vt_count) % VT_QUEUE] = (uint32_t)item.tag;
    vt_count++;
    // The program may be asleep until something happens.
    if (NSApp) {
        [NSApp postEvent:[NSEvent otherEventWithType:NSEventTypeApplicationDefined location:NSZeroPoint modifierFlags:0 timestamp:0
                                        windowNumber:0 context:nil subtype:0 data1:0 data2:0] atStart:NO];
    }
}
// Not `performMiniaturize:` in the menu itself: AppKit gives every entry with that action ⌘M, also one made without a key.
- (void)vtMinimize:(NSMenuItem *)item { [[NSApp keyWindow] performMiniaturize:item]; }
@end

// `⌥⇧⌘A`, `⌃Space`, `⌘↓`, `F8`.
static void vt_set_key(NSMenuItem *item, NSString *text) {
    NSEventModifierFlags mods = 0;
    NSUInteger k = 0;
    for (; k < text.length; k++) {
        unichar c = [text characterAtIndex:k];
        if (c == 0x2318) mods |= NSEventModifierFlagCommand;
        else if (c == 0x21E7) mods |= NSEventModifierFlagShift;
        else if (c == 0x2325) mods |= NSEventModifierFlagOption;
        else if (c == 0x2303) mods |= NSEventModifierFlagControl;
        else break;
    }
    NSString *name = [text substringFromIndex:k];
    if (name.length == 0) return;
    static NSDictionary<NSString *, NSNumber *> *named = nil;
    if (!named) {
        named = @{ @"Space": @' ', @"Tab": @'\t', @"Enter": @'\r', @"Home": @(NSHomeFunctionKey), @"End": @(NSEndFunctionKey),
                   @"↑": @(NSUpArrowFunctionKey), @"↓": @(NSDownArrowFunctionKey), @"←": @(NSLeftArrowFunctionKey), @"→": @(NSRightArrowFunctionKey) };
    }
    unichar c = 0;
    NSNumber *known = named[name];
    if (known) {
        c = known.unsignedShortValue;
    } else if (name.length > 1 && [name characterAtIndex:0] == 'F') {
        int fn = [name substringFromIndex:1].intValue;
        if (fn >= 1 && fn <= 35) {
            c = (unichar)(NSF1FunctionKey + fn - 1);
        } else {
            NSString *low = name.lowercaseString;
            if (low.length == 0) return;
            c = [low characterAtIndex:0];
        }
    } else {
        NSString *low = name.lowercaseString;
        if (low.length == 0) return;
        c = [low characterAtIndex:0];
    }
    item.keyEquivalent = [NSString stringWithCharacters:&c length:1];
    item.keyEquivalentModifierMask = mods;
    // As it is written here, on every keyboard: the window waits for this key and no other.
    item.allowsAutomaticKeyEquivalentLocalization = NO;
    item.allowsAutomaticKeyEquivalentMirroring = NO;
}

// A small square of colour before the words, as in the menu inside the window.
static NSImage *vt_colour(NSString *hex) {
    unsigned rgb = 0;
    if (![[NSScanner scannerWithString:hex] scanHexInt:&rgb]) return nil;
    NSColor *colour = [NSColor colorWithSRGBRed:((rgb >> 16) & 255) / 255.0 green:((rgb >> 8) & 255) / 255.0 blue:(rgb & 255) / 255.0 alpha:1.0];
    return [NSImage imageWithSize:NSMakeSize(12, 12) flipped:NO drawingHandler:^BOOL(NSRect r) {
        NSBezierPath *shape = [NSBezierPath bezierPathWithRoundedRect:NSInsetRect(r, 0.5, 0.5) xRadius:3 yRadius:3];
        [colour setFill];
        [shape fill];
        [[NSColor.labelColor colorWithAlphaComponent:0.25] setStroke];
        [shape stroke];
        return YES;
    }];
}

static VTMenu *vt_new_menu(NSString *title) {
    VTMenu *menu = [[VTMenu alloc] initWithTitle:title];
    menu.autoenablesItems = NO;
    return menu;
}

// Takes over the toolkit's entries and puts our bar in the place of its own. Does nothing before there is one.
static void vt_install(void) {
    if (!NSApp || !vt_bar) return;
    NSMenu *old = [NSApp mainMenu];
    if (!old || old == vt_bar || old.numberOfItems < 2) return;
    vt_old_bar = old;
    NSMenu *app = [old itemAtIndex:0].submenu;
    if (app) {
        NSArray<NSMenuItem *> *items = [app.itemArray copy];
        vt_app_items = items;
        NSMenu *own = vt_tops[0].submenu;
        if (own.numberOfItems > 0) [own addItem:[NSMenuItem separatorItem]];
        for (NSMenuItem *item in items) { [app removeItem:item]; [own addItem:item]; }
        own.title = app.title;
    }
    for (NSMenuItem *top in old.itemArray) {
        NSMenu *menu = top.submenu;
        if (menu && [menu indexOfItemWithTarget:nil andAction:@selector(copy:)] >= 0) {
            NSArray<NSMenuItem *> *items = [menu.itemArray copy];
            for (NSMenuItem *item in items) [menu removeItem:item];
            vt_edit_items = items;
        }
    }
    for (int k = 1; k < VT_MENUS; k++) {
        NSMenu *menu = vt_tops[k].submenu;
        if (![menu.title isEqualToString:@"Edit"] || !vt_edit_items) continue;
        NSInteger at = 0;
        for (NSMenuItem *item in vt_edit_items) [menu insertItem:item atIndex:at++];
        [menu insertItem:[NSMenuItem separatorItem] atIndex:at];
    }
    [NSApp setMainMenu:vt_bar];
    for (NSMenuItem *top in vt_bar.itemArray) {
        if ([top.submenu.title isEqualToString:@"Window"]) {
            [NSApp setWindowsMenu:top.submenu];
            for (NSWindow *w in NSApp.windows) {
                if (w.isVisible && !w.isExcludedFromWindowsMenu && w.title.length > 0) [NSApp addWindowsItem:w title:w.title filename:NO];
            }
        }
    }
    // The system would put its own search into Help and take ⇧⌘/ for it. That key is our command finder, which also says why
    // a command cannot be used. A menu that is nowhere keeps the system away.
    static NSMenu *nowhere = nil;
    if (!nowhere) nowhere = [[NSMenu alloc] initWithTitle:@""];
    [NSApp setHelpMenu:nowhere];
}

static void vt_make_bar(void) {
    if (vt_bar) return;
    vt_bar = vt_new_menu(@"");
    vt_taker = [[VTTaker alloc] init];
    for (int k = 0; k < VT_MENUS; k++) {
        vt_items[k] = [NSMutableArray array];
        vt_tops[k] = [[NSMenuItem alloc] init];
        // A top entry without a menu is not shown: it waits for its first text.
        if (k == 0) { vt_tops[0].submenu = vt_new_menu(@"Vampire Tap"); [vt_bar addItem:vt_tops[0]]; }
    }
    NSMenuItem *window = [[NSMenuItem alloc] initWithTitle:@"Window" action:nil keyEquivalent:@""];
    VTMenu *menu = vt_new_menu(@"Window");
    // Without their usual keys: ⌘M marks a packet, and ⌘W closes the file or the window, which the window itself decides.
    [menu addItemWithTitle:@"Minimize" action:@selector(vtMinimize:) keyEquivalent:@""].target = vt_taker;
    [menu addItemWithTitle:@"Zoom" action:@selector(performZoom:) keyEquivalent:@""];
    [menu addItem:[NSMenuItem separatorItem]];
    [menu addItemWithTitle:@"Bring All to Front" action:@selector(arrangeInFront:) keyEquivalent:@""];
    window.submenu = menu;
    [vt_bar addItem:window];
}

// One menu. `at`: 0 for what goes into the App menu, 1 to 11 for the menus of the bar from left to right.
// The first line of the text is its title. Every other is `depth, kind, key, colour, words`, with tabs between:
//   e an entry, h words over some entries, m an entry with a menu of its own, - a line, f the system's full screen.
// The entries `e` have the numbers 0, 1, 2 … in the order they come.
int32_t vamptap_menu_set(uint32_t at, const uint8_t *text, size_t len) {
    if (at >= VT_MENUS || (!text && len > 0)) return -1;
    @autoreleasepool {
        NSString *all = len == 0u ? @"" : [[NSString alloc] initWithBytes:text length:len encoding:NSUTF8StringEncoding];
        if (!all) return -1;
        vt_make_bar();
        NSArray<NSString *> *lines = [all componentsSeparatedByString:@"\n"];
        VTMenu *menu = vt_new_menu(lines[0]);
        [vt_items[at] removeAllObjects];
        NSMutableArray<NSMenu *> *open = [NSMutableArray arrayWithObject:menu];
        for (NSUInteger k = 1; k < lines.count; k++) {
            NSArray<NSString *> *part = [lines[k] componentsSeparatedByString:@"\t"];
            if (part.count < 5 || part[1].length == 0) continue;
            NSInteger raw_depth = part[0].integerValue;
            if (raw_depth < 0 || (NSUInteger)raw_depth >= open.count) return -1;
            NSUInteger depth = (NSUInteger)raw_depth;
            while (open.count > depth + 1) [open removeLastObject];
            NSMenu *in = open.lastObject;
            unichar kind = [part[1] characterAtIndex:0];
            if (kind == '-') { [in addItem:[NSMenuItem separatorItem]]; continue; }
            NSMenuItem *item = [[NSMenuItem alloc] initWithTitle:part[4] action:nil keyEquivalent:@""];
            if (kind == 'h') {
                item.enabled = NO;
            } else if (kind == 'm') {
                VTMenu *sub = vt_new_menu(part[4]);
                item.submenu = sub;
                [open addObject:sub];
            } else if (kind == 'f') {
                item.action = @selector(toggleFullScreen:);
                vt_set_key(item, part[2]);
            } else {
                if (vt_items[at].count >= 0x10000u) return -1;
                item.action = @selector(vtTake:);
                item.target = vt_taker;
                item.tag = (NSInteger)((at << 16) | (uint32_t)vt_items[at].count);
                vt_set_key(item, part[2]);
                if (part[3].length > 0) item.image = vt_colour(part[3]);
                [vt_items[at] addObject:item];
            }
            [in addItem:item];
        }
        if (at == 0) {
            // Our entries above those of the toolkit: About, a line, Preferences, a line.
            NSMenu *app = vt_tops[0].submenu;
            while (app.numberOfItems > 0 && ![vt_app_items containsObject:[app itemAtIndex:0]]) [app removeItemAtIndex:0];
            NSInteger to = 0;
            for (NSMenuItem *item in [menu.itemArray copy]) { [menu removeItem:item]; [app insertItem:item atIndex:to++]; }
            if (to > 0 && app.numberOfItems > to) [app insertItem:[NSMenuItem separatorItem] atIndex:to];
        } else {
            if ([menu.title isEqualToString:@"Edit"] && vt_edit_items) {
                NSInteger to = 0;
                for (NSMenuItem *item in vt_edit_items) { [item.menu removeItem:item]; [menu insertItem:item atIndex:to++]; }
                [menu insertItem:[NSMenuItem separatorItem] atIndex:to];
            }
            BOOL first = vt_tops[at].menu == nil;
            vt_tops[at].title = menu.title;
            vt_tops[at].submenu = menu;
            if (first) {
                // In order, with Window before Help.
                NSInteger to = 1;
                for (uint32_t k = 1; k < at; k++) if (vt_tops[k].menu) to++;
                NSInteger window = [vt_bar indexOfItemWithTitle:@"Window"];
                if ([menu.title isEqualToString:@"Help"] && window >= 0) to = window + 1;
                [vt_bar insertItem:vt_tops[at] atIndex:to];
            }
        }
        vt_install();
    }
    return 0;
}

// Which entries of a menu can be used (1) and are ticked (2), in the order of their numbers.
void vamptap_menu_states(uint32_t at, const uint8_t *states, size_t count) {
    if (at >= VT_MENUS || !states) return;
    @autoreleasepool {
        for (size_t k = 0; k < count && k < vt_items[at].count; k++) {
            NSMenuItem *item = vt_items[at][k];
            BOOL enabled = (states[k] & 1u) != 0u;
            NSControlStateValue on = (states[k] & 2u) != 0u ? NSControlStateValueOn : NSControlStateValueOff;
            if (item.enabled != enabled) item.enabled = enabled;
            if (item.state != on) item.state = on;
        }
    }
}

// What was chosen: the menu in the upper half, the entry in the lower, and one more. 0 when there is nothing.
uint32_t vamptap_menu_taken(void) {
    vt_install();
    if (vt_count == 0u) return 0u;
    uint32_t what = vt_queue[vt_first];
    vt_first = (vt_first + 1u) % VT_QUEUE;
    vt_count--;
    return what + 1u;
}

// ---------------------------------------------------------------------------------------------------------------------
// For the tests: what the system was given, and what happens to a choice and to a key
// ---------------------------------------------------------------------------------------------------------------------

static NSString *vt_key_words(NSMenuItem *item) {
    if (item.keyEquivalent.length == 0) return @"";
    NSMutableString *out = [NSMutableString string];
    NSEventModifierFlags m = item.keyEquivalentModifierMask;
    if (m & NSEventModifierFlagControl) [out appendString:@"⌃"];
    if (m & NSEventModifierFlagOption) [out appendString:@"⌥"];
    if (m & NSEventModifierFlagShift) [out appendString:@"⇧"];
    if (m & NSEventModifierFlagCommand) [out appendString:@"⌘"];
    unichar c = [item.keyEquivalent characterAtIndex:0];
    switch (c) {
        case ' ': [out appendString:@"Space"]; break;
        case '\t': [out appendString:@"Tab"]; break;
        case '\r': [out appendString:@"Enter"]; break;
        case NSHomeFunctionKey: [out appendString:@"Home"]; break;
        case NSEndFunctionKey: [out appendString:@"End"]; break;
        case NSUpArrowFunctionKey: [out appendString:@"↑"]; break;
        case NSDownArrowFunctionKey: [out appendString:@"↓"]; break;
        case NSLeftArrowFunctionKey: [out appendString:@"←"]; break;
        case NSRightArrowFunctionKey: [out appendString:@"→"]; break;
        default:
            if (c >= NSF1FunctionKey && c <= NSF35FunctionKey) [out appendFormat:@"F%d", c - NSF1FunctionKey + 1];
            else [out appendString:item.keyEquivalent.uppercaseString];
    }
    return out;
}

static void vt_tell(NSMenu *menu, int depth, NSMutableString *out) {
    for (NSMenuItem *item in menu.itemArray) {
        [out appendFormat:@"%d\t", depth];
        if (item.isSeparatorItem) { [out appendString:@"-\n"]; continue; }
        [out appendFormat:@"%@\t%@\t%@\t%@\n", item.submenu ? item.submenu.title : item.title, vt_key_words(item), item.enabled ? @"can" : @"cannot", item.state == NSControlStateValueOn ? @"on" : @"off"];
        if (item.submenu) vt_tell(item.submenu, depth + 1, out);
    }
}

// The whole bar as text, one line for each entry: depth, words, key, `can` or `cannot`, `on` or `off`.
size_t vamptap_menu_tell(uint8_t *to, size_t room) {
    @autoreleasepool {
        NSMutableString *out = [NSMutableString string];
        if (vt_bar) vt_tell(vt_bar, 0, out);
        NSData *data = [out dataUsingEncoding:NSUTF8StringEncoding];
        if (to && data.length <= room) [data getBytes:to length:data.length];
        return data.length;
    }
}

// Chooses an entry as a click does.
int32_t vamptap_menu_choose(uint32_t at, uint32_t entry) {
    if (at >= VT_MENUS || vt_items[at] == nil || entry >= vt_items[at].count) return -1;
    @autoreleasepool {
        NSMenuItem *item = vt_items[at][entry];
        if (!item.enabled) return 1;
        [vt_taker vtTake:item];
    }
    return 0;
}

// A key goes to the bar. 1 when the bar has taken it, so that the window never sees it. `mods`: 1 ⌘, 2 ⇧, 4 ⌥, 8 ⌃.
int32_t vamptap_menu_key(uint32_t ch, uint32_t mods) {
    if (!vt_bar) return 0;
    @autoreleasepool {
        NSEventModifierFlags m = 0;
        if (mods & 1u) m |= NSEventModifierFlagCommand;
        if (mods & 2u) m |= NSEventModifierFlagShift;
        if (mods & 4u) m |= NSEventModifierFlagOption;
        if (mods & 8u) m |= NSEventModifierFlagControl;
        unichar c = (unichar)ch;
        NSString *s = [NSString stringWithCharacters:&c length:1];
        NSEvent *e = [NSEvent keyEventWithType:NSEventTypeKeyDown location:NSZeroPoint modifierFlags:m timestamp:0 windowNumber:0 context:nil
                                    characters:s charactersIgnoringModifiers:s isARepeat:NO keyCode:0];
        return (e != nil && [vt_bar performKeyEquivalent:e]) ? 1 : 0;
    }
}
