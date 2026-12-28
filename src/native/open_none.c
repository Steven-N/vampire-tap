// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Only macOS hands files to a running program: see open_mac.m. Elsewhere they are arguments.

#include <stddef.h>
#include <stdint.h>

void vamptap_open_watch(void) {}
size_t vamptap_open_next(uint8_t *to, size_t room) {
    (void)to;
    (void)room;
    return 0;
}
uint32_t vamptap_open_dropped(void) { return 0; }
