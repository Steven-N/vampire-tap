// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Where the system has no menu bar of its own: the menu is in the window (src/gui/block/menu.blood).

#include <stddef.h>
#include <stdint.h>

int32_t vamptap_menu_set(uint32_t at, const uint8_t *text, size_t len) {
    (void)at;
    (void)text;
    (void)len;
    return -1;
}
void vamptap_menu_states(uint32_t at, const uint8_t *states, size_t count) {
    (void)at;
    (void)states;
    (void)count;
}
uint32_t vamptap_menu_taken(void) { return 0u; }
size_t vamptap_menu_tell(uint8_t *to, size_t room) {
    (void)to;
    (void)room;
    return 0u;
}
int32_t vamptap_menu_choose(uint32_t at, uint32_t entry) {
    (void)at;
    (void)entry;
    return -1;
}
int32_t vamptap_menu_key(uint32_t ch, uint32_t mods) {
    (void)ch;
    (void)mods;
    return 0;
}
