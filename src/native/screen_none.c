// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Only for macOS so far: see screen_mac.m.

#include <stddef.h>
#include <stdint.h>

uint32_t vamptap_copy_as(const uint8_t *kind, size_t kind_len, const uint8_t *data, size_t len, const uint8_t *text, size_t text_len) {
    (void)kind;
    (void)kind_len;
    (void)data;
    (void)len;
    (void)text;
    (void)text_len;
    return 0u;
}
uint32_t vamptap_window_place(uint64_t host, const uint8_t *title, size_t title_len, uint8_t *to, size_t room) {
    (void)host;
    (void)title;
    (void)title_len;
    (void)to;
    (void)room;
    return 0u;
}
uint32_t vamptap_window_move(uint64_t host, const uint8_t *title, size_t title_len, int32_t x, int32_t y, uint32_t width, uint32_t height) {
    (void)host;
    (void)title;
    (void)title_len;
    (void)x;
    (void)y;
    (void)width;
    (void)height;
    return 0u;
}
uint32_t vamptap_system_dark(void) { return 1u; }
