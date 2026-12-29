// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Desktop integration stub for platforms without native dialogs (Linux uses xdg-open + in-window chooser).

#include <stddef.h>
#include <stdint.h>

int32_t vamptap_desktop_open_url(const uint8_t *url, size_t url_len) {
    (void)url; (void)url_len;
    return -1;
}

int32_t vamptap_desktop_reveal_file(const uint8_t *path, size_t path_len) {
    (void)path; (void)path_len;
    return -1;
}

int32_t vamptap_desktop_clipboard_write_png(const uint8_t *bytes, size_t len) {
    (void)bytes; (void)len;
    return -1;
}

int32_t vamptap_desktop_open_file(const uint8_t *dir, size_t dir_len, int32_t folder, uint8_t *out, size_t cap, size_t *out_len) {
    (void)dir; (void)dir_len; (void)folder; (void)out; (void)cap;
    if (out_len) *out_len = 0;
    return -1;
}

int32_t vamptap_desktop_save_file(const uint8_t *dir, size_t dir_len, const uint8_t *def_name, size_t def_len, uint8_t *out, size_t cap, size_t *out_len) {
    (void)dir; (void)dir_len; (void)def_name; (void)def_len; (void)out; (void)cap;
    if (out_len) *out_len = 0;
    return -1;
}
