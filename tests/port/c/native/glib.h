// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// The little of GLib that Wireshark's epan/except.c needs, for building it on macOS with a test.
#pragma once
#include <stdio.h>
#include <stdlib.h>
#define g_malloc malloc
#define g_free free
#define G_STMT_START do
#define G_STMT_END while (0)
#define G_GNUC_PRINTF(f, a) __attribute__((format(printf, f, a)))
