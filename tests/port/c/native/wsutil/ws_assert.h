// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Stands in for Wireshark's wsutil/ws_assert.h where epan/except.c is built with a test.
#pragma once
#include <assert.h>
#include <stdlib.h>
#define ws_assert(e) assert(e)
#define ws_assert_not_reached() abort()
