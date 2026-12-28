// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Stands in for Wireshark's wsutil/wslog.h where epan/except.c is built with a test.
#pragma once
#include <stdio.h>
#include <stdlib.h>
#define ws_error(...) (printf(__VA_ARGS__), abort())
