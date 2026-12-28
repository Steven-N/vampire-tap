#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# all.sh: everything in order, from the libraries' archives to units.txt, and a check that every unit parses. About three
# minutes. Nothing that others read is ever missing or half written (tools/put.sh), so it can run while the translator works.
# PORT is the translator. Set VT_REGEN_NEEDED=1 to force regenerating units.lib via tools/needed.sh.
set -eu
cd "$(dirname "$0")/.." || exit 1
sh tools/unpack.sh
sh tools/mkconfig.sh
sh tools/mklibheaders.sh
sh tools/mkflags.sh
sh tools/gen.sh
sh tools/mklibunits.sh
sh tools/mkunits.sh
sh tools/mkwide.sh
if [ ! -s units.lib ] || [ "${VT_REGEN_NEEDED:-0}" = "1" ]; then
  if [ -d inventory/raw ] && [ -n "$(find inventory/raw -maxdepth 1 -type f 2>/dev/null | head -n 1)" ]; then
    sh tools/needed.sh --raw inventory/raw
  elif [ -n "${NEEDED_PARTS:-}" ] && [ -d "$NEEDED_PARTS" ]; then
    sh tools/needed.sh --parts "$NEEDED_PARTS"
  else
    sh tools/needed.sh --scan
  fi
  sh tools/mkunits.sh
fi
sh tools/check.sh
