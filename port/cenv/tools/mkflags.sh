#!/bin/sh
# Writes flags/*.rsp, the clang options of each group of units, with the paths of this machine.
cd "$(dirname "$0")/.." || exit 1
C=$(pwd); S=$(dirname "$C")/src
W=tmp/stage.f; rm -rf $W; mkdir -p $W/flags
cat > $W/flags/base.rsp <<X
-target wasm32-unknown-unknown -fsyntax-only -nostdinc -fno-builtin -ferror-limit=0
'-Dvisibility(x)=' -D__thread= -D_Thread_local= -U__SIZEOF_INT128__
-isystem $C/include
X
cat > $W/flags/wireshark.rsp <<X
@$C/flags/base.rsp
-std=gnu17 -isystem $C/include/glib-2.0 -isystem $C/include/libs
-ivfsoverlay $C/overlay/overlay.yaml
-isystem $C/gen -isystem $S -isystem $S/include
-fmacro-prefix-map=$S/= -fmacro-prefix-map=$C/gen/= -fmacro-prefix-map=$C/overlay/wide/= -fmacro-prefix-map=$C/overlay/widegen/=
-fmacro-prefix-map=$C/overlay/plugins.c=wsutil/plugins.c -fmacro-prefix-map=$C/overlay/version_info.c=wsutil/version_info.c
-D__APPLE__=1 -D__MACH__=1 -DNDEBUG -DG_DISABLE_DEPRECATED -DG_DISABLE_SINGLE_INCLUDES -DCARES_NO_DEPRECATED
X
cat > $W/flags/epan.rsp <<X
@$C/flags/wireshark.rsp
-isystem $C/gen/epan -isystem $S/epan
X
# overlay/overlay.yaml is written by tools/mkwide.sh.
tools/put.sh $W/flags flags
