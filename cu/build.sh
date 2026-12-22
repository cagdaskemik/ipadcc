#!/usr/bin/env bash
# cu/build.sh [OUT] [CLANG_FLAG...]: compile and sign ipadcu (screen control, mic button), rec (recorder) and
# ipadcc-keeper (keeps the button there, gold border while the server works here). tools/port.sh runs this.
# Only files that changed since the last build are compiled again; any header or this script counts as a change to all.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
OUT=${1:-$PWD/../work/cu}; shift || true
T=${IPADCC_THEOS_BIN:-$HOME/theos/toolchain/linux/iphone/bin}
SDK=${IPADCC_SDK:-$HOME/theos/sdks/iPhoneOS16.5.sdk}
CC=("$T/clang" -target arm64-apple-ios16.0 -isysroot "$SDK" -F"$SDK/System/Library/PrivateFrameworks" -mcpu=apple-a9 "$@")
O=$OUT/obj
mkdir -p "$O"
jobs=()
newest=$(ls -t src/*.h build.sh | head -n1)
for f in src/*.m src/*.c; do
  o=$O/$(basename "${f%.*}").o
  arc=(-fobjc-arc); [ "${f##*.}" = m ] || arc=()
  if [ ! -f "$o" ] || [ "$f" -nt "$o" ] || [ "$newest" -nt "$o" ]; then
    "${CC[@]}" -Os -Wall -Wextra -Wno-unused-parameter "${arc[@]}" -fblocks -c -o "$o.tmp" "$f" && mv "$o.tmp" "$o" &
    jobs+=($!)
  fi
done
for j in "${jobs[@]}"; do wait "$j"; done
COMMON=(-fobjc-arc -Wl,-dead_strip -framework Foundation -framework CoreGraphics -framework ImageIO -framework Accelerate -framework IOSurface
  -framework QuartzCore -framework CoreText -framework BackBoardServices -framework FrontBoardServices -framework SpringBoardServices -lMobileGestalt -lAccessibility)
"${CC[@]}" "${COMMON[@]}" -framework IOKit -framework CoreServices -framework AXRuntime \
  -Wl,-sectcreate,__TEXT,__info_plist,ents/Info.plist -o "$OUT/ipadcu" "$O"/{main,screen,ax,hid,apps,hud,button,setup,mcp,gold,server,proc}.o
"$T/ldid" -Sents/ipadcu.plist "$OUT/ipadcu"
"${CC[@]}" "${COMMON[@]}" -framework AVFAudio -framework AudioToolbox -o "$OUT/rec" "$O"/{rec,hud,screen,proc}.o
"$T/ldid" -Sents/rec.plist "$OUT/rec"
"${CC[@]}" -Wl,-dead_strip -o "$OUT/ipadcc-keeper" "$O"/{keeper,keep,server,proc}.o
"$T/ldid" -Sents/keeper.plist "$OUT/ipadcc-keeper"
ls -la "$OUT"/{ipadcu,rec,ipadcc-keeper}
