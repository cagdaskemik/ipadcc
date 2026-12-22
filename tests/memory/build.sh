#!/bin/sh
# Build the runtime dylib and the signed device fixture (small C/asm only).
#   tests/memory/build.sh [OUT]          default OUT=/tmp/ipadcc-fixture
# Produces OUT/libccshim.dylib, OUT/ipafix (both ldid-signed with shim/ents.plist),
# OUT/audit.json (tools.memory.audit on the dylib) and OUT/SHA256SUMS.
# Nothing is copied to the device here; device runs go through tools/devlock.sh.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:-/tmp/ipadcc-fixture}
T=${IPADCC_THEOS_BIN:-$HOME/theos/toolchain/linux/iphone/bin}
S=${IPADCC_SDK:-$HOME/theos/sdks/iPhoneOS16.5.sdk}
CC="$T/clang -target arm64-apple-ios16.0 -isysroot $S"
LOCK=""
# IPADCC_BUILD_LOCK=1 takes the lock of the build machine; a build this small does not need it.
[ "${IPADCC_BUILD_LOCK:-0}" = 1 ] && [ -x "$ROOT/tools/boxlock.sh" ] && LOCK="$ROOT/tools/boxlock.sh"
mkdir -p "$OUT/gen"
cd "$ROOT"

python3 tests/memory/fixture/gen.py "$OUT/gen"

$LOCK $CC -dynamiclib -O2 -Wall -Wextra -Werror -std=gnu11 -Ishim \
    -o "$OUT/libccshim.dylib" shim/ccshim.c shim/runtime/*.c shim/numeric/*.c \
    -install_name @executable_path/libccshim.dylib -Wl,-bind_at_load

$LOCK $CC -O1 -Wall -Wextra -Werror -std=gnu11 -Ishim -I"$OUT/gen" \
    -o "$OUT/ipafix" tests/memory/fixture/ipafix.c tests/memory/fixture/fixture_asm.S "$OUT/gen/vectors.S" \
    "$OUT/libccshim.dylib" -Wl,-bind_at_load

$LOCK $CC -O1 -Wall -Wextra -Werror -std=gnu11 -o "$OUT/spawnfix" tests/memory/fixture/spawnfix.c "$OUT/libccshim.dylib" \
    -Wl,-bind_at_load
$LOCK $CC -O1 -Wall -Wextra -Werror -std=gnu11 -o "$OUT/ttyfix" tests/memory/fixture/ttyfix.c "$OUT/libccshim.dylib" \
    -Wl,-bind_at_load

# ipaclip: pasteboard helper for the NSPasteboard stand-in (ships next to claude, own entitlements)
$LOCK $CC -O1 -Wall -Wextra -Werror -fobjc-arc -framework Foundation -framework UIKit \
    -o "$OUT/ipaclip" shim/runtime/ipaclip/ipaclip.m

# The fixture must load the runtime first: libccshim must precede libSystem.
"$T/otool" -L "$OUT/ipafix" | awk 'NR==2 && $1 !~ /libccshim/ {print "libccshim is not the first dependency"; exit 1}'

"$T/ldid" -Sshim/ents.plist "$OUT/libccshim.dylib"
"$T/ldid" -Sshim/ents.plist "$OUT/ipafix"
"$T/ldid" -Sshim/ents.plist "$OUT/spawnfix"
"$T/ldid" -Sshim/ents.plist "$OUT/ttyfix"
"$T/ldid" -Sshim/runtime/ipaclip/ents.plist "$OUT/ipaclip"

python3 -m tools.memory.audit "$OUT/libccshim.dylib" --json "$OUT/audit.json"
(cd "$OUT" && sha256sum libccshim.dylib ipafix spawnfix ttyfix ipaclip > SHA256SUMS)
echo "built: $OUT/libccshim.dylib $OUT/ipafix"
