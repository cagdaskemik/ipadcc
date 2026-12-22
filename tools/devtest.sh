#!/usr/bin/env bash
# tools/devtest.sh DEB [login]    test one built deb on the iPad and record whether it is accepted
#
# Copies the deb to the iPad, unpacks it beside the installed version and runs it from there. Nothing is installed
# and the unpacked copy is removed at the end. The owner has nothing to type and can keep using the iPad: the microphone
# is not opened, the screen not looked at, and the switches for voice and screen control are tried on an empty HOME.
# With "login" the owner also signs in once, to an empty HOME; their own login stays as it is.
#
# DEB needs its .manifest.json beside it. Evidence goes to work/device/<time>/. Shell only collects it:
# tools/delivery/accept.py decides and writes DEB.accepted.json. Exit 0 only if the deb was accepted.
# Needs IPADCC_HOST and IPADCC_KEY, and Theos for the test harness.
set -euo pipefail
usage() { sed -n '2,11p' "$0"; exit 64; }
[ $# -ge 1 ] && [ $# -le 2 ] && [ -f "$1" ] && [ -f "$1.manifest.json" ] || usage
LOGIN=no
[ $# -eq 2 ] && { [ "$2" = login ] || usage; LOGIN=yes; }
DEB=$(readlink -f "$1")
cd "$(dirname "$(readlink -f "$0")")/.."
case "${IPADCC_LOCK_HELD:-}" in
  "") shift; exec tools/devlock.sh tools/devtest.sh "$DEB" "$@" ;;
  device) ;;
  *) echo "devtest: refusing while holding the $IPADCC_LOCK_HELD lock" >&2; exit 70 ;;
esac
T=${IPADCC_THEOS_BIN:-$HOME/theos/toolchain/linux/iphone/bin}
SDK=${IPADCC_SDK:-$HOME/theos/sdks/iPhoneOS16.5.sdk}
DEV=tools/delivery/dev.sh
SHA=$(sha256sum "$DEB" | cut -c1-64)
RUN=accept-$(date -u +%Y%m%dT%H%M%SZ)-$$
E=$PWD/work/device/$RUN; mkdir -p "$E/build"
S=/var/jb/var/mobile/ipadcc-stage/test-${SHA:0:16}

# The harness loads the shim out of the unpacked deb: DYLD_INSERT_LIBRARIES is ignored on the device.
B=$E/build
"$T/clang" -target arm64-apple-ios16.0 -isysroot "$SDK" -mcpu=apple-a9 -O2 -Wall -o "$B/ipadcc-sample" tools/delivery/sampler.c
tests/semantic/build.sh "$B"
cp "$B/semantic" "$B/semantic-trap"
python3 tools/macho.py add-dylib "$B/semantic-trap" "$S/tree/var/jb/usr/libexec/claude-code/libccshim.dylib"
for f in ipadcc-sample semantic semantic-trap; do "$T/ldid" -S "$B/$f"; done
cp "$DEB" "$B/claude.deb"
SENT=(claude.deb ipadcc-sample semantic semantic-trap vectors.jsonl selftest.jsonl)
(cd "$B" && sha256sum "${SENT[@]}" > SUMS)

$DEV probe
$DEV space 700
unstage() { rm -f "$B/claude.deb"; $DEV sh mobile <<< "rm -rf -- '${S:?}'" || echo "devtest: $S is still on the iPad" >&2; }
trap unstage EXIT
$DEV sh mobile <<< "rm -rf -- '${S:?}' && umask 077 && mkdir -p '$S/tree'"
for f in "${SENT[@]}" SUMS; do $DEV put mobile "$B/$f" "$S/$f"; done
$DEV sh mobile <<EOF
set -e; cd '$S'; sha256sum -c SUMS >/dev/null
dpkg-deb -x claude.deb tree; rm claude.deb
chmod 755 ipadcc-sample semantic semantic-trap
EOF

{ echo "TREE='$S/tree'; BIN='$S'; LOGIN=$LOGIN"; cat tools/delivery/ondevice.sh; } > "$E/run.sh"
[ $LOGIN = no ] || echo "devtest: on the iPad run  sh ~/claude-login-test  once it exists (about a minute), sign in, then /exit"
BEGUN=$(date +%s)
$DEV start "$RUN" "$E/run.sh"
st=0; $DEV wait "$RUN" 1200 || st=$?
printf '{"deb_sha256": "%s", "begun": %s, "ended": %s}\n' "$SHA" "$BEGUN" "$(date +%s)" > "$E/session.json"
[ $st -ne 124 ] || $DEV stop "$RUN"
$DEV fetch "$RUN" "$E"
if $DEV get mobile "/var/jb/var/mobile/ipadcc-runs/$RUN/evidence.tar" "$E/evidence.tar"; then tar -C "$E" -xf "$E/evidence.tar"; fi
$DEV clean "$RUN" || echo "devtest: run directory $RUN is still on the iPad" >&2
echo "devtest: evidence in $E"
python3 -m tools.delivery.accept "$DEB" "$E"
