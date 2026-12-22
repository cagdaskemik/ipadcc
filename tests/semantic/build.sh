#!/bin/sh
# tests/semantic/build.sh "$R"  →  $R/vectors.jsonl, $R/selftest.jsonl, $R/semantic (unsigned)
# Builds trap thunks always; static thunks when tools/memory/emit.py and/or tools/numeric/emit.py are present.
# Self-check: the only post-v8.0 words in the harness __text must be the vector words and emitter output.
# Device: ./semantic selftest.jsonl trap   (baseline rows, no shim needed: validates the harness itself)
#         ./semantic vectors.jsonl trap|static   (one mode per invocation)
set -eu
R=${1:?usage: tests/semantic/build.sh "\$R"}
case "$R" in /*) ;; *) echo "build.sh: R must be absolute" >&2; exit 2;; esac
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
T=${IPADCC_THEOS_BIN:-$HOME/theos/toolchain/linux/iphone/bin}
SDK=${IPADCC_SDK:-$HOME/theos/sdks/iPhoneOS16.5.sdk}
B="$R/semantic.build"
mkdir -p "$B"
cd "$ROOT"
export PYTHONDONTWRITEBYTECODE=1
python3 -m tests.semantic.ref "$R/vectors.jsonl"
python3 -m tests.semantic.ref "$R/selftest.jsonl" --selftest
cat "$R/vectors.jsonl" "$R/selftest.jsonl" > "$B/all.jsonl"
EM=""
if [ -f tools/memory/emit.py ] || [ -f tools/numeric/emit.py ]; then EM="--emitters"; fi
python3 -m tests.semantic.gen_cases "$B/all.jsonl" "$B" $EM
"$T/clang" -target arm64-apple-ios16.0 -isysroot "$SDK" -O1 -Wall -Werror -fno-stack-protector \
  -I"$B" tests/semantic/harness.c "$B/cases.S" -o "$B/semantic.tmp"
python3 -m tests.semantic.selfcheck "$B/semantic.tmp" "$R/vectors.jsonl"
mv -f "$B/semantic.tmp" "$R/semantic"
echo "build.sh: $R/semantic $R/vectors.jsonl $R/selftest.jsonl" >&2
