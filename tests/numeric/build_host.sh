#!/bin/sh
# Build the host test driver for shim/numeric into $1.
set -eu
out=$1
root=$(cd "$(dirname "$0")/../.." && pwd)
cc=${CC:-gcc}
$cc -std=c11 -O1 -g -Wall -Wextra -Werror -Wshadow -Wconversion -Wno-sign-conversion \
    -fsanitize=undefined,address -fno-sanitize-recover=all \
    -I"$root/shim" \
    "$root"/shim/numeric/*.c "$root/tests/numeric/hostrun.c" -o "$out"
echo "$out"
