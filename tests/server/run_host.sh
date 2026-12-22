#!/usr/bin/env bash
# When the gold border is on: cu/src/server.c with made-up connections and a made-up clock. Needs gcc.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
gcc -std=gnu11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -o "$t/test" test_server.c ../../cu/src/server.c
"$t/test"
