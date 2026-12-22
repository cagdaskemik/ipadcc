#!/bin/sh
# Host tests for the shim runtime. Usage: tests/runtime/run_host.sh [outdir]
set -eu
cd "$(dirname "$0")/../.."
if [ $# -gt 0 ]; then O=$1; else O=$(mktemp -d); trap 'rm -rf "$O"' EXIT; fi
mkdir -p "$O"
${CC:-cc} -std=gnu11 -O2 -g -Wall -Wextra -Werror -Ishim/runtime -o "$O/test_prior" \
    tests/runtime/test_prior.c shim/runtime/ipa_prior.c -lpthread
"$O/test_prior"
