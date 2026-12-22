#!/bin/sh
# Host checks of the semantic vectors: the list of required results is current, and Unicorn agrees with every
# expectation, for the plain instruction and for the emitted code. Needs python3 with unicorn (PYTHON), nothing else.
set -eu
cd "$(dirname "$0")/../.."
P=${PYTHON:-python3}
O=$(mktemp -d)
trap 'rm -rf "$O"' EXIT
"$P" -m tests.semantic.ref --cases > "$O/cases.txt"
cmp "$O/cases.txt" tests/semantic/cases.txt || {
    echo "cases.txt is not what ref.py generates: python3 -m tests.semantic.ref --cases > tests/semantic/cases.txt" >&2
    exit 1
}
"$P" -m tests.semantic.ref "$O/vectors.jsonl"
"$P" tests/semantic/xcheck_unicorn.py "$O/vectors.jsonl"
"$P" tests/semantic/xcheck_unicorn.py "$O/vectors.jsonl" --static
