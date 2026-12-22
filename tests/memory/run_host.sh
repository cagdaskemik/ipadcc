#!/bin/sh
# All host tests of the memory class (no device). Usage: tests/memory/run_host.sh [outdir]
set -eu
cd "$(dirname "$0")/../.."
if [ $# -gt 0 ]; then O=$1; else O=$(mktemp -d); trap 'rm -rf "$O"' EXIT; fi
mkdir -p "$O"
CC=${CC:-gcc}
$CC -std=c11 -O2 -g -Wall -Wextra -Werror -fsanitize=address,undefined -Ishim/runtime \
    -o "$O/test_memory_host" tests/memory/test_memory_host.c shim/runtime/ipa_memory.c -lpthread
"$O/test_memory_host"
python3 tests/memory/fixture/gen.py "$O/gen" >/dev/null
$CC -std=gnu11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -Ishim -I"$O/gen" -DVEC_HOST \
    -o "$O/vec_host" tests/memory/fixture/vec_host.c shim/runtime/ipa_memory.c
"$O/vec_host"
$CC -std=gnu11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -o "$O/test_tty_host" tests/memory/test_tty_host.c
"$O/test_tty_host"

# The slow ones share nothing, so they run side by side; output is printed in order.
UPY=${IPADCC_UNICORN_PY:-$(command -v python3)}
python3 -m tests.memory.test_classify > "$O/classify.log" 2>&1 & p1=$!
{ python3 -m tests.memory.test_report && python3 -m tests.memory.test_emit; } > "$O/emit.log" 2>&1 & p2=$!
# Static emitter vs an independent model (Unicorn/QEMU "max"); optional dependency.
if [ -x "$UPY" ] && "$UPY" -c "import unicorn" 2>/dev/null; then
    "$UPY" -m tests.memory.xcheck_static --seeds 2 --sample 1500
else echo "SKIP xcheck_static (no python with unicorn; set IPADCC_UNICORN_PY)"; fi > "$O/static.log" 2>&1 & p3=$!
rc=0
for t in "$p1 classify" "$p2 emit" "$p3 static"; do
    wait "${t% *}" || rc=1
    cat "$O/${t#* }.log"
done
exit $rc
