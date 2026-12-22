"""ipa_numeric inside the runtime (host only, no device).

    python3 -m tests.numeric.test_runtime_link [--no-shim]

1. Routing: shim/runtime/ipa_rt.c calls ipa_numeric only when
   ipa_classify(word) is not a memory family. Every word tools.numeric.decode
   claims (census + fuzz) must classify as non-memory, and its counter family
   must equal ours.
2. Link: build libccshim.dylib exactly like tools/port.sh step 4 (Theos clang,
   apple-a9, -O2) into a temp dir; exactly one _ipa_numeric must be defined,
   it must be shim/numeric's strong definition (not ipa_rt.c's weak
   `return IPA_UNRECOGNIZED` fallback), and every BL to it must hit that
   address. Then run the shim gate (tools.delivery.audit shim) on it.
"""
import argparse
import collections
import os
import random
import re
import subprocess
import sys
import tempfile

from tools.numeric.decode import decode

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
T = os.environ.get("IPADCC_THEOS_BIN", os.path.expanduser("~/theos/toolchain/linux/iphone/bin"))
SDK = os.environ.get("IPADCC_SDK", os.path.expanduser("~/theos/sdks/iPhoneOS16.5.sdk"))
DIRS = ("shim/runtime", "shim/numeric")
FAM = {4: "fjcvtzs", 5: "frint", 6: "fp16", 7: "crc", 8: "dot", 9: "sha3", 10: "sha512", 11: "unknown"}
CLS_C = r"""
#include <stdio.h>
#include "runtime/ipa_classify.h"
int main(void){unsigned w; while(scanf("%x",&w)==1) printf("%d\n", ipa_classify(w)); return 0;}
"""


def claimed_words(rnd):
    ws = set()
    seeds = [0x1E7E0000, 0x1AC04000, 0x0E809400, 0xCE000000, 0x1EE04000]
    for _ in range(400000):
        w = rnd.choice(seeds) ^ (1 << rnd.randrange(32)) ^ (rnd.getrandbits(32) & rnd.getrandbits(32) & rnd.getrandbits(32))
        if decode(w):
            ws.add(w)
    for _ in range(300000):
        w = rnd.getrandbits(32)
        if decode(w):
            ws.add(w)
    return sorted(ws)


def check_routing(td, errs):
    src = os.path.join(td, "cls.c")
    exe = os.path.join(td, "cls")
    open(src, "w").write(CLS_C)
    subprocess.check_call(["gcc", "-O2", "-I", os.path.join(ROOT, "shim"), "-o", exe, src])
    ws = claimed_words(random.Random(5))
    out = subprocess.run([exe], input="\n".join("%x" % w for w in ws), capture_output=True, text=True,
                         check=True).stdout.split()
    mem = [w for w, c in zip(ws, out) if int(c) <= 3]
    diff = collections.Counter((decode(w)["family"], FAM.get(int(c), c)) for w, c in zip(ws, out)
                               if FAM.get(int(c)) != decode(w)["family"])
    print("routing: %d claimed words, %d classified memory, counter-family diffs %s" % (len(ws), len(mem), dict(diff)))
    if mem:
        errs.append("words routed to ipa_memory only: %s" % [hex(w) for w in mem[:5]])
    if diff:
        errs.append("counter family differences %s" % dict(diff))


def check_link(td, errs):
    if not os.path.exists(os.path.join(T, "clang")):
        errs.append("Theos clang missing at %s (set IPADCC_THEOS_BIN or pass --no-shim)" % T)
        return
    srcs = ["shim/ccshim.c"]          # same order as port.sh's globs
    for d in DIRS:
        for ext in (".c", ".S"):
            srcs += sorted(os.path.join(d, f) for f in os.listdir(os.path.join(ROOT, d)) if f.endswith(ext))
    dylib = os.path.join(td, "libccshim.dylib")
    subprocess.check_call([os.path.join(T, "clang"), "-target", "arm64-apple-ios16.0", "-isysroot", SDK,
                           "-mcpu=apple-a9", "-dynamiclib", "-O2", "-Wall", "-Ishim",
                           "-install_name", "@executable_path/libccshim.dylib", "-o", dylib] + srcs, cwd=ROOT)
    nm = subprocess.run([os.path.join(T, "llvm-nm"), "-m", dylib], capture_output=True, text=True, check=True).stdout
    defs = [l for l in nm.splitlines() if l.endswith(" _ipa_numeric") and "(__TEXT,__text)" in l]
    if len(defs) != 1:
        errs.append("expected one _ipa_numeric definition, got %s" % defs)
        return
    addr = int(defs[0].split()[0], 16)
    dis = subprocess.run([os.path.join(T, "llvm-objdump"), "-d", "--no-show-raw-insn", dylib], capture_output=True,
                         text=True, check=True).stdout
    body = re.search(r"<_ipa_numeric>:\n((?:.*\n){1,4})", dis).group(1)
    weak_stub = re.search(r"mov\s+w0, #0\s*\n\s*[0-9a-f]+:\s+ret", body)
    if weak_stub:
        errs.append("_ipa_numeric is the weak fallback (shim/numeric not linked)")
    calls = re.findall(r"\bbl\s+0x([0-9a-f]+) <_ipa_numeric>", dis)
    wrong = [c for c in calls if int(c, 16) != addr]
    print("link: _ipa_numeric at %#x, %d BL call sites, weak fallback: %s" % (addr, len(calls), bool(weak_stub)))
    if not calls or wrong:
        errs.append("BL sites to _ipa_numeric: %d, wrong targets %s" % (len(calls), wrong))
    gate = os.path.join(td, "shim.json")
    r = subprocess.run([sys.executable, "-m", "tools.delivery.audit", "shim", dylib,
                        os.path.join(ROOT, "tools/delivery/policy"), gate], cwd=ROOT, capture_output=True, text=True)
    import json
    g = json.load(open(gate)) if os.path.exists(gate) else {"pass": False, "errors": [r.stderr[-300:]]}
    print("shim gate: pass=%s errors=%s" % (g["pass"], g["errors"]))
    if not g["pass"]:
        errs.append("shim gate failed: %s" % g["errors"])


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-shim", action="store_true", help="skip the Theos dylib link check")
    args = ap.parse_args(argv)
    errs = []
    with tempfile.TemporaryDirectory() as td:
        check_routing(td, errs)
        if not args.no_shim:
            check_link(td, errs)
    for e in errs:
        print("FAIL", e)
    print("RESULT", "PASS" if not errs else "FAIL (%d)" % len(errs))
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
