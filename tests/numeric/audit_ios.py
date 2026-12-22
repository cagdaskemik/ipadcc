"""Audit shim/numeric as built for the device (arm64-apple-ios16, apple-a9).

    python3 -m tests.numeric.audit_ios [--opt O2] [--keep DIR]

Checks, for each optimization level requested:
  * compiles with -Wall -Wextra -Werror (baseline -mcpu=apple-a9, as the build does);
  * the linked relocatable has no undefined symbols except ipa_* entry points
    resolved inside the shim (no libc, no stack protector, no lazy helpers);
  * every __text word decodes with llvm-mc -mcpu=apple-a9 (baseline ARMv8.0 +
    crypto, no LSE/RCpc/PAuth/JSCVT...), counted against llvm-mc decoding
    with all features to detect silently dropped words;
  * no instruction names x18/w18 (Darwin platform register);
  * no FP/SIMD register use in the handler (integer-only), reported.
Exit 1 on any failure.
"""
import argparse
import glob
import os
import re
import subprocess
import sys
import tempfile

from tests.numeric.ctxio import ROOT, THEOS_BIN, llvm_mc_dis

SDK = os.environ.get("IPADCC_SDK", os.path.expanduser("~/theos/sdks/iPhoneOS16.5.sdk"))
CLANG = os.path.join(THEOS_BIN, "clang")
LD = os.path.join(THEOS_BIN, "ld")
NM = os.path.join(THEOS_BIN, "llvm-nm")
OTOOL = os.path.join(THEOS_BIN, "otool")


def text_words(obj):
    out = subprocess.check_output([OTOOL, "-t", obj], text=True)
    words = []
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) >= 2 and re.fullmatch(r"[0-9a-f]{16}", parts[0]):
            words += [int(p, 16) for p in parts[1:]]
    return words


def audit(opt, tmp):
    srcs = sorted(glob.glob(os.path.join(ROOT, "shim/numeric/*.c")))
    objs = []
    for s in srcs:
        o = os.path.join(tmp, os.path.basename(s)[:-2] + "." + opt + ".o")
        subprocess.check_call([CLANG, "-target", "arm64-apple-ios16.0", "-isysroot", SDK, "-mcpu=apple-a9",
                               "-" + opt, "-Wall", "-Wextra", "-Werror",
                               "-I" + os.path.join(ROOT, "shim"),
                               "-c", s, "-o", o])
        objs.append(o)
    lib = os.path.join(tmp, "numeric." + opt + ".o")
    subprocess.check_call([LD, "-r", "-arch", "arm64", "-o", lib] + objs, stderr=subprocess.DEVNULL)
    undef = subprocess.check_output([NM, "-u", lib], text=True).split()
    problems = []
    if undef:
        problems.append("undefined symbols: %s" % undef)
    words = text_words(lib)
    base = llvm_mc_dis(words, mcpu="apple-a9")
    full = llvm_mc_dis(words)
    bad = [(i, w, f) for i, (w, b, f) in enumerate(zip(words, base, full)) if b is None]
    if bad:
        problems.append("non-baseline words: %s" % ["%#x:%#010x %s" % (4 * i, w, f) for i, w, f in bad[:10]])
    x18 = [t for t in base if t and re.search(r"\b[wx]18\b", t)]
    if x18:
        problems.append("x18 use: %s" % x18[:5])
    fp = [t for t in base if t and re.search(r"\b([qdsbh]\d+|v\d+\.)", t)]
    print("%s: %d words, %d undefined, %d non-baseline, %d x18, %d fp/simd insns%s" %
          (opt, len(words), len(undef), len(bad), len(x18), len(fp),
           (" (e.g. %s)" % fp[:3]) if fp else ""))
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--opt", action="append")
    ap.add_argument("--keep")
    args = ap.parse_args(argv)
    if args.keep:
        os.makedirs(args.keep, exist_ok=True)
    allp = []
    for opt in args.opt or ["O2", "Os", "O0"]:
        with tempfile.TemporaryDirectory() as t:
            p = audit(opt, args.keep or t)
        for x in p:
            print("  FAIL", x)
        allp += p
    print("RESULT", "PASS" if not allp else "FAIL")
    return 1 if allp else 0


if __name__ == "__main__":
    sys.exit(main())
