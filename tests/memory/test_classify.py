"""C and Python classifiers agree (host). Run: python3 -m tests.memory.test_classify"""
import os
import random
import subprocess
import sys
import tempfile

from tools.memory.classify import FAMILIES, _RULES, _FP16_RULES, classify

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def words():
    rng = random.Random(1234)
    out = []
    masks = [(m, v) for m, v, _ in _RULES] + _FP16_RULES + [(0x5f200000, 0x1e200000 | (3 << 22))]
    for mask, value in masks:
        for _ in range(400):
            out.append((rng.getrandbits(32) & ~mask) | value)
    out += [rng.getrandbits(32) for _ in range(200000)]
    out += [0xdac143fe, 0xf8bfc109, 0x38298109, 0x1e7e0000, 0xd503201f, 0, 0xffffffff]
    return out


def main():
    with tempfile.TemporaryDirectory() as td:
        exe = os.path.join(td, "classify_dump")
        subprocess.check_call(["gcc", "-O2", "-I", os.path.join(ROOT, "shim/runtime"), "-o", exe,
                               os.path.join(ROOT, "tests/memory/classify_dump.c")])
        ws = words()
        res = subprocess.run([exe], input="".join("%08x\n" % w for w in ws), capture_output=True,
                             text=True, check=True).stdout.split()
    bad = [(w, FAMILIES[int(c)], classify(w)) for w, c in zip(ws, res) if FAMILIES[int(c)] != classify(w)]
    for w, c, p in bad[:20]:
        print("MISMATCH %08x C=%s py=%s" % (w, c, p))
    print("%s: %d words, %d mismatches" % ("FAIL" if bad else "PASS", len(ws), len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
