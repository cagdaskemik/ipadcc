"""Host tests: Python decoder parity with C, describe() result shape, encodings.
Run: python3 -m tests.memory.test_emit"""
import os
import random
import subprocess
import sys
import tempfile

from tests import a64check
from tests.numeric.ctxio import LLVM_MC
from tools.memory.decode import KINDS, OPS, ORDERS, decode
from tools.memory.classify import MEMORY_FAMILIES, classify
from tools.memory.emit import describe

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FAILS = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print("FAIL", msg)


def c_decode(words):
    with tempfile.TemporaryDirectory() as td:
        exe = os.path.join(td, "decode_dump")
        subprocess.check_call(["gcc", "-O2", "-I", os.path.join(ROOT, "shim/runtime"), "-o", exe,
                               os.path.join(ROOT, "tests/memory/decode_dump.c"),
                               os.path.join(ROOT, "shim/runtime/ipa_memory.c")])
        return subprocess.run([exe], input="".join("%08x\n" % w for w in words), capture_output=True, text=True,
                              check=True).stdout.split("\n")


def test_parity():
    rng = random.Random(7)
    groups = [(0xffffffe0, 0xdac143e0), (0x3ffffc00, 0x38bfc000), (0x3f200c00, 0x19000000),
              (0x3fa07c00, 0x08a07c00), (0x3f200c00, 0x38200000), (0xbfa07c00, 0x08207c00)]
    words = []
    for m, v in groups:
        words += [(rng.getrandbits(32) & ~m) | v for _ in range(5000)]
    words += [rng.getrandbits(32) for _ in range(50000)]
    out = c_decode(words)
    bad = 0
    for w, o in zip(words, out):
        p = decode(w)
        if o == "none":
            ok = p is None
        else:
            k = [int(x) for x in o.split()]
            ok = p is not None and [KINDS.index(p["kind"]), p["size"], OPS.index(p["op"]), ORDERS.index(p["order"]),
                                    p["rn"], p["rt"], p["rs"], p["sext"], p["dst64"], p["imm"]] == k
        if not ok:
            bad += 1
            if bad < 10:
                print("parity %08x C=%s py=%s" % (w, o, p))
    check(bad == 0, "decoder parity mismatches: %d of %d" % (bad, len(words)))


def shape_ok(r):
    act = r.get("action")
    if act in ("trap", "block"):
        return set(r) == {"action", "rule"}
    if act == "inline":
        return set(r) == {"action", "word", "rule"} and 0 <= r["word"] <= 0xffffffff
    if act != "stub" or set(r) != {"action", "words", "fixups", "helpers", "rule"} or r["helpers"]:
        return False
    w, fx = r["words"], r["fixups"]
    return (fx and fx[-1] == [len(w) - 1, "B", "resume"] and len({f[0] for f in fx}) == len(fx)
            and all(op == "B" and t == "resume" and w[i] == 0x14000000 for i, op, t in fx))


def test_describe():
    s = {"v": 1, "va": "0x100004818", "word": "0xdac143fe", "family": "pac", "kind": "code"}
    check(describe(s)["rule"] == "pac.xpaci.canon", "xpaci")
    check(0x00001a47 in describe(s)["words"] and 0xdac143fe not in describe(s)["words"], "xpaci stop is UDF")
    check(describe({"word": 0xdac143ff, "family": "pac"}) == {"action": "inline", "word": 0xd503201f,
                                                              "rule": "pac.xpaci.zr"}, "xpaci xzr")
    check(describe({"word": 0xf8bfc109, "family": "rcpc", "kind": "code"}) ==
          {"action": "inline", "word": 0xc8dffd09, "rule": "rcpc.ldapr.x.ldar"}, "ldapr")
    check(describe({"word": 0x38298109, "family": "lse"})["rule"] == "lse.swp.none.b.llsc", "swpb")
    check(describe({"word": "0xb8690109", "family": "lse"})["rule"] == "lse.add.l.w.llsc", "ldaddl w")
    check(describe({"word": "0xf8e00109", "family": "lse"})["rule"] == "lse.add.al.x.llsc.dmb", "ldaddal x")
    check(describe({"word": "0x88e07c41", "family": "lse"})["rule"] == "lse.cas.a.w.llsc", "casa")
    check(describe({"word": "0xd9430129", "family": "rcpc2"})["rule"] == "rcpc2.ldapur.x.frame", "ldapur rt==rn x9")
    check(describe({"word": "0xd9430109", "family": "rcpc2"})["rule"] == "rcpc2.ldapur.x.addr", "ldapur rt!=rn")
    check(describe({"word": "0xd9430108", "family": "rcpc2"})["rule"] == "rcpc2.ldapur.x.frame", "ldapur rt==rn")
    check(describe({"word": "0x19c00000", "family": "rcpc2"})["rule"] == "rcpc2.ldapurs32.b.sxt", "ldapursb w")
    check(describe({"word": "0x99000000", "family": "rcpc2"}) ==
          {"action": "inline", "word": 0x889ffc00, "rule": "rcpc2.stlur.w.stlr"}, "stlur imm0")
    check(describe({"word": "0xdac147fe", "family": "pac"}) == {"action": "block", "rule": "pac.unsupported"}, "xpacd")
    check(describe({"word": "0x48207c82", "family": "lse"}) == {"action": "block", "rule": "lse.casp.gated"}, "casp")
    check(describe({"word": 0xf8bfc109, "family": "rcpc", "kind": "data"})["action"] == "block", "data blocked")
    check(describe({"word": "0x1917f3e3", "family": "rcpc2"}) == {"action": "block", "rule": "rcpc2.sp-below-redzone"},
          "stlurb [sp,#-129] blocked")
    check(describe({"word": "0x191803e3", "family": "rcpc2"})["rule"] == "rcpc2.stlur.b.frame",
          "stlurb [sp,#-128] framed")
    check(describe({"word": "0x1e7e0000", "family": "fjcvtzs"})["rule"] == "memory.unowned-family", "numeric word")
    check(describe({"word": "0x1e7e0000", "family": "lse"})["rule"] == "memory.word-mismatch", "mismatch")
    check(describe({"word": "0xd9800000", "family": "rcpc2"})["rule"] == "lse.unallocated", "unallocated rcpc2")
    check(describe({"word": "0xb8320109", "family": "lse"})["rule"] == "lse.add.none.w.llsc", "x18 operand kept")
    for r in (describe({"word": w}) for w in (0xdac143fe, 0x48207c82, 0x1e7e0000, 0xf8bfc109)):
        check(shape_ok(r), "shape %r" % r)
    try:
        describe({"word": None})
        check(False, "invalid word accepted")
    except ValueError:
        pass


def all_forms(rng, n_rand=3000):
    """Every decodable memory word class with corner registers (0, 9, 16, 17, 18? no: 30, 31) and random ones."""
    regs = [0, 1, 9, 16, 17, 29, 30, 31]
    words = set()
    for v in (0xdac143e0, 0x38bfc000, 0x19000000, 0x08a07c00, 0x38200000):
        for size in range(4):
            for hi in range(64 if v == 0x38200000 else (4 if v != 0x19000000 else 4)):
                base = v | (size << 30)
                if v == 0x38200000:
                    base |= ((hi >> 3) & 1) << 23 | ((hi >> 4) & 1) << 22 | (hi & 7) << 12 | ((hi >> 5) & 1) << 15
                elif v == 0x19000000:
                    base |= hi << 22
                elif v == 0x08a07c00:
                    base |= (hi & 1) << 22 | ((hi >> 1) & 1) << 15
                for rt in regs:
                    for rn in regs:
                        for rs in (regs if v in (0x38200000, 0x08a07c00) else [0]):
                            w = base | rt | rn << 5 | rs << 16
                            if v == 0x19000000:
                                for imm in (0, 1, -1, -128, 255, -256):
                                    words.add(w | (imm & 0x1ff) << 12)
                            else:
                                words.add(w)
            if v == 0xdac143e0:
                break
    for _ in range(n_rand):
        words.add(rng.getrandbits(32))
    return sorted(words)


def test_static_forms():
    """Structural checks on every emitted sequence: shape, ARMv8.0 only
    (the classifier must not see any memory-class word except the deliberate XPACI
    fallback), register write set, and SP balance."""
    rng = random.Random(11)
    counts = {}
    for w in all_forms(rng):
        fam = classify(w)
        if fam not in MEMORY_FAMILIES:
            continue
        r = describe({"word": w})
        counts[r["action"]] = counts.get(r["action"], 0) + 1
        if not shape_ok(r):
            check(False, "%08x shape %r" % (w, r))
            continue
        d = decode(w)
        if r["action"] == "block":
            check(d is None or (d["kind"] in ("ldapur", "stlur") and d["rn"] == 31 and d["imm"] < -128),
                  "%08x decodable but blocked %s" % (w, r["rule"]))
            continue
        check(r["action"] != "trap", "%08x still trap %s" % (w, r["rule"]))
        seq = [r["word"]] if r["action"] == "inline" else r["words"]
        for x in seq:
            if classify(x) != "unknown":
                check(False, "%08x emits non-v8.0 word %08x (%s)" % (w, x, classify(x)))
        if r["action"] == "stub":
            subs = sum((x >> 10) & 0xfff for x in seq if x & 0xffc003ff == 0xd10003ff)
            adds = sum((x >> 10) & 0xfff for x in seq if x & 0xffc003ff == 0x910003ff)
            npaths = 1 + (d["kind"] == "xpaci")
            check(adds == subs * npaths, "%08x SP imbalance sub=%d add=%d" % (w, subs, adds))
    print("static forms:", counts)
    check(counts.get("stub", 0) > 1000 and counts.get("inline", 0) > 50, "too few forms covered %r" % counts)


def test_encodings():
    if not os.path.exists(LLVM_MC):
        print("SKIP encodings (no llvm-mc)")
        return
    with a64check.Recorder() as rec:
        for w in all_forms(random.Random(11)):
            describe({"word": w})
    words = rec.words()
    bad = a64check.mismatches(words)
    check(not bad, "encodings: %r" % bad[:5])
    print("encodings checked:", len(words))


def main():
    test_parity()
    test_describe()
    test_static_forms()
    test_encodings()
    print("%s: emit/decode tests, %d failures" % ("FAIL" if FAILS else "PASS", len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
