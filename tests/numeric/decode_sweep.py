"""Decoder cross-check against LLVM 11 llvm-mc (independent decoder).

    python3 -m tests.numeric.decode_sweep [--n 40000]

Fuzzes words around every claimed encoding (random register fields, 0-3
random flipped bits), disassembles them with llvm-mc (all features), and
requires: C handler claims the word (rc != 0) iff llvm's text is one of our
claimed forms. Claimed words are also executed in QEMU and compared with the
C result. Documented divergence classes are counted, never hidden.
"""
import argparse
import random
import re
import sys

from tests.numeric import cases
from tests.numeric.ctxio import HAVE_UC, HostRunner, UcRunner, diff_state, llvm_mc_dis, new_state
from tests.numeric.run_diff import norm_q

FP16_MN = {"fmov", "fabs", "fneg", "fcsel", "fcmp", "fcmpe", "fcmeq", "fcmge", "fcmgt", "fcmle", "fcmlt",
           "facge", "facgt", "scvtf", "ucvtf", "fcvtns", "fcvtnu", "fcvtps", "fcvtpu", "fcvtms", "fcvtmu",
           "fcvtzs", "fcvtzu", "fcvtas", "fcvtau"}
CONV = {"scvtf", "ucvtf", "fcvtns", "fcvtnu", "fcvtps", "fcvtpu", "fcvtms", "fcvtmu", "fcvtzs", "fcvtzu",
        "fcvtas", "fcvtau"}


def claimed(text):
    """Classify llvm-mc text into our family or None (independent of encodings)."""
    if text is None:
        return None
    mn, _, ops = text.partition(" ")
    if mn == "fjcvtzs":
        return "fjcvtzs"
    if mn in ("frint32z", "frint32x", "frint64z", "frint64x"):
        return "frint"
    if re.fullmatch(r"crc32c?[bhwx]", mn):
        return "crc"
    if mn in ("udot", "sdot") and ".4b" in ops or mn in ("udot", "sdot") and ".8b" in ops or \
            mn in ("udot", "sdot") and ".16b" in ops:
        return "dot"
    if mn in ("eor3", "bcax", "rax1", "xar"):
        return "sha3"
    if mn in ("sha512h", "sha512h2", "sha512su0", "sha512su1"):
        return "sha512"
    if mn in FP16_MN:
        regs = [o.strip() for o in ops.split(",")]
        half = any(re.fullmatch(r"h\d+", r) for r in regs) or any(r.endswith((".4h", ".8h")) for r in regs)
        if not half:
            return None
        if mn in CONV and regs[-1].startswith("#"):
            return None  # fixed-point forms (fbits) are not claimed
        return "fp16"
    return None


def fuzz_words(rnd, n):
    bases = [0x1E7E0000]
    bases += [w for _, _, w in cases.frint_words(rnd)]
    bases += [cases.fp16_place(nm, w, 0, 0, 0) for nm, w in cases.fp16_words()]
    for c in (0, 1):
        for sz in range(4):
            bases.append((sz == 3) << 31 | 0x1AC04000 | (c << 12) | (sz << 10))
    bases += [0x0E809400, 0x0F80E000, 0x2E809400, 0x2F80E000, 0x4E809400, 0x4F80E000, 0x6E809400, 0x6FA0E800]
    bases += [0xCE000000, 0xCE200000, 0xCE608C00, 0xCE800000, 0xCE608000, 0xCE608400, 0xCE608800, 0xCEC08000]
    out = []
    for i in range(n):
        w = rnd.choice(bases)
        w ^= rnd.getrandbits(5) | (rnd.getrandbits(5) << 5)          # Rd, Rn
        if rnd.random() < 0.7:
            w ^= rnd.getrandbits(5) << 16                             # Rm-ish
        if rnd.random() < 0.3:
            w ^= rnd.getrandbits(5) << 10                             # Ra / imm6 low
        for _ in range(rnd.choice([0, 0, 1, 1, 2, 3])):
            w ^= 1 << rnd.randrange(32)
        out.append(w & 0xFFFFFFFF)
    return sorted(set(out))


def sbz_divergence(text, w):
    """FCMP/FCMPE Hn,#0.0 with nonzero Rm: Arm ARM marks Rm '(0)' (SBZ ->
    CONSTRAINED UNPREDICTABLE); llvm decodes it, we fail closed (rc 0)."""
    return text and text.startswith(("fcmp ", "fcmpe ")) and text.endswith("#0.0") and (w >> 16) & 31


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=40000)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args(argv)
    rnd = random.Random(args.seed)
    words = fuzz_words(rnd, args.n)
    texts = []
    for i in range(0, len(words), 4000):
        texts += llvm_mc_dis(words[i:i + 4000])
    host = HostRunner()
    uc = UcRunner("max") if HAVE_UC else None
    st0 = new_state(1)
    res = host.run_many([(w, st0) for w in words])
    stats = {"words": len(words), "claimed_by_llvm": 0, "handled": 0, "agree": 0, "sbz_reject": 0,
             "false_claim": 0, "missed": 0, "qemu_checked": 0, "qemu_mismatch": 0}
    fams = {}
    bad = 0
    for w, t, (rc, out) in zip(words, texts, res):
        fam = claimed(t)
        stats["claimed_by_llvm"] += fam is not None
        stats["handled"] += rc != 0
        if fam:
            fams[fam] = fams.get(fam, 0) + 1
        if (rc != 0) == (fam is not None):
            stats["agree"] += 1
        elif fam and rc == 0 and sbz_divergence(t, w):
            stats["sbz_reject"] += 1
        else:
            bad += 1
            stats["false_claim" if rc else "missed"] += 1
            print("DECODE DISAGREE %#010x llvm=%r rc=%d" % (w, t, rc))
        if rc == 1 and uc is not None:
            stats["qemu_checked"] += 1
            q = uc.run_insn(w, st0)
            if diff_state(norm_q(out), norm_q(q)):
                stats["qemu_mismatch"] += 1
                bad += 1
                print("QEMU MISMATCH %#010x %s %s" % (w, t, diff_state(norm_q(out), norm_q(q))[:4]))
    print(stats, fams)
    print("RESULT", "PASS" if bad == 0 else "FAIL (%d)" % bad)
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
