"""Static emitter tests (tools.numeric.emit).

    python3 -m tests.numeric.test_emit [--quick]

1. Encoding: every stub and helper word equals what llvm-mc -mcpu=apple-a9
   makes of its text (encoder correct, baseline only).
2. Shape: final `B resume`, fixups point at zero-offset B/BL placeholders,
   helpers end in RET, x18 is never scratch.
3. Execution: the site `B stub` + stub + helpers run on QEMU cortex-a57
   (ARMv8.0: any non-baseline instruction faults) from the site to site+4;
   final registers, NZCV and FPSR must equal the trap handler's result for
   the same input; SP restored; the 128-byte red zone and everything above
   SP untouched; nothing written below SP-1024.
4. Decoder parity: tools.numeric.decode vs C handler acceptance on census
   words and fuzzed words.
Prints per-family word counts. Exit 1 on any failure.
"""
import argparse
import os
import random
import struct
import sys

from tests import a64check
from tests.numeric import cases
from tests.numeric.ctxio import (HAVE_UC, HostRunner, UcRunner, diff_state, new_state)
from tools.numeric import emit
from tools.numeric.decode import decode

SITE = 0x10000
STUB = 0x20000
HELP = 0x40000


def link(desc):
    """Lay out stub + helpers, resolve fixups like the allocator."""
    hva, blob, cur = {}, [], HELP
    for name in sorted(desc["helpers"]):
        hva[name] = cur
        cur += 4 * len(desc["helpers"][name])
    words = list(desc["words"])
    for idx, op, tgt in desc["fixups"]:
        src = STUB + 4 * idx
        dst = SITE + 4 if tgt == "resume" else hva[tgt]
        off = (dst - src) >> 2
        assert words[idx] == (0x14000000 if op == "B" else 0x94000000)
        words[idx] |= off & 0x3FFFFFF
    site_b = 0x14000000 | (((STUB - SITE) >> 2) & 0x3FFFFFF)
    return site_b, words, hva


def run_stub(uc, desc, st):
    site_b, words, hva = link(desc)
    mu = uc.mu
    mu.mem_write(SITE, struct.pack("<II", site_b, 0xD4200000))       # B stub; BRK (never reached)
    mu.mem_write(STUB, b"".join(struct.pack("<I", w) for w in words))
    for name, va in hva.items():
        mu.mem_write(va, b"".join(struct.pack("<I", w) for w in desc["helpers"][name]))
    sp = uc.STACK_TOP - 0x8000
    pattern = bytes((i * 37 + 11) & 0xFF for i in range(0x4000))
    mu.mem_write(sp - 0x2000, pattern)
    mu.ctl_remove_cache(SITE, HELP + 0x10000)   # code changed: drop QEMU's translated blocks
    uc.load(st, sp)
    mu.emu_start(SITE, SITE + 4, count=20000)
    from unicorn import arm64_const as A
    pc = mu.reg_read(A.UC_ARM64_REG_PC)
    out = uc.save(st)
    out["sp"] = st["sp"]
    errs = []
    if pc != SITE + 4:
        errs.append("pc %#x" % pc)
    if mu.reg_read(A.UC_ARM64_REG_SP) != sp:
        errs.append("sp not restored")
    after = bytes(mu.mem_read(sp - 0x2000, 0x4000))
    if after[0x2000 - 128:] != pattern[0x2000 - 128:]:
        errs.append("red zone / caller stack modified")
    if after[:0x2000 - 1024] != pattern[:0x2000 - 1024]:
        errs.append("write below sp-1024")
    return out, errs


def shape_errors(desc, texts, gpr_operands=()):
    errs = []
    w = desc["words"]
    if desc["fixups"][-1] != [len(w) - 1, "B", "resume"]:
        errs.append("no final B resume")
    for idx, op, tgt in desc["fixups"]:
        if w[idx] != (0x14000000 if op == "B" else 0x94000000):
            errs.append("placeholder %d not zero-offset %s" % (idx, op))
        if tgt != "resume" and tgt not in desc["helpers"]:
            errs.append("unknown target %s" % tgt)
    for name, hw in desc["helpers"].items():
        if hw[-1] != 0xD65F03C0:
            errs.append("helper %s does not end in RET" % name)
    if any("x18" in t or "w18" in t for t in texts) and 18 not in gpr_operands:
        errs.append("x18 used as scratch")
    return errs


def site_words(rnd, quick):
    """Words of every family with varied registers and forms."""
    fuzz = [0x1E7E0000 | (n << 5) | d for d in range(32) for n in range(32)]
    fuzz += [w for _, _, w in cases.frint_words(rnd)]
    fuzz += [0x1E284000 | (t << 22) | (op << 15) | (n << 5) | d for t in (0, 1) for op in range(4)
             for d, n in ((0, 0), (0, 1), (1, 0), (31, 30), (17, 3))]
    for base in [((sz == 3) << 31) | 0x1AC04000 | (c << 12) | (sz << 10) for c in (0, 1) for sz in range(4)]:
        fuzz += [base | (rnd.randrange(32) << 16) | (rnd.randrange(32) << 5) | rnd.randrange(32) for _ in range(40)]
        fuzz += [base | (m << 16) | (n << 5) | d for d, n, m in ((0, 1, 0), (1, 0, 1), (31, 31, 31), (30, 30, 0), (0, 0, 0), (1, 1, 1))]
    for q in (0, 1):
        for u in (0, 1):
            for idx in range(5):
                base = (0x0E809400 if idx == 4 else 0x0F80E000 | ((idx >> 1) << 11) | ((idx & 1) << 21)) | (q << 30) | (u << 29)
                fuzz += [base | (rnd.randrange(32) << 16) | (rnd.randrange(32) << 5) | rnd.randrange(32) for _ in range(20)]
                fuzz += [base | (r << 16) | (r << 5) | r for r in (0, 1, 2)] + [base | (1 << 16) | (0 << 5) | 0]
    for base in (0xCE000000, 0xCE200000):
        fuzz += [base | (m << 16) | (a << 10) | (n << 5) | d for d in range(3) for n in range(3) for m in range(3) for a in range(3)]
        fuzz += [base | (rnd.randrange(32) << 16) | (rnd.randrange(32) << 10) | (rnd.randrange(32) << 5) | rnd.randrange(32) for _ in range(60)]
    for base in [0xCE608C00] + [0xCE800000 | (i << 10) for i in (0, 1, 7, 32, 63)] + [0xCE608000, 0xCE608400, 0xCE608800, 0xCEC08000]:
        fuzz += [base | (m << 16) | (n << 5) | d for d in range(3) for n in range(3) for m in range(3)]
        fuzz += [base | (rnd.randrange(32) << 16) | (rnd.randrange(32) << 5) | rnd.randrange(32) for _ in range(30)]
    ws = sorted(w for w in {w & 0xFFFFFFFF for w in fuzz} if decode(w))
    if quick:
        rnd.shuffle(ws)
        ws = sorted(ws[:600])
    return ws


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--states", type=int, default=6, help="random states per word")
    args = ap.parse_args(argv)
    if not HAVE_UC:
        print("FAIL: unicorn unavailable (pip install -r requirements.txt)")
        return 1
    rnd = random.Random(11)
    words = site_words(rnd, args.quick)
    host = HostRunner()
    uc = UcRunner("a57")
    bad = 0
    sizes = {}
    texts = {}
    actions = {}
    # value pools per family to exercise edge semantics
    dbl = cases.interesting_doubles()
    sgl = cases.interesting_singles()
    for w in words:
        with a64check.Recorder() as rec:
            desc = emit.describe({"word": w})
        dec = decode(w)
        fam = dec["family"]
        actions.setdefault((fam, desc["action"]), 0)
        actions[(fam, desc["action"])] += 1
        if desc["action"] != "stub":
            continue
        emitted = rec.words()
        texts.update(emitted)
        f0 = dec["fields"]
        gpr = {f0[k] for k in ("rd", "rn", "rm") if k in f0} if fam in ("fjcvtzs", "crc") else set()
        if fam == "fjcvtzs":
            gpr = {f0["rd"]}
        e = shape_errors(desc, emitted.values(), gpr)
        hw = sum(len(v) for v in desc["helpers"].values())
        s = sizes.setdefault(dec["form"], [10 ** 9, 0, {}])
        s[0] = min(s[0], len(desc["words"]))
        s[1] = max(s[1], len(desc["words"]))
        for k, v in desc["helpers"].items():
            s[2][k] = len(v)
        for j in range(args.states * (25 if fam == "frint" else 1)):
            st = new_state(rnd.getrandbits(32))
            st["fpcr"] = rnd.choice([0, 0, 0, 1 << 24, 1 << 25, 3 << 22, 1 << 22, 2 << 22])
            st["fpsr"] = rnd.choice([0, 0, 0x10, 0x9F])
            st["nzcv"] = rnd.choice([0, 0xF0000000, 0x60000000, 0x90000000])
            f = dec["fields"]
            if fam == "fjcvtzs":
                st["q"][f["rn"]] = (st["q"][f["rn"]] & ~((1 << 64) - 1)) | (rnd.choice(dbl) if j % 2 == 0 else cases._rnd_double(rnd))
            elif fam == "frint":
                pool = dbl if f["width"] == 64 else sgl
                st["q"][f["rn"]] = (st["q"][f["rn"]] & ~((1 << f["width"]) - 1)) | rnd.choice(pool)
            rc, ref_out = host.run(w, st)
            if rc != 1:
                e.append("handler rc %d" % rc)
                break
            out, errs = run_stub(uc, desc, st)
            d = diff_state(out, ref_out)
            if d or errs:
                e.append("state %d: %s %s" % (j, errs, d[:5]))
                break
        if e:
            bad += 1
            if bad < 30:
                print("FAIL %#010x %s %s" % (w, dec["form"], e[:3]))
    enc = a64check.mismatches(texts)
    for x in enc[:20]:
        print("ENCODING", x)
    bad += len(enc)
    # decoder parity on census + fuzz
    st0 = new_state(3)
    fz = sorted(set(words + [rnd.getrandbits(32) for _ in range(20000)]))
    res = host.run_many([(w, st0) for w in fz])
    par = sum((rc != 0) != (decode(w) is not None) for w, (rc, _) in zip(fz, res))
    if par:
        print("DECODER PARITY mismatches:", par)
        bad += par
    print("actions:", {"%s/%s" % k: v for k, v in sorted(actions.items())})
    print("stub sizes (words min..max; helpers):")
    for form, (lo, hi, hs) in sorted(sizes.items()):
        hv = sorted(hs.values())
        print("  %-22s %2d..%-2d  helpers: %s" % (form, lo, hi, "%d (%d..%d words)" % (len(hv), hv[0], hv[-1]) if hv else "-"))
    print("words tested:", len(words), "encodings checked:", len(texts))
    print("RESULT", "PASS" if bad == 0 else "FAIL (%d)" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
