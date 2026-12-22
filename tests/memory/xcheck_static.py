#!/usr/bin/env python3
"""Differential check of tools.memory.emit static output against the original
word on an independent model (Unicorn / QEMU TCG, CPU "max" with LSE, RCpc,
RCpc2 and PAuth).

For every memory-class form produced by tests/memory/test_emit.all_forms
(corner registers 0/1/9/16/17/29/30/31 for Rt/Rn/Rs, every size, order, op and
imm corner) and several random register/memory seeds each:
  * reference: the original word, one step;
  * static:    site = B stub, stub words with fixups resolved, run to site+4.
Compared: X0..X30, SP, NZCV, Q0..Q31, FPCR/FPSR, the data window, and the stack
from SP-128 up (the red zone must be untouched; only the scratch spill area
below SP-128 may differ). CAS seeds alternate match and mismatch. XPACI seeds
mix canonical and non-canonical values (the latter must stop on the stub's UDF).

usage: <venv-with-unicorn>/bin/python -m tests.memory.xcheck_static [--seeds N] [--sample LSE_FORMS]
"""
import multiprocessing
import os
import random
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UcError
from unicorn import arm64_const as A

from tests.memory.test_emit import all_forms
from tools.memory.classify import MEMORY_FAMILIES, classify
from tools.memory.decode import decode
from tools.memory.emit import XPACI_STOP, describe

CODE, MEM, STK = 0x10000, 0x200000, 0x400000
SIZE = 0x10000
SITE, STUB = CODE, CODE + 0x40


def enc_b(pc, tgt):
    return 0x14000000 | (((tgt - pc) >> 2) & 0x3ffffff)


def layout(word, desc):
    if desc["action"] == "inline":
        return [desc["word"]]
    words = [0] * ((STUB - SITE) // 4)
    words[0] = enc_b(SITE, STUB)
    body = list(desc["words"])
    for i, op, tgt in desc["fixups"]:
        assert op == "B" and tgt == "resume"
        body[i] = enc_b(STUB + 4 * i, SITE + 4)
    return words + body


XREG = [A.UC_ARM64_REG_X0 + i for i in range(29)] + [A.UC_ARM64_REG_X29, A.UC_ARM64_REG_X30]


def state(uc):
    x = [uc.reg_read(r) for r in XREG]
    q = [uc.reg_read(A.UC_ARM64_REG_Q0 + i) for i in range(32)]
    return dict(x=x, q=q, sp=uc.reg_read(A.UC_ARM64_REG_SP), pc=uc.reg_read(A.UC_ARM64_REG_PC),
                nzcv=uc.reg_read(A.UC_ARM64_REG_NZCV) & 0xf0000000,
                fpcr=uc.reg_read(A.UC_ARM64_REG_FPCR), fpsr=uc.reg_read(A.UC_ARM64_REG_FPSR))


def run(code, init, steps):
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    for base in (CODE, MEM, STK):
        uc.mem_map(base, SIZE)
    uc.mem_write(MEM, init["mem"])
    uc.mem_write(STK, init["stk"])
    uc.mem_write(CODE, struct.pack("<%dI" % len(code), *code))
    for r, v in zip(XREG, init["x"]):
        uc.reg_write(r, v)
    for i, v in enumerate(init["q"]):
        uc.reg_write(A.UC_ARM64_REG_Q0 + i, v)
    uc.reg_write(A.UC_ARM64_REG_SP, init["sp"])
    uc.reg_write(A.UC_ARM64_REG_NZCV, init["nzcv"])
    try:
        uc.emu_start(CODE, SITE + 4, count=steps)
    except UcError as e:
        e.pc = uc.reg_read(A.UC_ARM64_REG_PC)
        e.word = struct.unpack("<I", uc.mem_read(e.pc, 4))[0]
        raise
    s = state(uc)
    s["mem"] = bytes(uc.mem_read(MEM, SIZE))
    s["stk"] = bytes(uc.mem_read(STK, SIZE))
    return s


def seed(rng, w, d, k):
    size = d["size"] or 8
    x = [rng.getrandbits(64) for _ in range(31)]
    sp = STK + 0xC000
    mem = bytearray(SIZE)
    mem[0x7800:0x8800] = rng.randbytes(0x1000)
    stk = bytearray(SIZE)
    stk[0xB000:0xD000] = rng.randbytes(0x2000)
    kind = d["kind"]
    if kind == "xpaci":
        if d["rt"] != 31:
            x[d["rt"]] = rng.getrandbits(47) if k % 3 else rng.getrandbits(64) | (1 << 50)
    else:
        imm = d["imm"]
        if d["rn"] == 31:
            target = sp + imm
            if target % size:
                return None
        else:
            target = MEM + 0x8000 + size * rng.randrange(0, 64)
            x[d["rn"]] = target - imm
        if kind == "cas" and k % 2 == 0:
            e = target if d["rs"] == d["rn"] and d["rn"] != 31 else (0 if d["rs"] == 31 else x[d["rs"]])
            buf, off = (stk, target - STK) if d["rn"] == 31 else (mem, target - MEM)
            buf[off:off + size] = (e & ((1 << 8 * size) - 1)).to_bytes(size, "little")
    return dict(x=x, q=[rng.getrandbits(128) for _ in range(32)], sp=sp, nzcv=rng.getrandbits(4) << 28,
                mem=bytes(mem), stk=bytes(stk))


def sx(v, bits):
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v


def fix_qemu_signed_minmax(w, d, init, ref):
    """Unicorn 2.1.4 (QEMU 5.0 TCG) treats LDSMAX/LDSMIN B, H and W as unsigned compares (X is right)
    (e.g. smin(0x93, 0x14) gives 0x14). Replace the stored value with the Arm ARM
    result (signed compare at width); every other part of the reference is used as is."""
    if d["kind"] != "rmw" or d["op"] not in ("smax", "smin") or d["size"] == 8:
        return
    size, bits = d["size"], 8 * d["size"]
    target = init["sp"] if d["rn"] == 31 else init["x"][d["rn"]]
    key, base = ("stk", STK) if d["rn"] == 31 else ("mem", MEM)
    off = target - base
    old = int.from_bytes(init[key][off:off + size], "little")
    v = 0 if d["rs"] == 31 else init["x"][d["rs"]]
    pick = max if d["op"] == "smax" else min
    new = pick(sx(old, bits), sx(v, bits)) & ((1 << bits) - 1)
    buf = bytearray(ref[key])
    buf[off:off + size] = new.to_bytes(size, "little")
    ref[key] = bytes(buf)


def diff(a, b, sp):
    out = []
    for i in range(31):
        if a["x"][i] != b["x"][i]:
            out.append("x%d %#x != %#x" % (i, b["x"][i], a["x"][i]))
    for key in ("sp", "pc", "nzcv", "fpcr", "fpsr", "q"):
        if a[key] != b[key]:
            out.append(key)
    if a["mem"] != b["mem"]:
        out.append("mem")
    lo = sp - 128 - STK
    if a["stk"][lo:] != b["stk"][lo:]:
        out.append("stack at/above SP-128")
    if a["stk"][:lo - 512] != b["stk"][:lo - 512]:
        out.append("stack far below SP")
    return out


def check_form(w, nseeds):
    """(rule, runs, skipped, differences) of one word."""
    desc = describe({"word": w})
    if desc["action"] not in ("inline", "stub"):
        return None, 0, 0, []
    rng = random.Random(w)      # per word, so the result does not depend on how the words are split up
    d = decode(w)
    code = layout(w, desc)
    n = skipped = 0
    bad = []
    for k in range(nseeds):
        init = seed(rng, w, d, k)
        if init is None:
            skipped += 1
            continue
        n += 1
        try:
            ref = run([w], init, 1)
            fix_qemu_signed_minmax(w, d, init, ref)
        except UcError as e:
            bad.append("REF-ERR %08x %s" % (w, e))
            continue
        stop = d["kind"] == "xpaci" and d["rt"] != 31 and init["x"][d["rt"]] >> 47
        try:
            got = run(code, init, 200)
        except UcError as e:
            # non-canonical XPACI input must stop on the stub's UDF, nothing else may fault
            dd = [] if stop and e.word == XPACI_STOP else ["unicorn: %s at %#x" % (e, e.pc)]
        else:
            dd = ["non-canonical XPACI resumed"] if stop else diff(ref, got, init["sp"])
        if dd:
            bad.append("DIFF %08x %s %s" % (w, desc["rule"], dd[:4]))
    return desc["rule"], n, skipped, bad


def main():
    nseeds = int(sys.argv[sys.argv.index("--seeds") + 1]) if "--seeds" in sys.argv else 4
    sample = int(sys.argv[sys.argv.index("--sample") + 1]) if "--sample" in sys.argv else 0
    forms = [w for w in all_forms(random.Random(11), n_rand=0) if classify(w) in MEMORY_FAMILIES]
    if sample:   # every RCpc/RCpc2/PAC form, plus a deterministic sample of LSE forms
        lse = [w for w in forms if classify(w) == "lse"]
        rest = [w for w in forms if classify(w) != "lse"]
        forms = sorted(rest + random.Random(5).sample(lse, min(sample, len(lse))))
    with multiprocessing.Pool(min(3, os.cpu_count())) as pool:
        res = pool.starmap(check_form, [(w, nseeds) for w in forms], chunksize=64)
    bad = [line for r in res for line in r[3]]
    print("\n".join(bad[:25]), end="\n" if bad else "")
    print("xcheck_static: %d forms, %d runs, %d differ, %d skipped (misaligned SP target), %d rules"
          % (len(forms), sum(r[1] for r in res), len(bad), sum(r[2] for r in res), len({r[0] for r in res} - {None})))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
