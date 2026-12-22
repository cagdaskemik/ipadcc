#!/usr/bin/env python3
"""Cross-check vectors.jsonl against an independent model (Unicorn/QEMU TCG, CPU "max").

Not part of the device path and not a dependency of build.sh. Disagreements are investigated, never auto-fixed:
the vector stays authoritative only when the Arm pseudocode supports it.
Vectors whose source says "xcheck:" are known disagreements; one that starts to agree is an error too.
usage: <venv-with-unicorn>/bin/python tests/semantic/xcheck_unicorn.py vectors.jsonl [--static]
--static runs the merged emitters' describe() output instead of the raw word: site = B stub, stub/helpers laid out
with fixups resolved, run until PC == site+4 (also checks [sp-128, sp+128) is untouched and SP is restored).
"""
import json, struct, sys

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UcError
from unicorn import arm64_const as A

CODE, MEM, STK = 0x10000, 0x200000, 0x400000
MEMOFF, SPOFF = 0x8000, 0xC000


def canary_x(i):
    return 0xc0de000000000000 | (i << 32) | (0x1111 * i)


def canary_q(i):
    return bytes(((0x40 + i) ^ (j * 0x11)) & 0xff for j in range(16))


def addr(s, mem, sp):
    if s.startswith("0x"):
        return int(s, 16)
    base, rest = (mem, s[3:]) if s.startswith("mem") else (sp, s[2:])
    return base + (int(rest) if rest else 0)


def enc_b(pc, tgt, link=False):
    d = (tgt - pc) >> 2
    assert -(1 << 25) <= d < (1 << 25) and not (tgt - pc) & 3
    return (0x94000000 if link else 0x14000000) | (d & 0x3ffffff)


def static_code(v):
    """Return (words at CODE, end pc, rule) for the static sequence, or (None, None, rule) if not runnable."""
    import os
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    from tests.semantic.gen_cases import site_of
    fam = v["family"]
    if fam == "selftest":
        return [int(v["word"], 16)], CODE + 4, "native"
    mod = __import__("tools.memory.emit" if fam in ("lse", "rcpc", "rcpc2", "pac") else "tools.numeric.emit",
                     fromlist=["describe"])
    desc = mod.describe(site_of(v))
    act = desc["action"]
    if act == "trap":
        return [int(v["word"], 16)], CODE + 4, "trap:" + desc["rule"]
    if act == "inline":
        return [desc["word"]], CODE + 4, desc["rule"]
    if act != "stub":
        return None, None, f"{act}:{desc.get('rule')}"
    stub_at = CODE + 0x40
    words = [0] * 16  # site at CODE, resume at CODE+4 (a marker: execution stops there)
    words[0] = enc_b(CODE, stub_at)
    words += list(desc["words"])
    hloc, pc = {}, stub_at + 4 * len(desc["words"])
    for name in sorted(desc.get("helpers", {})):
        hloc[name] = pc
        words += desc["helpers"][name]
        pc += 4 * len(desc["helpers"][name])
    for i, op, tgt in desc.get("fixups", []):
        at = stub_at + 4 * i
        dest = CODE + 4 if tgt == "resume" else hloc[tgt]
        words[16 + i] = enc_b(at, dest, op == "BL")
    return words, CODE + 4, desc["rule"]


def run(v, static=False):
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    try:
        uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    except Exception:  # noqa: BLE001
        pass
    uc.mem_map(CODE, 0x4000); uc.mem_map(MEM, 0x10000); uc.mem_map(STK, 0x10000)
    uc.mem_write(MEM, b"\xa5" * 0x10000); uc.mem_write(STK, b"\xa5" * 0x10000)
    if static:
        words, end, rule = static_code(v)
        if words is None:
            return [f"not runnable: {rule}"]
    else:
        words, end = [int(v["word"], 16)], CODE + 4
    uc.mem_write(CODE, struct.pack("<%dI" % len(words), *words))
    mem = MEM + MEMOFF
    ini, exp = v["initial"], v["expected"]
    sp = STK + SPOFF
    if "sp" in ini:
        sp = addr(ini["sp"], mem, sp)
    uc.mem_write(mem, bytes(64))
    if "mem" in ini:
        uc.mem_write(mem, bytes.fromhex(ini["mem"]))
    x = [canary_x(i) for i in range(31)]
    for k, s in ini.get("x", {}).items():
        x[int(k)] = addr(s, mem, sp)
    q = [canary_q(i) for i in range(32)]
    for k, s in ini.get("q", {}).items():
        q[int(k)] = bytes.fromhex(s)
    for i in range(29):
        uc.reg_write(A.UC_ARM64_REG_X0 + i, x[i])
    uc.reg_write(A.UC_ARM64_REG_X29, x[29]); uc.reg_write(A.UC_ARM64_REG_X30, x[30])
    uc.reg_write(A.UC_ARM64_REG_SP, sp)
    for i in range(32):
        uc.reg_write(A.UC_ARM64_REG_Q0 + i, int.from_bytes(q[i], "little"))
    nz = int(ini.get("nzcv", "0x0"), 16); fpcr = int(ini.get("fpcr", "0x0"), 16); fpsr = int(ini.get("fpsr", "0x0"), 16)
    uc.reg_write(A.UC_ARM64_REG_NZCV, nz); uc.reg_write(A.UC_ARM64_REG_FPCR, fpcr); uc.reg_write(A.UC_ARM64_REG_FPSR, fpsr)
    before_mem = bytes(uc.mem_read(mem, 128))
    before_stk = bytes(uc.mem_read(sp - 128, 256)) if STK <= sp - 128 and sp + 128 <= STK + 0x10000 else None
    try:
        uc.emu_start(CODE, end, count=1 if not static else 10000)
    except UcError as e:
        return [f"unicorn: {e}"]
    d = []
    wx = list(x)
    for k, s in exp.get("x", {}).items():
        wx[int(k)] = addr(s, mem, sp)
    for i in range(31):
        if i == 18:
            continue
        reg = A.UC_ARM64_REG_X0 + i if i < 29 else (A.UC_ARM64_REG_X29 if i == 29 else A.UC_ARM64_REG_X30)
        g = uc.reg_read(reg)
        if g != wx[i]:
            d.append(f"x{i} got {g:#x} want {wx[i]:#x}")
    if uc.reg_read(A.UC_ARM64_REG_PC) != end:
        d.append(f"pc {uc.reg_read(A.UC_ARM64_REG_PC):#x} (did not resume at site+4)")
    want_sp = addr(exp["sp"], mem, sp) if "sp" in exp else sp
    if uc.reg_read(A.UC_ARM64_REG_SP) != want_sp:
        d.append(f"sp got {uc.reg_read(A.UC_ARM64_REG_SP):#x}")
    if before_stk is not None and "mem" not in exp and bytes(uc.mem_read(sp - 128, 256)) != before_stk:
        d.append("red zone / stack above SP modified")
    for i in range(32):
        g = uc.reg_read(A.UC_ARM64_REG_Q0 + i).to_bytes(16, "little")
        w = bytes.fromhex(exp["q"][str(i)]) if str(i) in exp.get("q", {}) else q[i]
        if g != w:
            d.append(f"q{i}")
    wnz = int(exp.get("nzcv", hex(nz)), 16); wfpsr = int(exp.get("fpsr", hex(fpsr)), 16)
    if uc.reg_read(A.UC_ARM64_REG_NZCV) & 0xf0000000 != wnz & 0xf0000000:
        d.append(f"nzcv got {uc.reg_read(A.UC_ARM64_REG_NZCV):#x} want {wnz:#x}")
    if uc.reg_read(A.UC_ARM64_REG_FPSR) != wfpsr:
        d.append(f"fpsr got {uc.reg_read(A.UC_ARM64_REG_FPSR):#x} want {wfpsr:#x}")
    gm = bytes(uc.mem_read(mem, 128))
    wm = bytearray(before_mem)
    if "mem" in exp:
        b = bytes.fromhex(exp["mem"]); wm[:len(b)] = b
    if gm != bytes(wm):
        d.append(f"mem got {gm[:64].hex()} want {bytes(wm[:64]).hex()}")
    return d


def main():
    n = bad = skipped = known = 0
    static = "--static" in sys.argv
    for line in open(sys.argv[1]):
        v = json.loads(line)
        if v["threads"] != 1:
            skipped += 1
            continue
        n += 1
        d = run(v, static)
        expected = not static and "; xcheck: " in v["source"]
        if bool(d) != expected:
            bad += 1
            print(v["id"], v["word"], d[:4] or "agrees, but its source says it does not")
        known += expected
    print(f"xcheck{' --static' if static else ''}: {n} single-thread vectors, {bad} wrong, {known} known disagreements, {skipped} threaded skipped", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
