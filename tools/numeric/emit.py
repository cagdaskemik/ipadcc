"""ARMv8.0 replacements for FJCVTZS, FRINT{32,64}Z, CRC32, dot product, SHA3 and SHA512.

describe(site) is a pure function of the site and returns one of
  {"action": "stub", "words", "fixups", "helpers", "rule"}  the site becomes `B stub`
  {"action": "trap", "rule"}                                the word stays, the SIGILL handler emulates it
  {"action": "block", "rule"}                               not ours or inconsistent, the word stays

  * Every register is live except the architectural outputs. Scratch registers are saved in a frame
    below the 128-byte Darwin red zone, SP is restored exactly, x18 is never scratch, and LR is saved
    before any BL.
  * Helpers are shared position-independent leaf routines ending in RET. A name holds a hash of the
    words, so equal helpers are stored once.
  * NZCV is preserved unless it is an output (FJCVTZS).
  * FPSR: FJCVTZS and FRINT{32,64}Z run FCVTZS on the same source, whose exception flags are the same
    by the Arm ARM (IOC for NaN, infinity and out of range, IXC for inexact, IDC for flushed denormals).
    FRINTZ can only raise a subset of them.
"""
import hashlib

from tools.a64 import Asm, SP
from tools.numeric.decode import decode

RED_ZONE = 128
VERSION = "v1"


def _hname(family, role, words):
    h = hashlib.sha256(b"".join(w.to_bytes(4, "little") for w in words)).hexdigest()[:12]
    return "%s.%s.%s" % (family, role, h)


def _word(site):
    w = site.get("word")
    return int(w, 16) if isinstance(w, str) else int(w)


def _stub(asm, helpers, rule):
    asm.finish()
    assert asm.words and asm.fixups and asm.fixups[-1] == [len(asm.words) - 1, "B", "resume"]
    return {"action": "stub", "words": list(asm.words), "fixups": [list(f) for f in asm.fixups],
            "helpers": {k: list(v) for k, v in helpers.items()}, "rule": rule}


def _restore_gprs(a, slots, skip, frame):
    """Reload saved X registers (slot offset map) except those in `skip`,
    pairing adjacent slots, then pop the frame."""
    regs = sorted((off, r) for r, off in slots.items() if r not in skip)
    i = 0
    while i < len(regs):
        off, r = regs[i]
        if i + 1 < len(regs) and regs[i + 1][0] == off + 8 and off % 8 == 0 and off // 8 < 64:
            a.ldp(r, regs[i + 1][1], SP, off)
            i += 2
        else:
            a.ldr(r, SP, off)
            i += 1
    a.add_imm(SP, SP, frame)


# ------------------------------------------------------------ FJCVTZS ----
FJ_FRAME = RED_ZONE + 16   # per-site frame: [sp] = caller x30, [sp+8] pad


def fjcvtzs_helper(d, n):
    """Leaf helper for one (Wd, Dn) pair, entered by BL from the per-site
    wrapper with SP = site SP - FJ_FRAME and the site's x30 saved at [SP].
    Raises FJCVTZS's FPSR effects via FCVTZS WZR, Dn; Wd = result
    (zero-extended; for d == 30 the saved-x30 slot receives it);
    NZCV = 0:Z:0:0. Preserves every other register (x0-x3 spilled below SP).
    """
    a = Asm()
    a.fcvtzs(31, n, 0, 1)         # FPSR effects == FJCVTZS (module doc)
    a.stp(0, 1, SP, -32, "pre")
    a.stp(2, 3, SP, 16)
    a.fmov_x_d(0, n)
    a.ubfx(1, 0, 52, 11)              # exp
    a.sub_imm(1, 1, 1075)             # e: value = m * 2^e for normals
    a.cmn_imm(1, 52)
    a.bcond("lt", ".small")           # exp < 1023: |v| < 1, zero or denormal
    a.cmp_imm(1, 972)
    a.bcond("eq", ".nan")             # exp == 2047: NaN / Inf
    a.logic_imm("and", 2, 0, 52, 0)
    a.logic_imm("orr", 2, 2, 1, 52)  # m = frac | 1 << 52
    a.tbz(1, 63, ".big")              # e >= 0: |v| >= 2^52, integral, out of range
    a.neg(1, 1)                       # s = -e in [1, 52]
    a.lsr(3, 2, 1)          # ip = m >> s
    a.lsl(1, 3, 1)          # ip << s
    a.cmp(1, 2)    # exact <=> (ip << s) == m
    a.cset(1, "eq")
    a.logic_imm("ands", 31, 0, 1, 63)
    a.cneg(3, 3, "ne")                # signed truncated value (|.| < 2^52)
    a.cmp_sxtw(3, 3)                  # fits int32 <=> sxtw(low32) == value
    a.csel(1, 1, 31, "eq", sf=0)      # Z = exact && in range
    a.mov(0, 3, sf=0)                 # low 32 bits, zero-extended
    a.b(".out")
    a.label(".big")
    a.lsl(3, 2, 1)          # low bits of m << e (e mod 64)
    a.cmp_imm(1, 32)
    a.csel(3, 3, 31, "lt")            # e >= 32: low 32 bits are zero
    a.logic_imm("ands", 31, 0, 1, 63)
    a.cneg(3, 3, "ne")
    a.mov(0, 3, sf=0)
    a.movz(1, 0, sf=0)                # Z = 0
    a.b(".out")
    a.label(".small")
    a.cmp_imm(0, 0)
    a.cset(1, "eq")                   # Z only for +0 (bits == 0)
    a.movz(0, 0, sf=0)
    a.b(".out")
    a.label(".nan")
    a.movz(0, 0, sf=0)
    a.movz(1, 0, sf=0)
    a.label(".out")
    a.lsl_imm(1, 1, 30, sf=0)
    a.msr_nzcv(1)
    if d == 30:
        a.str(0, SP, 32)     # caller reloads x30 from its slot
    elif d not in (0, 31):
        a.mov(d, 0, sf=0)
    if d in (2, 3):
        r = 5 - d
        a.ldr(r, SP, 8 * r)
    else:
        a.ldp(2, 3, SP, 16)
    if d in (0, 1):
        r = 1 - d
        a.ldr(r, SP, 8 * r)
        a.add_imm(SP, SP, 32)
    else:
        a.ldp(0, 1, SP, 32, "post")
    a.ret()
    return a.finish()


def emit_fjcvtzs(f):
    """4-word site wrapper; all work is in the shared per-(d, n) helper."""
    d, n = f["rd"], f["rn"]
    hw = fjcvtzs_helper(d, n)
    hname = _hname("fjcvtzs", "w%d_d%d" % (d, n), hw.words)
    a = Asm()
    a.str(30, SP, -FJ_FRAME, "pre")
    a.bl(hname)
    a.ldr(30, SP, FJ_FRAME, "post")
    a.b("resume")
    return _stub(a, {hname: hw.words}, "fjcvtzs.stub." + VERSION)


# ----------------------------------------------------------- FRINT*Z -----
def emit_frint(f):
    if f["vector"] or f["x"]:
        return {"action": "trap", "rule": "frint.trap.%s (no static form yet)" % VERSION}
    d, n, dbl, isz = f["rd"], f["rn"], f["width"] == 64, f["intsize"]
    a = Asm()
    a.fcvtzs(31, n, isz == 64, dbl)   # FPSR effects == FRINT{32,64}Z
    a.frintz(d, n, dbl)                   # value when in range (keeps -0)
    frame = RED_ZONE + 16
    a.stp(0, 1, SP, -frame, "pre")
    if dbl:
        a.fmov_x_d(0, d)
        a.ubfx(1, 0, 52, 11)
        a.sub_imm(1, 1, 1023 + isz - 1)   # exp - (bias + intsize - 1)
        bits_min = (1 << 63) | ((1023 + isz - 1) << 52)
    else:
        a.fmov_w_s(0, d)
        a.ubfx(1, 0, 23, 8, sf=0)
        a.sub_imm(1, 1, 127 + isz - 1, sf=0)
        bits_min = (1 << 31) | ((127 + isz - 1) << 23)
    a.tbnz(1, 63 if dbl else 31, ".ok")   # |v| < 2^(isz-1): in range
    if dbl:
        a.movz(1, bits_min >> 48, 3)
    else:
        a.movz(1, bits_min >> 16, 1, sf=0)
    a.logic("eor", 0, 0, 1, sf=1 if dbl else 0)
    a.cbz(0, ".ok", sf=1 if dbl else 0)            # exactly -2^(isz-1)
    if dbl:
        a.fmov_d_x(d, 1)
    else:
        a.fmov_s_w(d, 1)
    a.label(".ok")
    a.ldp(0, 1, SP, frame, "post")
    a.b("resume")
    return _stub(a, {}, "frint.z.stub." + VERSION)


# ---------------------------------------------------------------- CRC ----
def crc_helper(nbits, castagnoli):
    """w0 = crc, x1 = value (low nbits) -> w0. Bitwise reflected CRC, no
    flag-setting instructions. Clobbers x1; preserves everything else."""
    poly = 0x82F63B78 if castagnoli else 0xEDB88320
    a = Asm()
    a.stp(2, 3, SP, -32, "pre")
    a.str(4, SP, 16)
    a.movz(2, poly & 0xFFFF, sf=0)
    a.movk(2, poly >> 16, 1, sf=0)
    a.movz(3, nbits, sf=0)
    a.label(".loop")
    a.logic("eor", 4, 0, 1, sf=0)
    a.lsr_imm(0, 0, 1, sf=0)
    a.lsr_imm(1, 1, 1)
    a.sbfx(4, 4, 0, 1, sf=0)   # w4 = -(bit0)
    a.logic("and", 4, 4, 2, sf=0)
    a.logic("eor", 0, 0, 4, sf=0)
    a.sub_imm(3, 3, 1, sf=0)
    a.cbnz(3, ".loop", sf=0)
    a.ldr(4, SP, 16)
    a.ldp(2, 3, SP, 32, "post")
    a.ret()
    return a.finish()


def emit_crc(f):
    d, n, m, width, c = f["rd"], f["rn"], f["rm"], f["width"], f["c"]
    hw = crc_helper(width, c)
    hname = _hname("crc", "crc32%s%d" % ("c" if c else "", width), hw.words)
    a = Asm()
    frame = RED_ZONE + 32
    slots = {0: 0, 1: 8, 30: 16}
    a.stp(0, 1, SP, -frame, "pre")
    a.str(30, SP, 16)
    # x1 <- Xm, then x0 <- Wn; sources in x0/x1 come from their save slots.
    for dst, src in ((1, m), (0, n)):
        if src == 31:
            a.movz(dst, 0)
        elif src in slots and src in (0, 1):
            a.ldr(dst, SP, slots[src])
        elif src != dst:
            a.mov(dst, src)
    a.bl(hname)
    if d not in (0, 31):
        a.mov(d, 0, sf=0)
    skip = {d} if d != 31 else set()
    _restore_gprs(a, slots, skip, frame)
    a.b("resume")
    return _stub(a, {hname: hw.words}, "crc.stub." + VERSION)


# ---------------------------------------------------------------- DOT ----
def _scratch_q(avoid, k):
    out = [r for r in range(32) if r not in avoid][:k]
    assert len(out) == k
    return out


def emit_dot(f):
    d, n, m, q, u = f["rd"], f["rn"], f["rm"], f["q"], f["u"]
    idx = f["indexed"]
    signed = not u
    A, B, C = _scratch_q({d, n, m}, 3)
    a = Asm()
    frame = RED_ZONE + (64 if idx else 32)
    a.stp(A, B, SP, -frame, "pre", q=True)
    src_m = m
    if idx:
        a.str(C, SP, 32, q=True)
        a.vdup_4s(C, m, f["index"])
        src_m = C
    a.vmull(signed, 0, A, n, src_m)
    if q:
        a.vmull(signed, 1, B, n, src_m)
    a.vaddlp_4s(signed, A, A)
    if q:
        a.vaddlp_4s(signed, B, B)
        a.vaddp_4s(A, A, B)
    else:
        a.vaddp_4s(A, A, A)
    a.vadd_s(d, d, A, q)
    if idx:
        a.ldr(C, SP, 32, q=True)
    a.ldp(A, B, SP, frame, "post", q=True)
    a.b("resume")
    return _stub(a, {}, "dot.stub." + VERSION)


# --------------------------------------------------------------- SHA3 ----
def emit_sha3(f, form):
    d, n, m = f["rd"], f["rn"], f["rm"]
    a = Asm()
    if form == "eor3":
        ra = f["ra"]
        ops = [n, m, ra]
        # pairs cancel: N ^ M ^ A
        live = []
        for r in ops:
            if r in live:
                live.remove(r)
            else:
                live.append(r)
        if len(live) == 1:
            a.vlogic("orr", d, live[0], live[0])
        elif len(live) == 3:
            # order so that the last source is not the destination
            p = sorted(live, key=lambda r: r == d, reverse=True)  # d (if present) first
            a.vlogic("eor", d, p[0], p[1])
            a.vlogic("eor", d, d, p[2])
        else:  # 1 survivor impossible to be 2; 0 cannot happen with 3 operands
            raise AssertionError(live)
        a.b("resume")
        return _stub(a, {}, "sha3.eor3.stub." + VERSION)
    if form == "bcax":   # D = N ^ (M & ~A)
        ra = f["ra"]
        if d != n:
            a.vlogic("bic", d, m, ra)
            a.vlogic("eor", d, d, n)
            a.b("resume")
        else:
            (T,) = _scratch_q({d, n, m, ra}, 1)
            frame = RED_ZONE + 16
            a.str(T, SP, -frame, "pre", q=True)
            a.vlogic("bic", T, m, ra)
            a.vlogic("eor", d, n, T)
            a.ldr(T, SP, frame, "post", q=True)
            a.b("resume")
        return _stub(a, {}, "sha3.bcax.stub." + VERSION)
    (T,) = _scratch_q({d, n, m}, 1)
    frame = RED_ZONE + 16
    a.str(T, SP, -frame, "pre", q=True)
    if form == "rax1":   # D = N ^ rol(M, 1)
        a.shl_2d(T, m, 1)
        a.sri_2d(T, m, 63)
        a.vlogic("eor", d, n, T)
    else:                # xar: D = ror(N ^ M, imm)
        imm = f["imm"]
        a.vlogic("eor", T, n, m)
        if imm == 0:
            a.vlogic("orr", d, T, T)
        else:
            a.shl_2d(d, T, 64 - imm)
            a.sri_2d(d, T, imm)
    a.ldr(T, SP, frame, "post", q=True)
    a.b("resume")
    return _stub(a, {}, "sha3.%s.stub.%s" % (form, VERSION))


# ------------------------------------------------------------- SHA512 ----
def _sigma(a, t, x, r1, r2, r3, shr=False):
    """t = ror(x,r1) ^ ror(x,r2) ^ (ror|lsr)(x,r3)."""
    a.ror_imm(t, x, r1)
    a.logic("eor", t, t, x, shift="ror", amount=r2)
    a.logic("eor", t, t, x, shift="lsr" if shr else "ror", amount=r3)


def sha512_helper(op):
    """x0=D0 x1=D1 x2=N0 x3=N1 x4=M0 x5=M1 -> x0=lo, x1=hi. Uses x6-x9
    (spilled). Preserves x2-x5 and everything else; no flags."""
    a = Asm()
    a.stp(6, 7, SP, -32, "pre")
    a.stp(8, 9, SP, 16)
    if op == "sha512h":
        # h = D1 + S1(M1) + Ch(M1, N0, N1)
        _sigma(a, 6, 5, 14, 18, 41)
        a.logic("and", 7, 5, 2)
        a.logic("bic", 8, 3, 5)
        a.logic("eor", 7, 7, 8)
        a.add(1, 1, 6)
        a.add(1, 1, 7)          # x1 = h
        # l = D0 + S1(M0 + h) + Ch(M0 + h, M1, N0)
        a.add(9, 4, 1)          # x9 = M0 + h
        _sigma(a, 6, 9, 14, 18, 41)
        a.logic("and", 7, 9, 5)
        a.logic("bic", 8, 2, 9)
        a.logic("eor", 7, 7, 8)
        a.add(0, 0, 6)
        a.add(0, 0, 7)
    elif op == "sha512h2":
        # h = D1 + S0(M0) + Maj(M0, M1, N0)
        _sigma(a, 6, 4, 28, 34, 39)
        a.logic("eor", 7, 4, 5)
        a.logic("and", 7, 7, 2)
        a.logic("and", 8, 4, 5)
        a.logic("eor", 7, 7, 8)
        a.add(1, 1, 6)
        a.add(1, 1, 7)
        # l = D0 + S0(h) + Maj(h, M0, M1)
        _sigma(a, 6, 1, 28, 34, 39)
        a.logic("eor", 7, 1, 4)
        a.logic("and", 7, 7, 5)
        a.logic("and", 8, 1, 4)
        a.logic("eor", 7, 7, 8)
        a.add(0, 0, 6)
        a.add(0, 0, 7)
    elif op == "sha512su0":
        # lo = D0 + s0(D1); hi = D1 + s0(N0)
        _sigma(a, 6, 1, 1, 8, 7, shr=True)
        _sigma(a, 7, 2, 1, 8, 7, shr=True)
        a.add(0, 0, 6)
        a.add(1, 1, 7)
    else:  # sha512su1: lo = D0 + s1(N0) + M0; hi = D1 + s1(N1) + M1
        _sigma(a, 6, 2, 19, 61, 6, shr=True)
        _sigma(a, 7, 3, 19, 61, 6, shr=True)
        a.add(0, 0, 6)
        a.add(0, 0, 4)
        a.add(1, 1, 7)
        a.add(1, 1, 5)
    a.ldp(8, 9, SP, 16)
    a.ldp(6, 7, SP, 32, "post")
    a.ret()
    return a.finish()


def emit_sha512(f, form):
    d, n = f["rd"], f["rn"]
    m = f.get("rm", 0)
    hw = sha512_helper(form)
    hname = _hname("sha512", form, hw.words)
    a = Asm()
    frame = RED_ZONE + 64
    a.sub_imm(SP, SP, frame)
    a.stp(0, 1, SP, 0)
    a.stp(2, 3, SP, 16)
    a.stp(4, 5, SP, 32)
    a.str(30, SP, 48)
    a.fmov_x_d(0, d)
    a.umov_x_d1(1, d)
    a.fmov_x_d(2, n)
    a.umov_x_d1(3, n)
    if form != "sha512su0":
        a.fmov_x_d(4, m)
        a.umov_x_d1(5, m)
    a.bl(hname)
    a.fmov_d_x(d, 0)
    a.ins_d1_x(d, 1)
    a.ldp(0, 1, SP, 0)
    a.ldp(2, 3, SP, 16)
    a.ldp(4, 5, SP, 32)
    a.ldr(30, SP, 48)
    a.add_imm(SP, SP, frame)
    a.b("resume")
    return _stub(a, {hname: hw.words}, "sha512.%s.stub.%s" % (form, VERSION))


# -------------------------------------------------------------- entry ----
FAMILIES = ("fjcvtzs", "frint", "fp16", "crc", "dot", "sha3", "sha512")


def describe(site):
    kind = site.get("kind", "code")
    if kind != "code":
        return {"action": "block", "rule": "numeric.kind-%s" % kind}
    w = _word(site)
    dec = decode(w)
    if dec is None:
        return {"action": "block", "rule": "numeric.undecoded"}
    fam = site.get("family")
    if fam not in (None, "", dec["family"]):
        return {"action": "block", "rule": "numeric.family-mismatch(%s!=%s)" % (fam, dec["family"])}
    f, form = dec["fields"], dec["form"]
    if dec["family"] == "fjcvtzs":
        return emit_fjcvtzs(f)
    if dec["family"] == "frint":
        return emit_frint(f)
    if dec["family"] == "crc":
        return emit_crc(f)
    if dec["family"] == "dot":
        return emit_dot(f)
    if dec["family"] == "sha3":
        return emit_sha3(f, form)
    if dec["family"] == "sha512":
        return emit_sha512(f, form)
    # fp16: no static form yet; the trap handler emulates every decoded form.
    return {"action": "trap", "rule": "fp16.trap.%s (%s)" % (VERSION, form)}
