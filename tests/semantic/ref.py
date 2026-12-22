#!/usr/bin/env python3
"""Independent reference model and vector generator for the semantic harness.

Semantics are written from the Arm ARM pseudocode (DDI 0487: LD<op>/ST<op>, SWP, CAS, LDAPR, LDAPUR/STLUR, XPACI,
FJCVTZS = FPToFixedJS; the other numeric families come from the model in tests/numeric/ref.py) and NOT from the emitters or handlers. Encodings come from the encoding tables here and
are cross-checked by tools.census.decode (which is independent of this file's encoder) at generation time.

usage: python3 -m tests.semantic.ref <out vectors.jsonl> [--selftest]
       python3 -m tests.semantic.ref --cases > tests/semantic/cases.txt
Row schema: docs/FORMATS.md "Semantic cases". Registers omitted from `initial` are harness canaries; omitted from
`expected` means unchanged. Memory blob `mem` is 64 bytes at the private address `mem`.
"""
import json, math, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from tests.numeric import cases as forms, ref as numeric  # noqa: E402
from tests.numeric.ctxio import new_state  # noqa: E402
from tools.census.decode import decode  # noqa: E402

MASK = {8: 0xff, 16: 0xffff, 32: 0xffffffff, 64: 0xffffffffffffffff}
SZ = {8: 0, 16: 1, 32: 2, 64: 3}
SRC_LSE = "Arm ARM DDI0487 LD<op>/SWP/CAS pseudocode, tests/semantic/ref.py"
SRC_RCPC = "Arm ARM DDI0487 LDAPR/LDAPUR/STLUR pseudocode, tests/semantic/ref.py"
SRC_FJ = "Arm ARM DDI0487 FPToFixedJS pseudocode, tests/semantic/ref.py (exact rationals)"
SRC_NUM = "Arm ARM DDI0487 pseudocode, tests/numeric/ref.py (exact rationals)"
SRC_PAC = "Arm ARM DDI0487 XPACI Strip(); canonical unsigned user pointer is unchanged"


def hx64(v):
    return f"0x{v & MASK[64]:016x}"


def hx32(v):
    return f"0x{v & MASK[32]:08x}"


def sx(v, w):
    v &= MASK[w]
    return v - (1 << w) if v >> (w - 1) else v


# ---------------------------------------------------------------------------------------------------------- encoders
def enc_ldop(op, w, order, rs, rt, rn):
    A, R = {"none": (0, 0), "a": (1, 0), "l": (0, 1), "al": (1, 1)}[order]
    if op == "swp":
        o3, opc = 1, 0
    else:
        o3, opc = 0, ["add", "clr", "eor", "set", "smax", "smin", "umax", "umin"].index(op)
    return (SZ[w] << 30) | 0x38200000 | (A << 23) | (R << 22) | (rs << 16) | (o3 << 15) | (opc << 12) | (rn << 5) | rt


def enc_cas(w, order, rs, rt, rn):
    L, o0 = {"none": (0, 0), "a": (1, 0), "l": (0, 1), "al": (1, 1)}[order]
    return (SZ[w] << 30) | 0x08a07c00 | (L << 22) | (rs << 16) | (o0 << 15) | (rn << 5) | rt


def enc_ldapr(w, rt, rn):
    return (SZ[w] << 30) | 0x38bfc000 | (rn << 5) | rt


def enc_rcpc2(size_bits, opc, imm, rt, rn):
    return (SZ[size_bits] << 30) | 0x19000000 | (opc << 22) | ((imm & 0x1ff) << 12) | (rn << 5) | rt


def enc_xpaci(rd):
    return 0xdac143e0 | rd


def enc_fjcvtzs(rd, rn):
    return 0x1e7e0000 | (rn << 5) | rd


# ---------------------------------------------------------------------------------------------------------- models
def ldop(op, w, old, opnd):
    m = MASK[w]
    old &= m; opnd &= m
    if op == "add":
        return (old + opnd) & m
    if op == "clr":
        return old & ~opnd & m
    if op == "eor":
        return old ^ opnd
    if op == "set":
        return old | opnd
    if op == "smax":
        return old if sx(old, w) >= sx(opnd, w) else opnd
    if op == "smin":
        return old if sx(old, w) <= sx(opnd, w) else opnd
    if op == "umax":
        return max(old, opnd)
    if op == "umin":
        return min(old, opnd)
    if op == "swp":
        return opnd
    raise ValueError(op)


def fjcvtzs(bits64, fpcr):
    """FPToFixedJS(op, fpcr, Is64=FALSE) → (result32, Z, fpsr_flags). Exact rational arithmetic."""
    from fractions import Fraction
    sign = bits64 >> 63
    exp = (bits64 >> 52) & 0x7ff
    frac = bits64 & ((1 << 52) - 1)
    FZ = (fpcr >> 24) & 1
    flags = 0
    IOC, IXC, IDC = 1, 1 << 4, 1 << 7
    Z = 1
    if exp == 0x7ff:
        # NaN: InvalidOp, value 0. Infinity: value huge → overflow path → InvalidOp, result forced 0.
        flags |= IOC
        return 0, 0, flags
    if exp == 0:
        if frac == 0 or FZ:
            if frac and FZ:
                flags |= IDC  # FPUnpack flushes input denormal and raises InputDenorm
            value = Fraction(0)
        else:
            value = Fraction(frac, 1 << 1074)
    else:
        value = Fraction((1 << 52) | frac, 1) * (Fraction(2) ** (exp - 1075))
    if sign:
        value = -value
    int_result = math.floor(value)
    error = value - int_result
    if error != 0 and int_result < 0:
        int_result += 1
    result = int_result & MASK[32]
    if int_result < -(1 << 31) or int_result > (1 << 31) - 1:
        flags |= IOC; Z = 0
    elif error != 0:
        flags |= IXC; Z = 0
    elif sign and value == 0:
        Z = 0
    elif not sign and value == 0 and frac != 0:
        Z = 0
    return result, Z, flags


# ---------------------------------------------------------------------------------------------------------- helpers
def memblob(pairs):
    b = bytearray(64)
    for off, w, v in pairs:
        b[off:off + w // 8] = (v & MASK[w]).to_bytes(w // 8, "little")
    return b.hex()


def row(id_, family, word, source, initial, expected, repeat=1, threads=1, **extra):
    d = decode(word)
    if d is None or d["family"] != family:
        raise SystemExit(f"{id_}: encoder/decoder disagree for {word:#010x}: {d}")
    r = dict(v=1, id=id_, family=family, word=hx32(word), source=source, initial=initial, expected=expected,
             repeat=repeat, threads=threads)
    r.update(extra)
    return r


VALS = {8: [0, 1, 0x7f, 0x80, 0xff], 16: [0, 1, 0x7fff, 0x8000, 0xffff],
        32: [0, 1, 0x7fffffff, 0x80000000, 0xffffffff], 64: [0, 1, (1 << 63) - 1, 1 << 63, MASK[64]]}
GARBAGE = 0x5a5a5a5a00000000  # upper-bit garbage on narrow operands: must be ignored


def gen_lse():
    out = []
    ops = ["add", "clr", "eor", "set", "smax", "smin", "umax", "umin", "swp"]
    orders = ["none", "a", "l", "al"]
    n = 0
    for w in (8, 16, 32, 64):
        vals = VALS[w]
        for op in ops:
            for k, (old, opnd) in enumerate([(vals[1], vals[2]), (vals[3], vals[1]), (vals[4], vals[3]),
                                             (vals[2], vals[4])]):
                order = orders[(k + n) % 4]
                n += 1
                rs, rt, rn = 3, 4, 5
                off = 8
                word = enc_ldop(op, w, order, rs, rt, rn)
                opreg = (opnd | (GARBAGE if w < 64 else 0)) & MASK[64]
                new = ldop(op, w, old, opnd)
                ini = {"x": {"3": hx64(opreg), "5": f"mem+{off}"}, "mem": memblob([(off, w, old)]),
                       "nzcv": "0xf0000000" if k & 1 else "0x00000000"}
                exp = {"x": {"4": hx64(old & MASK[w])}, "mem": memblob([(off, w, new)])}
                out.append(row(f"lse.{op}.{w}.{order}.{k}", "lse", word, SRC_LSE, ini, exp))
    # ST<op> alias (rt = zr), zr operand, aliasing rs==rt, rt==rn, SP base, offset-zero base at mem+0
    w = 64
    word = enc_ldop("add", 64, "l", 3, 31, 5)
    out.append(row("lse.stadd.alias", "lse", word, SRC_LSE,
                   {"x": {"3": hx64(5), "5": "mem+0"}, "mem": memblob([(0, 64, 10)])},
                   {"mem": memblob([(0, 64, 15)])}))
    word = enc_ldop("set", 32, "al", 31, 4, 5)
    out.append(row("lse.ldset.zr-operand", "lse", word, SRC_LSE,
                   {"x": {"5": "mem+16"}, "mem": memblob([(16, 32, 0x1234)])},
                   {"x": {"4": hx64(0x1234)}, "mem": memblob([(16, 32, 0x1234)])}))
    word = enc_ldop("add", 32, "al", 6, 6, 5)
    out.append(row("lse.ldadd.rs-eq-rt", "lse", word, SRC_LSE,
                   {"x": {"6": hx64(GARBAGE | 7), "5": "mem+4"}, "mem": memblob([(4, 32, 0xfffffffe)])},
                   {"x": {"6": hx64(0xfffffffe)}, "mem": memblob([(4, 32, 5)])}))
    word = enc_ldop("eor", 64, "none", 3, 5, 5)
    out.append(row("lse.ldeor.rt-eq-rn", "lse", word, SRC_LSE,
                   {"x": {"3": hx64(0xff00), "5": "mem+24"}, "mem": memblob([(24, 64, 0x0ff0)])},
                   {"x": {"5": hx64(0x0ff0)}, "mem": memblob([(24, 64, 0xf0f0)])}))
    word = enc_ldop("swp", 64, "al", 3, 4, 31)
    out.append(row("lse.swp.sp-base", "lse", word, SRC_LSE,
                   {"x": {"3": hx64(0x1111222233334444)}, "sp": "mem+32",
                    "mem": memblob([(32, 64, 0xaaaabbbbccccdddd)])},
                   {"x": {"4": hx64(0xaaaabbbbccccdddd)}, "mem": memblob([(32, 64, 0x1111222233334444)])}))
    # CAS: match / mismatch for each width, garbage upper bits on compare value, zr new value, flags preserved
    for w in (8, 16, 32, 64):
        for match in (True, False):
            for order in (("al", "none") if match else ("a", "l")):
                old = VALS[w][3]
                cmpv = old if match else VALS[w][1]
                newv = VALS[w][2]
                word = enc_cas(w, order, 3, 4, 5)
                ini = {"x": {"3": hx64(cmpv | (GARBAGE if w < 64 else 0)), "4": hx64(newv | (GARBAGE if w < 64 else 0)),
                             "5": "mem+8"}, "mem": memblob([(8, w, old)]), "nzcv": "0x60000000"}
                exp = {"x": {"3": hx64(old)}, "mem": memblob([(8, w, newv if match else old)])}
                out.append(row(f"lse.cas.{w}.{order}.{'match' if match else 'miss'}", "lse", word, SRC_LSE, ini, exp))
    word = enc_cas(32, "l", 3, 31, 5)
    out.append(row("lse.casl.zr-new", "lse", word, SRC_LSE,
                   {"x": {"3": hx64(9), "5": "mem+0"}, "mem": memblob([(0, 32, 9)])},
                   {"x": {"3": hx64(9)}, "mem": memblob([(0, 32, 0)])}))
    # contention: 4 threads x 2000 LDADDAL #1 on one counter; outputs vary per thread, memory is exact
    word = enc_ldop("add", 64, "al", 3, 4, 5)
    out.append(row("lse.ldaddal.contended", "lse", word, SRC_LSE,
                   {"x": {"3": hx64(1), "5": "mem+0"}}, {"mem": memblob([(0, 64, 4 * 2000)])},
                   repeat=2000, threads=4, protocol={"kind": "counter", "outputs": [4]}))
    word = enc_cas(64, "al", 3, 4, 5)
    out.append(row("lse.casal.contended-noop", "lse", word, SRC_LSE,
                   {"x": {"3": hx64(7), "4": hx64(7), "5": "mem+0"}, "mem": memblob([(0, 64, 7)])},
                   {"mem": memblob([(0, 64, 7)])},
                   repeat=2000, threads=4, protocol={"kind": "counter", "outputs": [3]}))
    return out


def gen_rcpc():
    out = []
    for w in (8, 16, 32, 64):
        v = 0x8877665544332211 & MASK[w] | (1 << (w - 1))
        out.append(row(f"rcpc.ldapr.{w}", "rcpc", enc_ldapr(w, 7, 8), SRC_RCPC,
                       {"x": {"8": "mem+16"}, "mem": memblob([(16, w, v)])}, {"x": {"7": hx64(v)}}))
    out.append(row("rcpc.ldapr.rt-eq-rn", "rcpc", enc_ldapr(64, 8, 8), SRC_RCPC,
                   {"x": {"8": "mem+8"}, "mem": memblob([(8, 64, 0x123456789abcdef0)])},
                   {"x": {"8": hx64(0x123456789abcdef0)}}))
    out.append(row("rcpc.ldapr.sp-base", "rcpc", enc_ldapr(32, 2, 31), SRC_RCPC,
                   {"sp": "mem+16", "mem": memblob([(16, 32, 0xdeadbeef)])}, {"x": {"2": hx64(0xdeadbeef)}}))
    out.append(row("rcpc.ldapr.zr-dest", "rcpc", enc_ldapr(64, 31, 8), SRC_RCPC,
                   {"x": {"8": "mem+0"}, "mem": memblob([(0, 64, 0x55)])}, {}))
    # RCpc2: base mem+32, imm in [-32, +24]
    cases = [("ldapurb", 8, 1, -32, False, 32), ("ldapurh", 16, 1, 6, False, 32), ("ldapur", 32, 1, -4, False, 32),
             ("ldapur", 64, 1, 8, False, 64), ("ldapursb.w", 8, 3, 1, True, 32), ("ldapursb.x", 8, 2, -1, True, 64),
             ("ldapursh.w", 16, 3, -2, True, 32), ("ldapursh.x", 16, 2, 2, True, 64),
             ("ldapursw", 32, 2, 4, True, 64)]
    for name, w, opc, imm, signed, dw in cases:
        off = 32 + imm
        v = (0x80 << (w - 8)) | 0x5a  # negative at width
        res = (sx(v, w) & MASK[dw]) if signed else v
        out.append(row(f"rcpc2.{name}.{imm}", "rcpc2", enc_rcpc2(w, opc, imm, 9, 10), SRC_RCPC,
                       {"x": {"10": "mem+32"}, "mem": memblob([(off, w, v)])}, {"x": {"9": hx64(res)}}))
    for w, imm in ((8, -1), (16, 2), (32, -8), (64, 16)):
        off = 32 + imm
        val = 0x0123456789abcdef
        out.append(row(f"rcpc2.stlur.{w}.{imm}", "rcpc2", enc_rcpc2(w, 0, imm, 11, 12), SRC_RCPC,
                       {"x": {"11": hx64(val), "12": "mem+32"}}, {"mem": memblob([(off, w, val)])}))
    out.append(row("rcpc2.stlur.zr", "rcpc2", enc_rcpc2(64, 0, 0, 31, 12), SRC_RCPC,
                   {"x": {"12": "mem+8"}, "mem": memblob([(8, 64, MASK[64])])}, {"mem": memblob([(8, 64, 0)])}))
    out.append(row("rcpc2.ldapur.sp-base", "rcpc2", enc_rcpc2(64, 1, 8, 1, 31), SRC_RCPC,
                   {"sp": "mem+16", "mem": memblob([(24, 64, 0xfeedface)])}, {"x": {"1": hx64(0xfeedface)}}))
    return out


def gen_pac():
    out = []
    for rd, v in ((30, 0x0000000104b54818), (0, 0x00000001000047a4), (17, 0x000000016fdff000), (16, 0)):
        out.append(row(f"pac.xpaci.x{rd}", "pac", enc_xpaci(rd), SRC_PAC, {"x": {str(rd): hx64(v)}}, {}))
    return out


def f64(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def gen_fjcvtzs():
    out = []
    specials = {
        "pzero": 0, "nzero": 1 << 63, "one": f64(1.0), "mone": f64(-1.0), "half": f64(0.5), "mhalf": f64(-0.5),
        "1p5": f64(1.5), "m1p5": f64(-1.5), "int32max": f64(2147483647.0), "int32min": f64(-2147483648.0),
        "2p31": f64(2147483648.0), "m2p31m1": f64(-2147483649.0), "2p32": f64(4294967296.0),
        "2p32p5": f64(4294967301.0), "big": f64(1e300), "mbig": f64(-1e300), "2p52p1": f64(2.0 ** 52 + 1),
        "2p63": f64(2.0 ** 63), "2p84p3": f64(2.0 ** 84 + 2.0 ** 33 * 3), "m2p31p0.5": f64(-2147483648.5),
        "pinf": 0x7ff0000000000000, "ninf": 0xfff0000000000000, "qnan": 0x7ff8000000000000,
        "snan": 0x7ff0000000000001, "nnanpayload": 0xfff800000000beef, "minsub": 1, "nminsub": (1 << 63) | 1,
        "maxsub": (1 << 52) - 1, "minnorm": 1 << 52, "almost1": f64(0.9999999999999999), "m4p7": f64(-4.7),
        "65536.25": f64(65536.25), "m0x80000000.0": f64(-2147483648.0 - 0.0), "3e9": f64(3e9),
        "m3e9": f64(-3e9), "uint32max": f64(4294967295.0),
    }
    for i, (name, bits) in enumerate(sorted(specials.items())):
        for fz in (0, 1):
            if fz and not ((bits >> 52) & 0x7ff == 0 or name in ("one", "half")):
                continue
            fpcr = fz << 24
            res, Z, fl = fjcvtzs(bits, fpcr)
            rd, rn = (i % 30) if (i % 30) != 18 else 19, (i * 7 + 3) % 32
            if rd == 18:
                rd = 20
            nzcv_in = 0xf0000000 if i & 1 else 0x00000000
            fpsr_in = 0x00000000 if i & 2 else 0x00000010  # pre-set IXC must stay sticky
            q = {str(rn): bits.to_bytes(8, "little").hex() + "a5" * 8}
            ini = {"q": q, "nzcv": hx32(nzcv_in), "fpsr": hx32(fpsr_in)}
            if fpcr:
                ini["fpcr"] = hx32(fpcr)
            exp = {"x": {str(rd): hx64(res)}, "nzcv": hx32(Z << 30), "fpsr": hx32(fpsr_in | fl)}
            out.append(row(f"fjcvtzs.{name}.fz{fz}", "fjcvtzs", enc_fjcvtzs(rd, rn), SRC_FJ, ini, exp))
    # rd == rn style: W0 from D0
    res, Z, fl = fjcvtzs(f64(-7.0), 0)
    out.append(row("fjcvtzs.w0-d0", "fjcvtzs", enc_fjcvtzs(0, 0), SRC_FJ,
                   {"q": {"0": f64(-7.0).to_bytes(8, "little").hex() + "00" * 8}},
                   {"x": {"0": hx64(res)}, "nzcv": hx32(Z << 30), "fpsr": hx32(fl)}))
    return out


FZ, DN, RP, RM_, RZ = 1 << 24, 1 << 25, 1 << 22, 2 << 22, 3 << 22
FP_MODES = (0, FZ | DN, RP, RM_ | FZ, RZ)

# Element 0 decides a scalar case. All: subnormal, signalling and quiet NaN, infinity, -0, halfway, largest, plain.
HALVES = (0x3e00, 0xfd55, 0x8001, 0xfc00, 0x7e01, 0x8000, 0x7bff, 0xc500)
SINGLES = (0x4f000000, 0xc0200000, 0x80000001, 0x7fa00001, 0xff800000, 0x5effffff, 0x3effffff, 0xcf000000)
DOUBLES = (0x41e0000000000000, 0xc004000000000000, 0x8000000000000001, 0x7ff4000000000001,
           0xfff0000000000000, 0x43dfffffffffffff, 0x3fdfffffffffffff, 0xc1e0000000200000)
INTS = (0, 65519, 0xffffffff80000001, 0x7fffffffffffffff)
BYTES = ("80" * 16, "7f" * 8 + "ff" * 8)  # largest products of either sign for SDOT and UDOT


def vec(values, bits, start):
    n = 128 // bits
    return sum(values[(start + i) % len(values)] << (bits * i) for i in range(n))


def numeric_row(name, base, k, fp=0, ints=False, nzcv=None):
    """One case: `base` with registers filled in, inputs chosen by k, expected state from the numeric model.

    k odd uses destination = first source and register 31 as second source (zr or v31)."""
    rd, rn, rm, ra = (3, 4, 5, 6) if k % 2 == 0 else (20, 20, 31, 7)
    if name.startswith("fp16."):
        word = forms.fp16_place(name[5:], base, rd, rn, rm)
    elif base & 0xffc00000 == 0xce000000:  # EOR3, BCAX
        word = base | rm << 16 | ra << 10 | rn << 5 | rd
    elif fp or base & 0xfffffc00 == 0xcec08000:  # FRINT, SHA512SU0
        word = base | rn << 5 | rd
    else:
        word = base | rm << 16 | rn << 5 | rd
    d = decode(word)
    st = new_state(base + k)
    regs = {("x" if kind in "wx" else "q", num) for kind, num in d["regs"] if (kind, num) not in (("w", 31), ("x", 31))}
    if fp:
        values = {16: HALVES, 32: SINGLES, 64: DOUBLES}[fp]
        for i, reg in enumerate((rn, rm)):
            st["q"][reg] = vec(values, fp, k + 3 * i)
        st["fpcr"] = FP_MODES[k % len(FP_MODES)]
    elif d["family"] == "dot" and k:
        st["q"][rn], st["q"][rm] = (int(b, 16) for b in BYTES)
    if ints:
        st["x"][rn] = INTS[k]
    st["nzcv"] = (0xf0000000 if k % 2 else 0) if nzcv is None else nzcv
    st["fpsr"] = 0x10 if k % 2 else 0  # sticky flags must survive
    rc, new = numeric.step(word, st)
    moved = {(f, i) for f in "xq" for i, v in enumerate(st[f]) if new[f][i] != v}
    if rc != 1 or not moved <= regs:
        raise SystemExit(f"{name}: the model does not cover {word:#010x} (rc {rc}, {moved} outside {regs})")

    def show(f, v):
        return hx64(v) if f == "x" else v.to_bytes(16, "little").hex()

    ini, exp = {}, {}
    for f, i in sorted(regs):
        ini.setdefault(f, {})[str(i)] = show(f, st[f][i])
    for f, i in sorted(moved):
        exp.setdefault(f, {})[str(i)] = show(f, new[f][i])
    for f in ("nzcv", "fpcr", "fpsr"):
        ini[f] = hx32(st[f])
        if new[f] != st[f]:
            exp[f] = hx32(new[f])
    return row(f"{d['family']}.{d['mnemonic']}.{base:08x}.{k}", d["family"], word, SRC_NUM, ini, exp)


def gen_numeric():
    """Only forms the scanner knows, which are the ones Claude Code uses; tests/numeric covers the rest."""
    out = []
    for form, base in forms.fp16_words():
        if decode(forms.fp16_place(form, base, 3, 4, 5)) is None:
            continue
        name = "fp16." + form
        if form in ("fmov_imm", "vimm"):
            out.append(numeric_row(name, base, 0))
        elif form == "fcsel":
            out += [numeric_row(name, base, k, 16, nzcv=f) for k, f in enumerate((0, 0x40000000, 0x90000000, 0xb0000000))]
        elif form in ("scvtf_g", "ucvtf_g", "fmov_fromG"):
            out += [numeric_row(name, base, k, 16, ints=True) for k in range(4)]
        else:
            out += [numeric_row(name, base, k, 16) for k in range(5)]
    for kind, sub, base in forms.frint_words(None):
        if decode(base) is None:
            continue
        double = sub if kind == "s" else sub[1]
        out += [numeric_row("frint", base, k, 64 if double else 32) for k in range(5)]
    for base in dict.fromkeys(int(id_.split(".")[1], 16) for id_, _, _ in forms.gen_int(per_form=1)):
        out += [numeric_row("int", base, k) for k in range(2)]
    return out


# Independent-model disagreements (tests/semantic/xcheck_unicorn.py, unicorn 2.1.4 / QEMU TCG "max"):
# narrow LDSMAX/LDSMIN: QEMU compares unsigned at datasize; pseudocode uses SInt(data), SInt(value) → vector kept.
# FJCVTZS of a positive subnormal with FPCR.FZ=1: pseudocode "sign=='0' && value==0.0 && !IsZero(op<51:0>) → Z='0'";
# QEMU reports Z=1 → vector kept, marked as needing a reference-CPU record.
XNOTE_SMAX = "; xcheck: QEMU/unicorn 2.1.4 disagrees (unsigned narrow compare), pseudocode SInt() kept"
XNOTE_FZ = "; xcheck: QEMU/unicorn 2.1.4 reports Z=1; reference-CPU record requested"


def annotate(r):
    if r["family"] == "lse" and r["id"].split(".")[1] in ("smax", "smin") and r["id"].split(".")[2] != "64" \
            and r["id"][-1] in "13":  # the operands where signed and unsigned order differ
        r["source"] += XNOTE_SMAX
    if r["id"] in ("fjcvtzs.minsub.fz1", "fjcvtzs.maxsub.fz1"):
        r["source"] += XNOTE_FZ
    return r


# ------------------------------------------------------------------------------------------- message-passing litmus
# Writer(x0=&data, x1=&flag, w2=i): str w2,[x0]; <release store of w2 to [x1]>; ret
# Reader(x0=&data, x1=&flag) -> (flag<<32)|data: <acquire load w3 <- [x1]>; ldr w4,[x0]; orr x0,x4,x3,lsl #32; ret
# Writer publishes i = 1..iters; reader spins until it sees flag == iters. A reader observation with data < flag
# is a message-passing violation (forbidden by acquire/release: B2.3 Armv8 memory model, "MP+rel+acq").
LITMUS_ITERS = 200000


def litmus_row(id_, fam, rword, wfam, wword, iters, max_viol, src):
    return dict(v=1, id=id_, family=fam, word=hx32(rword), source=src, initial={}, expected={}, repeat=iters,
                threads=2, litmus=dict(kind="mp", writer=hx32(wword), writer_family=wfam, iters=iters,
                                       max_violations=max_viol))


def gen_litmus():
    src = "Armv8 memory model MP+rel+acq: violations forbidden (data < flag never observed)"
    R = [litmus_row("litmus.mp.stlur-ldapr", "rcpc", enc_ldapr(32, 3, 1), "rcpc2", enc_rcpc2(32, 0, 0, 2, 1),
                    LITMUS_ITERS, 0, src),
         litmus_row("litmus.mp.swpl-ldapur", "rcpc2", enc_rcpc2(32, 1, 0, 3, 1), "lse",
                    enc_ldop("swp", 32, "l", 2, 31, 1), LITMUS_ITERS, 0, src),
         litmus_row("litmus.mp.stlur-ldadda", "lse", enc_ldop("add", 32, "a", 31, 3, 1), "rcpc2",
                    enc_rcpc2(32, 0, 0, 2, 1), LITMUS_ITERS, 0, src)]
    return R


def gen_litmus_control():
    """Plain str/ldr (no ordering): runs natively; violations are reported, not failed (sensitivity evidence)."""
    return [litmus_row("selftest.litmus.mp.plain", "selftest", 0xb9400023, "selftest", 0xb9000022,  # ldr w3,[x1]; str w2,[x1]
                       LITMUS_ITERS, None, "control: unordered str/ldr, violations allowed and reported")]


def generate():
    rows = [annotate(r) for r in gen_pac() + gen_rcpc() + gen_lse() + gen_fjcvtzs() + gen_numeric()] + gen_litmus()
    ids = [r["id"] for r in rows]
    if len(ids) != len(set(ids)):
        raise SystemExit("duplicate vector ids")
    return sorted(rows, key=lambda r: r["id"])


def gen_selftest():
    """Baseline v8.0 rows that run natively on the A9X: validate harness plumbing without any handler."""
    src = "baseline v8.0 harness self-test, hand-derived"
    R = []
    R.append(dict(v=1, id="selftest.add", family="selftest", word=hx32(0x8b050083), source=src,  # add x3,x4,x5
                  initial={"x": {"4": hx64(40), "5": hx64(2)}}, expected={"x": {"3": hx64(42)}}, repeat=1, threads=1))
    R.append(dict(v=1, id="selftest.subs-flags", family="selftest", word=hx32(0xeb05009f),  # cmp x4,x5
                  source=src, initial={"x": {"4": hx64(1), "5": hx64(2)}, "nzcv": "0x00000000"},
                  expected={"nzcv": "0x80000000"}, repeat=1, threads=1))
    R.append(dict(v=1, id="selftest.ldr", family="selftest", word=hx32(0xf9400107), source=src,  # ldr x7,[x8]
                  initial={"x": {"8": "mem+8"}, "mem": memblob([(8, 64, 0x0102030405060708)])},
                  expected={"x": {"7": hx64(0x0102030405060708)}}, repeat=1, threads=1))
    R.append(dict(v=1, id="selftest.str-sp", family="selftest", word=hx32(0xf90007e3), source=src,  # str x3,[sp,#8]
                  initial={"x": {"3": hx64(0xabcdef)}, "sp": "mem+16"},
                  expected={"mem": memblob([(24, 64, 0xabcdef)])}, repeat=1, threads=1))
    R.append(dict(v=1, id="selftest.fcvtzs", family="selftest", word=hx32(0x1e780020), source=src,  # fcvtzs w0,d1
                  initial={"q": {"1": f64(-2.5).to_bytes(8, "little").hex() + "00" * 8}},
                  expected={"x": {"0": hx64(0xfffffffe)}, "fpsr": "0x00000010"}, repeat=1, threads=1))
    R.append(dict(v=1, id="selftest.ldxr-contended", family="selftest", word=hx32(0xd503201f), source=src,  # nop
                  initial={}, expected={}, repeat=1000, threads=4, protocol={"kind": "counter", "outputs": []}))
    R += gen_litmus_control()
    return sorted(R, key=lambda r: r["id"])


def self_check():
    """Spot-check the model against hand-derived values (not against any implementation)."""
    assert fjcvtzs(f64(1.0), 0) == (1, 1, 0)
    assert fjcvtzs(f64(-1.5), 0) == (0xffffffff, 0, 1 << 4)
    assert fjcvtzs(1 << 63, 0) == (0, 0, 0)
    assert fjcvtzs(f64(4294967301.0), 0) == (5, 0, 1)        # wraps mod 2^32, invalid (out of int32)
    assert fjcvtzs(f64(-2147483648.0), 0) == (0x80000000, 1, 0)
    assert fjcvtzs(0x7ff8000000000000, 0) == (0, 0, 1)
    assert fjcvtzs(1, 1 << 24) == (0, 0, 1 << 7)
    assert fjcvtzs(1, 0) == (0, 0, 1 << 4)
    assert ldop("smax", 8, 0x80, 0x7f) == 0x7f and ldop("umax", 8, 0x80, 0x7f) == 0x80
    assert ldop("clr", 16, 0xffff, 0x00f0) == 0xff0f
    from tools.census.decode import decode as _d
    for r in gen_litmus():
        assert _d(int(r["word"], 16))["family"] == r["family"]
        assert _d(int(r["litmus"]["writer"], 16))["family"] == r["litmus"]["writer_family"]
    assert enc_ldapr(32, 3, 1) == 0xb8bfc023 and enc_rcpc2(32, 0, 0, 2, 1) == 0x99000022


def required():
    """tests/semantic/cases.txt: one "<mode> <id>" per result a full device run must contain."""
    return sorted([f"selftest {r['id']}" for r in gen_selftest()]
                  + [f"{mode} {r['id']}" for r in generate() for mode in ("trap", "static")])


if __name__ == "__main__":
    self_check()
    if sys.argv[1] == "--cases":
        print("\n".join(required()))
        sys.exit()
    if len(sys.argv) > 2 and sys.argv[2] == "--selftest":
        rows = gen_selftest()
    else:
        rows = generate()
    out = sys.argv[1]
    tmp = out + ".tmp"
    with open(tmp, "w") as f:
        for r in rows:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")
    os.replace(tmp, out)
    print(f"{len(rows)} vectors → {out}", file=sys.stderr)
