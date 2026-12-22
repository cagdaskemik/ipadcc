"""Deterministic case generators for the numeric families.

Each generator yields (case_id, word, state). States start from canary
seeds; FPSR/NZCV are sometimes preloaded with sticky/garbage bits so the
tests prove the handler ORs flags and writes only NZCV bits 31..28.
"""
import random
import struct

from tests.numeric.ctxio import new_state

FZ, DN, FZ16, AHP = 1 << 24, 1 << 25, 1 << 19, 1 << 26
RM = [0 << 22, 1 << 22, 2 << 22, 3 << 22]


def f2b(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def s2b(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]


def interesting_doubles():
    v = []
    for s in (0, 1):
        sg = s << 63
        v += [sg, sg | 1, sg | 0x000FFFFFFFFFFFFF, sg | 0x0008000000000000,     # zero, denormals
              sg | 0x0010000000000000,                                          # min normal
              sg | 0x7FF0000000000000,                                          # inf
              sg | 0x7FF8000000000000, sg | 0x7FF0000000000001,                 # qnan, snan
              sg | 0x7FFFFFFFFFFFFFFF, sg | 0x7FF4000000000000 | 0x1234,        # nan payloads
              sg | 0x7FEFFFFFFFFFFFFF]                                          # max finite
    vals = [0.25, 0.5, 0.75, 0.9999999999999999, 1.0, 1.5, 2.5, 3.0, 255.5, 65535.0, 65536.5,
            2147483647.0, 2147483647.5, 2147483646.9999998, 2147483648.0, 2147483648.5, 2147483649.0,
            4294967295.0, 4294967296.0, 4294967297.0, 4294967296.5, 2.0 ** 52, 2.0 ** 52 + 1,
            2.0 ** 53, 2.0 ** 53 + 2, 2.0 ** 63, 2.0 ** 64, 2.0 ** 83, 2.0 ** 84, 2.0 ** 85, 2.0 ** 1000,
            1e300, 1.0e-300, 123456789.123, 6442450944.0, 6442450943.0, 1.0 + 2.0 ** -52]
    for x in vals:
        v += [f2b(x), f2b(-x)]
    v += [f2b(-2147483648.0), f2b(-2147483648.5), f2b(-2147483649.0), f2b(-2147483647.5)]
    # every exponent around the integer boundaries with edge mantissas
    for e in list(range(1015, 1090)) + [1, 2, 0x7FE]:
        for mant in (0, 1, 0x8000000000000, 0xFFFFFFFFFFFFF, 0x0000000000001 << 20):
            for s in (0, 1):
                v.append((s << 63) | (e << 52) | mant)
    return v


def _rnd_double(rnd):
    r = rnd.random()
    if r < 0.4:
        e = rnd.randrange(1000, 1110)
    elif r < 0.5:
        e = rnd.choice([0, 0x7FF])
    else:
        e = rnd.randrange(0, 0x800)
    return (rnd.getrandbits(1) << 63) | (e << 52) | rnd.getrandbits(52)


def fpcr_variants(rnd, allow_fz16=True):
    base = [0, FZ, DN, AHP, FZ | DN, RM[1], RM[2], RM[3], FZ | RM[3]]
    if allow_fz16:
        base.append(FZ16)
    return base


def _state(rnd, fpcr=0):
    s = new_state(rnd.getrandbits(32))
    s["fpcr"] = fpcr
    r = rnd.random()
    s["fpsr"] = 0 if r < 0.6 else rnd.choice([0x1, 0x10, 0x80, 0x9F, 0x08000000, 0x9F | 0x08000000])
    s["nzcv"] = rnd.choice([0, 0xF0000000, 0x30000000, 0x90000000])
    return s


def gen_fjcvtzs(seed=1, nrand=20000):
    rnd = random.Random(seed)
    k = 0
    for b in interesting_doubles():
        for fpcr in (0, FZ, RM[1] | DN, RM[3], FZ | RM[2]):
            d, n = rnd.randrange(31), rnd.randrange(32)
            s = _state(rnd, fpcr)
            s["q"][n] = (s["q"][n] & ~((1 << 64) - 1)) | b
            yield "fjcvtzs.edge.%d" % k, 0x1E7E0000 | (n << 5) | d, s
            k += 1
    for i in range(nrand):
        d = rnd.choice([0, 1, 7, 16, 17, 29, 30, 31]) if i % 4 == 0 else rnd.randrange(32)
        n = rnd.randrange(32)
        s = _state(rnd, rnd.choice(fpcr_variants(rnd)))
        s["q"][n] = (s["q"][n] & ~((1 << 64) - 1)) | _rnd_double(rnd)
        yield "fjcvtzs.rand.%d" % i, 0x1E7E0000 | (n << 5) | d, s
    # unsupported FPCR modes must return -1 and leave state untouched
    for j, bad in enumerate([1 << 8, 1 << 9, 1 << 10, 1 << 11, 1 << 12, 1 << 15, 1 << 0, 1 << 1, 1 << 2, 1 << 16, 1 << 27]):
        s = _state(rnd, bad)
        yield "fjcvtzs.gate.%d" % j, 0x1E7E0000 | (3 << 5) | 4, s


def _rnd_single(rnd):
    r = rnd.random()
    if r < 0.5:
        e = rnd.randrange(110, 200)
    elif r < 0.6:
        e = rnd.choice([0, 0xFF])
    else:
        e = rnd.randrange(0, 0x100)
    return (rnd.getrandbits(1) << 31) | (e << 23) | rnd.getrandbits(23)


def interesting_singles():
    v = []
    for s in (0, 1):
        sg = s << 31
        v += [sg, sg | 1, sg | 0x7FFFFF, sg | 0x800000, sg | 0x7F800000, sg | 0x7FC00000, sg | 0x7F800001, sg | 0x7F7FFFFF]
    for x in (0.5, 1.5, 2.5, 3.5, 0.49999997, 2147483520.0, 2147483648.0, 4294967296.0, 9.2233715e18,
              9.223372e18, 9.2233725e18, 1e20, 8388607.5, 8388608.0, 16777216.0, 0.75, 1.25):
        v += [s2b(x), s2b(-x)]
    for e in range(120, 192):
        for mant in (0, 1, 0x400000, 0x7FFFFF):
            for s in (0, 1):
                v.append((s << 31) | (e << 23) | mant)
    return v


def frint_words(rnd):
    """All FRINT32/64 Z/X scalar S/D and vector 2S/4S/2D forms."""
    words = []
    for ftype in (0, 1):
        for op in range(4):
            words.append(("s", ftype, 0x1E284000 | (ftype << 22) | (op << 15)))
    for Qb in (0, 1):
        for sz in (0, 1):
            if sz and not Qb:
                continue
            for u in (0, 1):
                for o in (0, 1):
                    words.append(("v", (Qb, sz), 0x0E21E800 | (Qb << 30) | (u << 29) | (sz << 22) | (o << 12)))
    return words


def gen_frint(seed=2, nrand=6000):
    rnd = random.Random(seed)
    forms = frint_words(rnd)
    dbls = interesting_doubles()
    sgls = interesting_singles()
    k = 0
    for kind, sub, base in forms:
        dbl = (kind == "s" and sub == 1) or (kind == "v" and sub[1] == 1)
        pool = dbls if dbl else sgls
        for b in pool[:: 3 if dbl else 2]:
            for fpcr in (0, FZ, RM[1], RM[2], RM[3]):
                d, n = rnd.randrange(32), rnd.randrange(32)
                s = _state(rnd, fpcr)
                if kind == "s":
                    s["q"][n] = (s["q"][n] & ~((1 << (64 if dbl else 32)) - 1)) | b
                elif dbl:
                    s["q"][n] = b | (rnd.choice(pool) << 64)
                else:
                    s["q"][n] = b | sum(rnd.choice(pool) << (32 * i) for i in range(1, 4))
                yield "frint.edge.%d" % k, base | (n << 5) | d, s
                k += 1
        for i in range(nrand // len(forms)):
            d, n = rnd.randrange(32), rnd.randrange(32)
            s = _state(rnd, rnd.choice(fpcr_variants(rnd)))
            if dbl:
                s["q"][n] = _rnd_double(rnd) | (_rnd_double(rnd) << 64)
            else:
                s["q"][n] = sum(_rnd_single(rnd) << (32 * j) for j in range(4))
            yield "frint.rand.%d" % k, base | (n << 5) | d, s
            k += 1


def interesting_halves():
    v = []
    for s in (0, 1):
        sg = s << 15
        v += [sg, sg | 1, sg | 0x3FF, sg | 0x200, sg | 0x400, sg | 0x7C00, sg | 0x7E00, sg | 0x7C01, sg | 0x7D55,
              sg | 0x7BFF, sg | 0x3C00, sg | 0x3800, sg | 0x3E00, sg | 0x4100, sg | 0x3BFF, sg | 0x3C01,
              sg | 0x7800, sg | 0x77FF, sg | 0x5BFF, sg | 0x5C00, sg | 0x6000]
    return v


def _rnd_half(rnd):
    r = rnd.random()
    if r < 0.15:
        return rnd.choice(interesting_halves())
    return rnd.getrandbits(16)


def fp16_words():
    """Representative encodings for every fp16 form we claim (registers filled later)."""
    w = []
    w += [("fmov_reg", 0x1EE04000), ("fabs", 0x1EE0C000), ("fneg", 0x1EE14000)]
    w += [("fmov_imm", 0x1EE01000 | (imm << 13)) for imm in (0x00, 0x70, 0x78, 0xF0, 0x7F, 0x80, 0xFF, 0x3C)]
    for e in (0, 1):
        for z in (0, 1):
            w.append(("fcmp", 0x1EE02000 | (e << 4) | (z << 3)))
    w += [("fcsel", 0x1EE00C00 | (c << 12)) for c in range(16)]
    for sf in (0, 1):
        w += [("scvtf_g", (sf << 31) | 0x1EE20000), ("ucvtf_g", (sf << 31) | 0x1EE30000),
              ("fmov_toG", (sf << 31) | 0x1EE60000), ("fmov_fromG", (sf << 31) | 0x1EE70000)]
        for rmode in range(4):
            for u in (0, 1):
                w.append(("fcvt_g", (sf << 31) | 0x1EE00000 | (rmode << 19) | (u << 16)))
        for u in (0, 1):
            w.append(("fcvta_g", (sf << 31) | 0x1EE40000 | (u << 16)))
    for Qb in (0, 1):
        w += [("vimm", 0x0F00FC00 | (Qb << 30) | (abc << 16) | (defgh << 5))
              for abc, defgh in ((0, 0), (3, 0x18), (7, 0x1F), (4, 0), (1, 0x10))]
    three = [(0, 0, 4), (1, 0, 4), (1, 1, 4), (1, 0, 5), (1, 1, 5)]
    for u, a, opc in three:
        for Qb in (0, 1):
            w.append(("cmp3v", 0x0E400400 | (Qb << 30) | (u << 29) | (a << 23) | (opc << 11)))
        w.append(("cmp3s", 0x5E400400 | (u << 29) | (a << 23) | (opc << 11)))
    two = [(0, 1, 12), (0, 1, 13), (0, 1, 14), (1, 1, 12), (1, 1, 13),  # cmp zero
           (0, 0, 29), (1, 0, 29),                                      # scvtf/ucvtf
           (0, 0, 26), (0, 0, 27), (0, 0, 28), (0, 1, 26), (0, 1, 27),  # fcvt*s
           (1, 0, 26), (1, 0, 27), (1, 0, 28), (1, 1, 26), (1, 1, 27)]  # fcvt*u
    for u, a, opc in two:
        for Qb in (0, 1):
            w.append(("two_v", 0x0E780800 | (Qb << 30) | (u << 29) | (a << 23) | (opc << 12)))
        w.append(("two_s", 0x5E780800 | (u << 29) | (a << 23) | (opc << 12)))
    for u in (0, 1):
        for Qb in (0, 1):
            w.append(("absneg_v", 0x0E780800 | (Qb << 30) | (u << 29) | (1 << 23) | (15 << 12)))
    return w


def fp16_place(name, base, d, n, m):
    """Insert register fields where the form has them."""
    if name in ("fmov_imm", "vimm"):
        return base | d
    if name == "fcmp":
        return base | ((0 if base & 8 else m) << 16) | (n << 5)
    if name in ("fcsel", "cmp3v", "cmp3s"):
        return base | (m << 16) | (n << 5) | d
    return base | (n << 5) | d


def gen_fp16(seed=3, per_form=400):
    rnd = random.Random(seed)
    k = 0
    halves = interesting_halves()
    ints = [0, 1, 2, 3, 0x7FF, 0x800, 0x801, 0xFFF, 0x1001, 2047, 2049, 4097, 65504, 65519, 65520, 65535, 65536,
            0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0x8000000000000000, 0x7FFFFFFFFFFFFFFF,
            0xFFF0, 0x8000, 0x7FFF, 0x8001, 0xFFFF0001]
    for name, base in fp16_words():
        for i in range(per_form):
            d, n, m = rnd.randrange(32), rnd.randrange(32), rnd.randrange(32)
            if name == "fcmp" and base & 8:
                m = 0
            fpcr = rnd.choice([0, 0, FZ, DN, AHP, RM[1], RM[2], RM[3]])
            s = _state(rnd, fpcr)
            if name in ("scvtf_g", "ucvtf_g", "fmov_fromG"):
                s["x"][n % 31] = rnd.choice(ints) if i % 2 else rnd.getrandbits(rnd.choice([8, 16, 20, 32, 64]))
            if i < len(halves) * 2:
                hv = halves[i % len(halves)]
            else:
                hv = _rnd_half(rnd)
            lanes_n = [hv] + [_rnd_half(rnd) for _ in range(7)]
            lanes_m = [_rnd_half(rnd) if rnd.random() < 0.7 else lanes_n[j] for j in range(8)]
            if name in ("two_v", "two_s") and (base >> 12 & 31) == 29:
                lanes_n = [rnd.choice(ints) & 0xFFFF if rnd.random() < 0.5 else rnd.getrandbits(16) for _ in range(8)]
            s["q"][n] = sum(h << (16 * j) for j, h in enumerate(lanes_n))
            if m != n:
                s["q"][m] = sum(h << (16 * j) for j, h in enumerate(lanes_m))
            yield "fp16.%s.%d" % (name, k), fp16_place(name, base, d, n, m), s
            k += 1
    # FZ16 must fail closed for every fp16 form
    for name, base in fp16_words():
        s = _state(rnd, FZ16)
        yield "fp16.gate.%s.%d" % (name, k), fp16_place(name, base, 2, 1, 3), s
        k += 1


def gen_int(seed=4, per_form=600):
    rnd = random.Random(seed)
    k = 0
    crc = []
    for c in (0, 1):
        for sz in range(4):
            crc.append((sz == 3) << 31 | 0x1AC04000 | (c << 12) | (sz << 10))
    dots = []
    for Qb in (0, 1):
        for u in (0, 1):
            dots.append(0x0E809400 | (Qb << 30) | (u << 29))
            for idx in range(4):
                dots.append(0x0F80E000 | (Qb << 30) | (u << 29) | ((idx >> 1) << 11) | ((idx & 1) << 21))
    sha3 = [0xCE000000, 0xCE200000, 0xCE608C00] + [0xCE800000 | (imm << 10) for imm in (0, 1, 8, 31, 32, 63)]
    sha512 = [0xCE608000, 0xCE608400, 0xCE608800, 0xCEC08000]
    special = [0, 0xFFFFFFFFFFFFFFFF, 0x8080808080808080, 0x7F7F7F7F7F7F7F7F, 0x0123456789ABCDEF]
    for base in crc + dots + sha3 + sha512:
        for i in range(per_form):
            d, n, m, a = (rnd.randrange(32) for _ in range(4))
            if i % 5 == 0:
                n = d
            if i % 7 == 0:
                m = n
            if base & 0xFFE08000 in (0xCE000000, 0xCE200000):
                w = base | (m << 16) | (a << 10) | (n << 5) | d
            elif base & 0xFFFFFC00 == 0xCEC08000:
                w = base | (n << 5) | d
            elif base & 0x0F80E000 == 0x0F80E000 and base & 0x9FC0F400 == 0x0F80E000:
                w = base | ((m & 31) << 16) | (n << 5) | d
            else:
                w = base | (m << 16) | (n << 5) | d
            s = _state(rnd)
            if i % 3 == 0:
                for r in (d, n, m):
                    s["q"][r] = rnd.choice(special) | (rnd.choice(special) << 64)
                    if r != 31:
                        s["x"][r] = rnd.choice(special)
            yield "int.%08x.%d" % (base, k), w, s
            k += 1
