"""Independent reference models for the numeric families.

Written from the Arm ARM pseudocode structure (FPUnpack, FPRound, FPToFixed,
FPToFixedJS, FPRoundIntN, FPCompare*, CRC32 Poly32Mod2, SHA512/SHA3 lane
equations) using exact rational arithmetic (fractions.Fraction). It shares no
code or bit tricks with shim/numeric/*.c, so agreement is meaningful.

State is a plain dict: {"x": [31 ints], "q": [32 ints (128-bit)], "nzcv",
"fpcr", "fpsr"}. step(word, st) returns (rc, new_state) with rc in {1,0,-1},
like ipa_numeric.
"""
from fractions import Fraction as Q
import math

IOC, DZC, OFC, UFC, IXC, IDC = 1, 2, 4, 8, 16, 128
FZ, FZ16, DN, AHP = 1 << 24, 1 << 19, 1 << 25, 1 << 26
MODELLED = AHP | DN | FZ | (3 << 22) | FZ16
TIEEVEN, POSINF, NEGINF, ZERO, TIEAWAY = range(5)
FMT = {16: (5, 10), 32: (8, 23), 64: (11, 52)}
BIG = Q(2) ** 4096  # stands in for the ASL "2^1000000" infinity value


class Unsupported(Exception):
    pass


def bits(v, hi, lo):
    return (v >> lo) & ((1 << (hi - lo + 1)) - 1)


# ---------------------------------------------------------------- FP core --
def unpack(op, N, fpcr, flags):
    """FPUnpack: returns (type, sign, value). Half precision flushes with FZ16
    and raises no InputDenorm; single/double flush with FZ and raise IDC."""
    E, F = FMT[N]
    sign = op >> (N - 1) & 1
    exp = bits(op, N - 2, F)
    frac = bits(op, F - 1, 0)
    bias = (1 << (E - 1)) - 1
    if exp == 0:
        if frac == 0:
            t, v = "zero", Q(0)
        elif N == 16 and fpcr & FZ16:
            t, v = "zero", Q(0)
        elif N != 16 and fpcr & FZ:
            t, v = "zero", Q(0)
            flags.add(IDC)
        else:
            t, v = "denormal", Q(2) ** (1 - bias) * Q(frac, 1 << F)
    elif exp == (1 << E) - 1:
        if frac == 0:
            t, v = "inf", BIG
        else:
            t = "qnan" if frac >> (F - 1) & 1 else "snan"
            v = Q(0)
    else:
        t, v = "normal", Q(2) ** (exp - bias) * (1 + Q(frac, 1 << F))
    return t, sign, (-v if sign else v)


def round_down(v):
    return math.floor(v)


def round_up_needed(rounding, error, int_result):
    if rounding == TIEEVEN:
        return error > Q(1, 2) or (error == Q(1, 2) and int_result & 1)
    if rounding == POSINF:
        return error != 0
    if rounding == NEGINF:
        return False
    if rounding == ZERO:
        return error != 0 and int_result < 0
    if rounding == TIEAWAY:
        return error > Q(1, 2) or (error == Q(1, 2) and int_result >= 0)
    raise ValueError(rounding)


def fp_round(value, N, fpcr, rounding, flags):
    """FPRound for a nonzero exact real (AHP forced 0, as in FPRound)."""
    E, F = FMT[N]
    bias = (1 << (E - 1)) - 1
    minimum_exp = 1 - bias
    sign = 1 if value < 0 else 0
    mantissa = -value if sign else value
    exponent = 0
    while mantissa < 1:
        mantissa *= 2
        exponent -= 1
    while mantissa >= 2:
        mantissa /= 2
        exponent += 1
    fz = (fpcr & FZ16) if N == 16 else (fpcr & FZ)
    if fz and exponent < minimum_exp:
        flags.add(UFC)
        return sign << (N - 1)
    biased_exp = max(exponent - minimum_exp + 1, 0)
    if biased_exp == 0:
        mantissa = mantissa / Q(2) ** (minimum_exp - exponent)
    int_mant = round_down(mantissa * (1 << F))
    error = mantissa * (1 << F) - int_mant
    if biased_exp == 0 and (error != 0 or fpcr & (1 << 11)):
        flags.add(UFC)
    if rounding == TIEEVEN:
        up = error > Q(1, 2) or (error == Q(1, 2) and int_mant & 1)
        inc = up
    elif rounding == TIEAWAY:
        inc = error >= Q(1, 2)
    elif rounding == POSINF:
        inc = error != 0 and sign == 0
    elif rounding == NEGINF:
        inc = error != 0 and sign == 1
    else:
        inc = False
    overflow_to_inf = {TIEEVEN: True, TIEAWAY: True, POSINF: sign == 0, NEGINF: sign == 1, ZERO: False}[rounding]
    if inc:
        int_mant += 1
        if int_mant == 1 << F:
            biased_exp = 1
        if int_mant == 1 << (F + 1):
            biased_exp += 1
            int_mant //= 2
    if biased_exp >= (1 << E) - 1:
        flags.add(OFC)
        error = 1
        if overflow_to_inf:
            res = (sign << (N - 1)) | (((1 << E) - 1) << F)
        else:
            res = (sign << (N - 1)) | (((1 << E) - 2) << F) | ((1 << F) - 1)
    else:
        res = (sign << (N - 1)) | (biased_exp << F) | (int_mant & ((1 << F) - 1))
    if error != 0:
        flags.add(IXC)
    return res


def fp_to_fixed(op, N, M, unsigned, fpcr, rounding, flags):
    """FPToFixed(op, fbits=0): M-bit result as unsigned int (two's complement)."""
    t, sign, value = unpack(op, N, fpcr, flags)
    if t in ("snan", "qnan"):
        flags.add(IOC)
    int_result = round_down(value)
    error = value - int_result
    if round_up_needed(rounding, error, int_result):
        int_result += 1
    lo, hi = (0, (1 << M) - 1) if unsigned else (-(1 << (M - 1)), (1 << (M - 1)) - 1)
    if int_result > hi or int_result < lo:
        flags.add(IOC)
        int_result = max(lo, min(hi, int_result))
    elif error != 0:
        flags.add(IXC)
    return int_result & ((1 << M) - 1)


def fixed_to_fp(v, M, unsigned, N, fpcr, rounding, flags):
    v &= (1 << M) - 1
    if not unsigned and v >> (M - 1):
        v -= 1 << M
    if v == 0:
        return 0
    return fp_round(Q(v), N, fpcr, rounding, flags)


def fjcvtzs(op, fpcr, flags):
    """FPToFixedJS(op, FPCR, TRUE) -> (low32, Z)."""
    t, sign, value = unpack(op, 64, fpcr, flags)
    z = 1
    if t in ("snan", "qnan"):
        flags.add(IOC)
        z = 0
    int_result = round_down(value)
    error = value - int_result
    if error != 0 and int_result < 0:
        int_result += 1
    if int_result < 0:
        result = int_result - (1 << 32) * math.ceil(Q(int_result, 1 << 32))
    else:
        result = int_result - (1 << 32) * math.floor(Q(int_result, 1 << 32))
    if int_result < -(1 << 31) or int_result > (1 << 31) - 1:
        flags.add(IOC)
        z = 0
    elif error != 0:
        flags.add(IXC)
        z = 0
    elif sign == 1 and value == 0:
        z = 0
    elif sign == 0 and value == 0 and bits(op, 51, 0) != 0:
        z = 0
    if t == "inf":
        result = 0
    return result & 0xFFFFFFFF, z


def fp_round_int_n(op, N, fpcr, rounding, intsize, flags):
    """FPRoundIntN (FRINT32*/FRINT64*)."""
    E, F = FMT[N]
    t, sign, value = unpack(op, N, fpcr, flags)
    bias = (1 << (E - 1)) - 1
    intmin = (1 << (N - 1)) | ((bias + intsize - 1) << F)
    if t in ("snan", "qnan", "inf"):
        flags.add(IOC)
        return intmin
    if t == "zero":
        return sign << (N - 1)
    int_result = round_down(value)
    error = value - int_result
    if round_up_needed(rounding, error, int_result):
        int_result += 1
    if int_result > (1 << (intsize - 1)) - 1 or int_result < -(1 << (intsize - 1)):
        flags.add(IOC)
        return intmin
    if error != 0:
        flags.add(IXC)
    if int_result == 0:
        return sign << (N - 1)
    return fp_round(Q(int_result), N, fpcr, ZERO, set())


def fp_compare(a, b, N, signal_nans, fpcr, flags):
    ta, sa, va = unpack(a, N, fpcr, flags)
    tb, sb, vb = unpack(b, N, fpcr, flags)
    nan = ("snan", "qnan")
    if ta in nan or tb in nan:
        if signal_nans or ta == "snan" or tb == "snan":
            flags.add(IOC)
        return 0b0011
    if va == vb:
        return 0b0110
    return 0b1000 if va < vb else 0b0010


def fp_compare_op(kind, a, b, N, fpcr, flags):
    ta, _, va = unpack(a, N, fpcr, flags)
    tb, _, vb = unpack(b, N, fpcr, flags)
    nan = ("snan", "qnan")
    if ta in nan or tb in nan:
        if kind != "eq" or ta == "snan" or tb == "snan":
            flags.add(IOC)
        return False
    return {"eq": va == vb, "ge": va >= vb, "gt": va > vb}[kind]


# ------------------------------------------------------------ integer ops --
def bitrev(v, n):
    return int(format(v & ((1 << n) - 1), "0%db" % n)[::-1], 2)


def crc32_asl(acc, val, size, castagnoli):
    """CRC32/CRC32C ASL: BitReverse(Poly32Mod2(tempacc EOR tempval, poly))."""
    poly = 0x1EDC6F41 if castagnoli else 0x04C11DB7
    tempacc = bitrev(acc, 32) << size
    tempval = bitrev(val, size) << 32
    data = tempacc ^ tempval
    for i in range(size + 31, 31, -1):
        if data >> i & 1:
            data ^= ((1 << 32) | poly) << (i - 32)
    return bitrev(data & 0xFFFFFFFF, 32)


M64 = (1 << 64) - 1


def ror(x, r):
    r %= 64
    return ((x >> r) | (x << (64 - r))) & M64 if r else x


def lanes64(v):
    return v & M64, v >> 64


def join64(lo, hi):
    return (lo & M64) | ((hi & M64) << 64)


def sha512_op(op, d, n, m):
    D0, D1 = lanes64(d)
    N0, N1 = lanes64(n)
    M0, M1 = lanes64(m)
    S0 = lambda x: ror(x, 28) ^ ror(x, 34) ^ ror(x, 39)
    S1 = lambda x: ror(x, 14) ^ ror(x, 18) ^ ror(x, 41)
    s0 = lambda x: ror(x, 1) ^ ror(x, 8) ^ (x >> 7)
    s1 = lambda x: ror(x, 19) ^ ror(x, 61) ^ (x >> 6)
    Ch = lambda x, y, z: (x & y) ^ (~x & M64 & z)
    Maj = lambda x, y, z: (x & y) ^ (x & z) ^ (y & z)
    Fn = lambda x, y, z: (S1(x) + Ch(x, y, z)) & M64
    Gn = lambda x, y, z: (S0(x) + Maj(x, y, z)) & M64
    if op == "h":
        h = (D1 + Fn(M1, N0, N1)) & M64
        lo = (D0 + Fn((M0 + h) & M64, M1, N0)) & M64
        return join64(lo, h)
    if op == "h2":
        h = (D1 + Gn(M0, M1, N0)) & M64
        lo = (D0 + Gn(h, M0, M1)) & M64
        return join64(lo, h)
    if op == "su0":
        return join64(D0 + s0(D1), D1 + s0(N0))
    if op == "su1":
        return join64(D0 + s1(N0) + M0, D1 + s1(N1) + M1)
    raise ValueError(op)


# --------------------------------------------------------------- decoder --
def cond_holds(cond, nzcv):
    n, z, c, v = (nzcv >> 31) & 1, (nzcv >> 30) & 1, (nzcv >> 29) & 1, (nzcv >> 28) & 1
    base = [z, c, n, v, c and not z, n == v, (n == v) and not z, True][cond >> 1]
    if cond & 1 and cond != 15:
        base = not base
    return bool(base)


def vfp_expand_imm16(imm8):
    a, b = imm8 >> 7 & 1, imm8 >> 6 & 1
    exp = ((1 - b) << 4) | (b << 3) | (b << 2) | (imm8 >> 4 & 3)
    return (a << 15) | (exp << 10) | ((imm8 & 15) << 6)


def _lanes(v, w, count):
    return [(v >> (w * i)) & ((1 << w) - 1) for i in range(count)]


def _join(vals, w):
    r = 0
    for i, x in enumerate(vals):
        r |= (x & ((1 << w) - 1)) << (w * i)
    return r


def step(word, st):
    """Return (rc, new_state). rc 0: not one of our forms."""
    import copy
    s = copy.deepcopy(st)
    x, q = s["x"], s["q"]
    fpcr = s["fpcr"]
    flags = set()
    d, n, m = word & 31, word >> 5 & 31, word >> 16 & 31
    X = lambda r: 0 if r == 31 else x[r]

    def setx(r, v):
        if r != 31:
            x[r] = v & M64

    def fp_gate(half=False):
        if fpcr & ~MODELLED & 0xFFFFFFFF:
            raise Unsupported("fpcr")
        if half and fpcr & FZ16:
            raise Unsupported("fz16")

    def done():
        for f in flags:
            s["fpsr"] |= f
        return 1, s

    try:
        # FJCVTZS
        if word & 0xFFFFFC00 == 0x1E7E0000:
            fp_gate()
            r, z = fjcvtzs(q[n] & M64, fpcr, flags)
            setx(d, r)
            s["nzcv"] = (s["nzcv"] & 0x0FFFFFFF) | (z << 30)
            return done()
        # FRINT32/64 scalar
        if word & 0xFF3E7C00 == 0x1E284000 and bits(word, 23, 22) <= 1:
            fp_gate()
            N = 64 if bits(word, 23, 22) == 1 else 32
            op = bits(word, 16, 15)
            intsize = 64 if op & 2 else 32
            rnd = (fpcr >> 22 & 3) if op & 1 else ZERO
            q[d] = fp_round_int_n(q[n] & ((1 << N) - 1), N, fpcr, rnd, intsize, flags)
            return done()
        # FRINT32/64 vector
        if word & 0x9FBFEC00 == 0x0E21E800:
            sz, Qb = word >> 22 & 1, word >> 30 & 1
            if sz and not Qb:
                return 0, st
            fp_gate()
            N = 64 if sz else 32
            intsize = 64 if word >> 12 & 1 else 32
            rnd = (fpcr >> 22 & 3) if word >> 29 & 1 else ZERO
            cnt = (128 if Qb else 64) // N
            vals = [fp_round_int_n(v, N, fpcr, rnd, intsize, flags) for v in _lanes(q[n], N, cnt)]
            q[d] = _join(vals, N)
            return done()
        r = _step_fp16(word, s, flags, d, n, m, X, setx, fp_gate)
        if r is not None:
            if r == 0:
                return 0, st
            return done()
        r = _step_int(word, s, d, n, m, X, setx)
        if r:
            return 1, s
        return 0, st
    except Unsupported:
        return -1, st


def _step_fp16(word, s, flags, d, n, m, X, setx, fp_gate):
    q, fpcr = s["q"], s["fpcr"]
    H = lambda r: q[r] & 0xFFFF
    rm_fpcr = fpcr >> 22 & 3
    # Scalar FP data-processing, ftype=11
    if word & 0x5F200000 == 0x1E200000 and bits(word, 23, 22) == 3 and not (word >> 29 & 1):
        sf = word >> 31
        top = word & 0xFFE00000
        if not sf:
            if word & 0xFFFFFC00 in (0x1EE04000, 0x1EE0C000, 0x1EE14000):
                fp_gate(True)
                h = H(n)
                q[d] = {0x1EE04000: h, 0x1EE0C000: h & 0x7FFF, 0x1EE14000: h ^ 0x8000}[word & 0xFFFFFC00]
                return 1
            if word & 0xFFE01FE0 == 0x1EE01000:
                fp_gate(True)
                q[d] = vfp_expand_imm16(bits(word, 20, 13))
                return 1
            if word & 0xFFE0FC07 == 0x1EE02000:
                zero, sig = word >> 3 & 1, word >> 4 & 1
                if zero and m != 0:
                    return 0
                fp_gate(True)
                nz = fp_compare(H(n), 0 if zero else H(m), 16, sig, fpcr, flags)
                s["nzcv"] = (s["nzcv"] & 0x0FFFFFFF) | (nz << 28)
                return 1
            if word & 0xFFE00C00 == 0x1EE00C00:
                fp_gate(True)
                q[d] = H(n) if cond_holds(bits(word, 15, 12), s["nzcv"]) else H(m)
                return 1
        if word & 0x7F20FC00 == 0x1E200000:
            rmode, opc = bits(word, 20, 19), bits(word, 18, 16)
            W = 64 if sf else 32
            if opc in (2, 3) and rmode == 0:
                fp_gate(True)
                q[d] = fixed_to_fp(X(n), W, opc == 3, 16, fpcr, rm_fpcr, flags)
                return 1
            if opc == 6 and rmode == 0:
                fp_gate(True)
                setx(d, H(n))
                return 1
            if opc == 7 and rmode == 0:
                fp_gate(True)
                q[d] = X(n) & 0xFFFF
                return 1
            if opc in (0, 1) or (opc in (4, 5) and rmode == 0):
                fp_gate(True)
                rnd = TIEAWAY if opc >= 4 else [TIEEVEN, POSINF, NEGINF, ZERO][rmode]
                setx(d, fp_to_fixed(H(n), 16, W, opc & 1, fpcr, rnd, flags))
                return 1
            return 0
        return None
    # Vector FMOV #imm, 4H/8H
    if word & 0xBFF8FC00 == 0x0F00FC00:
        fp_gate(True)
        h = vfp_expand_imm16((bits(word, 18, 16) << 5) | bits(word, 9, 5))
        cnt = 8 if word >> 30 & 1 else 4
        q[d] = _join([h] * cnt, 16)
        return 1
    three_v = word & 0x9F60C400 == 0x0E400400
    three_s = word & 0xDF60C400 == 0x5E400400
    two_v = word & 0x9F7E0C00 == 0x0E780800
    two_s = word & 0xDF7E0C00 == 0x5E780800
    if not (three_v or three_s or two_v or two_s):
        return None
    scalar = three_s or two_s
    cnt = 1 if scalar else (8 if word >> 30 & 1 else 4)
    u, a = word >> 29 & 1, word >> 23 & 1
    A = _lanes(q[n], 16, cnt)
    B = _lanes(q[m], 16, cnt)
    if three_v or three_s:
        opc = bits(word, 13, 11)
        table = {(4, 0, 0): ("eq", False), (4, 1, 0): ("ge", False), (4, 1, 1): ("gt", False),
                 (5, 1, 0): ("ge", True), (5, 1, 1): ("gt", True)}
        if (opc, u, a) not in table:
            return 0
        kind, absv = table[(opc, u, a)]
        fp_gate(True)
        out = []
        for va, vb in zip(A, B):
            if absv:
                va, vb = va & 0x7FFF, vb & 0x7FFF
            out.append(0xFFFF if fp_compare_op(kind, va, vb, 16, fpcr, flags) else 0)
        q[d] = _join(out, 16)
        return 1
    opc = bits(word, 16, 12)
    key = (u, a, opc)
    cmpz = {(0, 1, 12): ("gt", False), (0, 1, 13): ("eq", False), (0, 1, 14): ("gt", True),
            (1, 1, 12): ("ge", False), (1, 1, 13): ("ge", True)}
    fcvt = {(0, 0, 26): TIEEVEN, (0, 0, 27): NEGINF, (0, 0, 28): TIEAWAY, (0, 1, 26): POSINF, (0, 1, 27): ZERO}
    if key in cmpz:
        kind, swap = cmpz[key]
        fp_gate(True)
        out = []
        for va in A:
            r = fp_compare_op(kind, 0, va, 16, fpcr, flags) if swap else fp_compare_op(kind, va, 0, 16, fpcr, flags)
            out.append(0xFFFF if r else 0)
        q[d] = _join(out, 16)
        return 1
    if a == 1 and opc == 15 and not scalar:
        fp_gate(True)
        q[d] = _join([(v ^ 0x8000) if u else (v & 0x7FFF) for v in A], 16)
        return 1
    if a == 0 and opc == 29:
        fp_gate(True)
        q[d] = _join([fixed_to_fp(v, 16, u, 16, fpcr, rm_fpcr, flags) for v in A], 16)
        return 1
    if (0, a, opc) in fcvt:
        fp_gate(True)
        rnd = fcvt[(0, a, opc)]
        q[d] = _join([fp_to_fixed(v, 16, 16, u, fpcr, rnd, flags) for v in A], 16)
        return 1
    return 0


def _step_int(word, s, d, n, m, X, setx):
    q = s["q"]
    # CRC32
    if word & 0x7FE0E000 == 0x1AC04000:
        sf, sz, c = word >> 31, bits(word, 11, 10), word >> 12 & 1
        if (sf == 1) != (sz == 3):
            return False
        size = 8 << sz
        setx(d, crc32_asl(X(n) & 0xFFFFFFFF, X(m) & ((1 << size) - 1), size, c))
        return True
    # DOT
    vec = word & 0x9FE0FC00 == 0x0E809400
    idx = word & 0x9FC0F400 == 0x0F80E000
    if vec or idx:
        Qb, u = word >> 30 & 1, word >> 29 & 1
        index = ((word >> 11 & 1) << 1) | (word >> 21 & 1)
        nb = _lanes(q[n], 8, 16)
        mb = _lanes(q[m], 8, 16)
        acc = _lanes(q[d], 32, 4)
        sx = (lambda b: b) if u else (lambda b: b - 256 if b >= 128 else b)
        out = []
        for e in range(4 if Qb else 2):
            j = index if idx else e
            out.append((acc[e] + sum(sx(nb[4 * e + k]) * sx(mb[4 * j + k]) for k in range(4))) & 0xFFFFFFFF)
        q[d] = _join(out, 32)
        return True
    a = bits(word, 14, 10)
    if word & 0xFFE08000 == 0xCE000000:
        q[d] = q[n] ^ q[m] ^ q[a]
        return True
    if word & 0xFFE08000 == 0xCE200000:
        q[d] = q[n] ^ (q[m] & ~q[a] & ((1 << 128) - 1))
        return True
    if word & 0xFFE0FC00 == 0xCE608C00:
        n0, n1 = lanes64(q[n])
        m0, m1 = lanes64(q[m])
        q[d] = join64(n0 ^ ror(m0, -1), n1 ^ ror(m1, -1))
        return True
    if word & 0xFFE00000 == 0xCE800000:
        imm = bits(word, 15, 10)
        n0, n1 = lanes64(q[n])
        m0, m1 = lanes64(q[m])
        q[d] = join64(ror(n0 ^ m0, imm), ror(n1 ^ m1, imm))
        return True
    ops = {0xCE608000: "h", 0xCE608400: "h2", 0xCE608800: "su1"}
    if word & 0xFFE0FC00 in ops:
        q[d] = sha512_op(ops[word & 0xFFE0FC00], q[d], q[n], q[m])
        return True
    if word & 0xFFFFFC00 == 0xCEC08000:
        q[d] = sha512_op("su0", q[d], q[n], q[m])
        return True
    return False
