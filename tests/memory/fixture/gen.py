"""Generate device fixture vectors (trap path vs reference model).

  python3 tests/memory/fixture/gen.py OUTDIR      -> OUTDIR/vectors.S, OUTDIR/vectors.h

Each vector gets its own static harness in __text: load all 31 X registers,
SP, NZCV and Q0-Q31 from a struct, execute the word, store everything back.
Expectations come from the small reference model below (written from the
ARM ARM pseudocode, independent of shim/runtime/ipa_memory.c). Memory is a
256-byte window [M-128, M+128) around M. The kernel puts the signal frame below
SP-128 and may write anything there, so the test SP is M or lower: with SP above M
the frame would overwrite the checked window.
"""
import os
import random
import sys

WIN_LO = -128           # window is [M-128, M+128)
WIN = 256
MASK64 = (1 << 64) - 1


def szbits(size):
    return {1: 0, 2: 1, 4: 2, 8: 3}[size]


def enc_xpaci(d):
    return 0xdac143e0 | d


def enc_ldapr(size, n, t):
    return (szbits(size) << 30) | 0x38bfc000 | (n << 5) | t


def enc_rcpc2(size, opc, imm, n, t):
    return (szbits(size) << 30) | 0x19000000 | (opc << 22) | ((imm & 0x1ff) << 12) | (n << 5) | t


def enc_rmw(size, a, r, op, s, n, t):
    o3 = 1 if op == 8 else 0
    opc = 0 if op == 8 else op
    return (szbits(size) << 30) | 0x38200000 | (a << 23) | (r << 22) | (s << 16) | (o3 << 15) | (opc << 12) | (n << 5) | t


def enc_cas(size, l, o0, s, n, t):
    return (szbits(size) << 30) | 0x08a07c00 | (l << 22) | (s << 16) | (o0 << 15) | (n << 5) | t


def sx(v, bits):
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v


class Vec:
    def __init__(self, vid, word, family):
        self.id, self.word, self.family = vid, word, family
        self.x0 = [0] * 31
        self.addr = {}            # reg (0..31, 31 = sp) -> window-relative offset of initial value M+off
        self.x1 = None
        self.out_addr = set()     # regs whose expected value is still M+off
        self.mem0 = bytearray(WIN)
        self.mem1 = None
        self.nzcv = 0
        self.fault = 0

    def rd(self, r, sp_ok):
        """Initial register value as (is_addr, value_or_offset)."""
        if r == 31:
            return (True, self.addr.get(31, 0)) if sp_ok else (False, 0)
        if r in self.addr:
            return True, self.addr[r]
        return False, self.x0[r]


def canaries(rng, v):
    for i in range(31):
        v.x0[i] = 0xc0de000000000000 | (i << 40) | rng.getrandbits(32)
    v.nzcv = rng.choice([0, 0x40000000, 0x60000000, 0x90000000, 0xf0000000])
    for i in range(WIN):
        v.mem0[i] = rng.getrandbits(8)


def mem_get(mem, off, size):
    i = off - WIN_LO
    return int.from_bytes(mem[i:i + size], "little")


def mem_put(mem, off, size, val):
    i = off - WIN_LO
    mem[i:i + size] = (val & ((1 << (8 * size)) - 1)).to_bytes(size, "little")


def finish(v, writes):
    """writes: dict reg -> value (reg 31 ignored)."""
    assert v.addr.get(31, 0) <= 0, "%s: the signal frame would overwrite the window" % v.id
    v.x1 = list(v.x0)
    for r in v.addr:
        if r != 31 and r not in writes:
            v.out_addr.add(r)
    for r, val in writes.items():
        if r == 31:
            continue
        v.x1[r] = val & MASK64
        v.out_addr.discard(r)
    if v.mem1 is None:
        v.mem1 = bytearray(v.mem0)


def ref_op(op, size, old, val):
    bits = size * 8
    m = (1 << bits) - 1
    old &= m
    val &= m
    if op == 0:
        return (old + val) & m
    if op == 1:
        return old & ~val & m
    if op == 2:
        return old ^ val
    if op == 3:
        return old | val
    if op == 4:
        return old if sx(old, bits) > sx(val, bits) else val
    if op == 5:
        return old if sx(old, bits) < sx(val, bits) else val
    if op == 6:
        return max(old, val)
    if op == 7:
        return min(old, val)
    return val


def gen_vectors():
    rng = random.Random(20261221)
    V = []
    sizes = [1, 2, 4, 8]
    OPN = ["add", "clr", "eor", "set", "smax", "smin", "umax", "umin", "swp"]
    ORDN = ["", "a", "l", "al"]

    def new(vid, word, fam):
        v = Vec(vid, word, fam)
        canaries(rng, v)
        return v

    # XPACI: canonical values (identity), refused values (fault)
    for d, val in [(30, 0x0000000100004818), (0, 0), (7, 0x00007fffffffffff), (31, None), (16, 0x0000000180000000)]:
        v = new("xpaci.x%d.%x" % (d, val or 0), enc_xpaci(d), "pac")
        if d != 31:
            v.x0[d] = val
        finish(v, {})
        V.append(v)
    for val in [0x0000800000000000, 0x002a000100004818, 0xff00000100004818, 0xffffffffffffffff]:
        v = new("xpaci.refuse.%x" % val, enc_xpaci(5), "pac")
        v.x0[5] = val
        v.fault = 1
        finish(v, {})
        V.append(v)

    # LDAPR all widths, register and SP base, xzr destination, base alias
    for size in sizes:
        for n, t in [(8, 9), (31, 3), (4, 31), (12, 12), (0, 30), (30, 0)]:
            v = new("ldapr.%d.n%d.t%d" % (size, n, t), enc_ldapr(size, n, t), "rcpc")
            # SP must stay 16-byte aligned (arm64 SP alignment check faults the harness) and not above M
            off = rng.randrange(0, 64)
            off = -(off & ~15) if n == 31 else off & ~(size - 1)
            v.addr[n] = off
            if n != 31:
                v.addr[31] = 0
            val = mem_get(v.mem0, off, size)
            finish(v, {} if t == 31 else {t: val})
            V.append(v)
    # the real +0x4824 word
    v = new("ldapr.real_4824", 0xf8bfc109, "rcpc")
    v.addr[8] = 16
    finish(v, {9: mem_get(v.mem0, 16, 8)})
    V.append(v)

    # LDAPUR / STLUR: all opc x widths, imm boundaries, SP and register base
    for size in sizes:
        for opc in range(4):
            if (opc == 2 and size == 8) or (opc == 3 and size >= 4):
                continue
            for base_r, imm in [(3, 0), (3, 1 * size), (3, -size), (3, 255 & ~(size - 1)), (3, -256), (31, -128),
                                (31, 120 & ~(size - 1)), (31, 0), (17, -16 * size)]:
                if imm % size:
                    continue
                t = rng.choice([1, 2, 5, 29, 30, 31])
                if t == base_r:
                    t = 6
                word = enc_rcpc2(size, opc, imm, base_r, t)
                name = ["stlur", "ldapur", "ldapurs64", "ldapurs32"][opc]
                v = new("%s.%d.n%d.imm%d.t%d" % (name, size, base_r, imm, t), word, "rcpc2")
                ea = rng.randrange(-112, 112) & ~(size - 1)
                if base_r == 31:
                    ea = imm      # SP is M
                    v.addr[31] = 0
                else:
                    v.addr[base_r] = ea - imm
                    v.addr[31] = 0
                if opc == 0:
                    val = 0 if t == 31 else v.x0[t]
                    v.mem1 = bytearray(v.mem0)
                    mem_put(v.mem1, ea, size, val)
                    finish(v, {})
                else:
                    raw = mem_get(v.mem0, ea, size)
                    if opc == 1:
                        val = raw
                    elif opc == 2:
                        val = sx(raw, size * 8) & MASK64
                    else:
                        val = sx(raw, size * 8) & 0xffffffff
                    finish(v, {} if t == 31 else {t: val})
                V.append(v)
    # SP base below red zone: refused
    for opc, imm in [(0, -129), (1, -136), (0, -256)]:
        v = new("rcpc2.sp_below_redzone.opc%d.%d" % (opc, imm), enc_rcpc2(8 if imm % 8 == 0 else 1, opc, imm, 31, 4),
                "rcpc2")
        v.addr[31] = 0
        v.fault = 1
        finish(v, {})
        V.append(v)

    # LSE RMW: every op x order x width with boundary operands
    bvals = {1: [0x00, 0x7f, 0x80, 0xff], 2: [0x0000, 0x7fff, 0x8000, 0xffff],
             4: [0, 0x7fffffff, 0x80000000, 0xffffffff], 8: [0, 0x7fffffffffffffff, 0x8000000000000000, MASK64]}
    for size in sizes:
        for op in range(9):
            for order in range(4):
                s, t, n = rng.sample([1, 2, 3, 4, 5, 6, 7, 19, 20, 28, 29, 30], 3)
                old = rng.choice(bvals[size] + [rng.getrandbits(size * 8)])
                val = rng.choice(bvals[size] + [rng.getrandbits(size * 8)])
                word = enc_rmw(size, order & 1, order >> 1, op, s, n, t)
                v = new("rmw.%s%s.%d" % (OPN[op], ORDN[order], size), word, "lse")
                off = (rng.randrange(-96, 96)) & ~(size - 1)
                v.addr[n] = off
                v.addr[31] = 0
                v.x0[s] = (rng.getrandbits(64) & ~((1 << (size * 8)) - 1) | val) if size < 8 else val
                mem_put(v.mem0, off, size, old)
                v.mem1 = bytearray(v.mem0)
                mem_put(v.mem1, off, size, ref_op(op, size, old, val))
                finish(v, {t: old})
                V.append(v)
    # RMW alias and zr forms
    for size in [4, 8]:
        for (s, t, n, tag) in [(1, 1, 2, "rs_eq_rt"), (1, 2, 2, "rt_eq_rn"), (31, 5, 2, "rs_zr"), (4, 31, 2, "st_alias"),
                               (4, 5, 31, "sp_base")]:
            for op in [0, 8, 4]:
                if op == 8 and tag == "st_alias":
                    pass
                word = enc_rmw(size, 0 if tag == "st_alias" else 1, 1, op, s, n, t)
                v = new("rmw.%s.%s.%d" % (tag, OPN[op], size), word, "lse")
                off = 32 if n != 31 else 0
                if n != 31:
                    v.addr[n] = off
                v.addr[31] = 0
                old = rng.getrandbits(size * 8)
                mem_put(v.mem0, off, size, old)
                val = 0 if s == 31 else v.x0[s]
                v.mem1 = bytearray(v.mem0)
                mem_put(v.mem1, off, size, ref_op(op, size, old, val))
                finish(v, {} if t == 31 else {t: old})
                V.append(v)
    # the real +0x48dc word: swpb w9, w9, [x8]
    v = new("swpb.real_48dc", 0x38298109, "lse")
    v.addr[8] = 8
    v.addr[31] = 0
    old = mem_get(v.mem0, 8, 1)
    v.mem1 = bytearray(v.mem0)
    mem_put(v.mem1, 8, 1, v.x0[9])
    finish(v, {9: old})
    V.append(v)

    # CAS: width x order x match, garbage upper bits in Rs, aliases, zr
    for size in sizes:
        for order in range(4):
            for match in (0, 1):
                s, t, n = rng.sample([1, 2, 3, 4, 9, 10, 11, 12, 13, 21, 22, 30], 3)
                word = enc_cas(size, order & 1, order >> 1, s, n, t)
                v = new("cas%s.%d.%s" % (ORDN[order], size, "match" if match else "miss"), word, "lse")
                off = rng.randrange(-96, 96) & ~(size - 1)
                v.addr[n] = off
                v.addr[31] = 0
                old = mem_get(v.mem0, off, size)
                m = (1 << (size * 8)) - 1
                if match:
                    v.x0[s] = (v.x0[s] & ~m) | old
                else:
                    v.x0[s] = (v.x0[s] & ~m) | (old ^ 1)
                v.mem1 = bytearray(v.mem0)
                if match:
                    mem_put(v.mem1, off, size, v.x0[t])
                finish(v, {s: old})
                V.append(v)
    for size in [1, 8]:
        for (s, t, n, tag) in [(3, 3, 2, "rs_eq_rt"), (31, 5, 2, "rs_zr"), (6, 31, 2, "rt_zr"), (4, 5, 31, "sp_base")]:
            word = enc_cas(size, 1, 1, s, n, t)
            v = new("casal.%s.%d" % (tag, size), word, "lse")
            off = 40 if n != 31 else 0
            if n != 31:
                v.addr[n] = off
            v.addr[31] = 0
            m = (1 << (size * 8)) - 1
            if s == 31:
                mem_put(v.mem0, off, size, 0)
            old = mem_get(v.mem0, off, size)
            if s != 31:
                v.x0[s] = (v.x0[s] & ~m) | old     # force match
            v.mem1 = bytearray(v.mem0)
            mem_put(v.mem1, off, size, 0 if t == 31 else v.x0[t])
            finish(v, {} if s == 31 else {s: old})
            V.append(v)

    # misaligned and out-of-range addresses: refused
    for word, n, off, fam in [(enc_ldapr(8, 8, 9), 8, 4, "rcpc"), (enc_rmw(4, 1, 1, 0, 1, 2, 3), 2, 2, "lse"),
                              (enc_cas(2, 1, 1, 1, 2, 3), 2, 1, "lse"), (enc_rcpc2(8, 0, 3, 2, 3), 2, 0, "rcpc2")]:
        v = new("misaligned.%08x" % word, word, fam)
        v.addr[n] = off
        v.addr[31] = 0
        v.fault = 1
        finish(v, {})
        V.append(v)
    v = new("null.ldapr", enc_ldapr(8, 8, 9), "rcpc")
    v.x0[8] = 0
    v.addr[31] = 0
    v.fault = 1
    finish(v, {})
    V.append(v)
    # unknown and gated words: forwarded to the prior handler
    for word, tag, fam in [(0x00000000, "udf", "unknown"), (0x48207c82, "casp", "lse"), (0xdac147e5, "xpacd", "pac"),
                           (0xdac10fe5, "pacdb", "pac")]:
        v = new("unknown.%s" % tag, word, fam)
        v.addr[31] = 0
        v.fault = 1
        finish(v, {})
        V.append(v)
    for v in V:
        v.addr.setdefault(31, 0)
        assert v.addr[31] % 16 == 0, "%s: test SP not 16-byte aligned" % v.id
    return V


def harness(i, word):
    L = []
    a = L.append
    lbl = "_vh_%d" % i
    a("\t.p2align 2\n\t.globl %s\n%s:" % (lbl, lbl))
    a("\tsub sp, sp, #176")
    for k, (r1, r2) in enumerate([(19, 20), (21, 22), (23, 24), (25, 26), (27, 28), (29, 30)]):
        a("\tstp x%d, x%d, [sp, #%d]" % (r1, r2, 16 * k))
    for k, (r1, r2) in enumerate([(8, 9), (10, 11), (12, 13), (14, 15)]):
        a("\tstp d%d, d%d, [sp, #%d]" % (r1, r2, 96 + 16 * k))
    a("\tadrp x1, _vh_saved@PAGE\n\tadd x1, x1, _vh_saved@PAGEOFF")
    a("\tstr x0, [x1]\n\tmov x2, sp\n\tstr x2, [x1, #8]")
    a("\tadd x2, x0, #272")
    for q in range(0, 32, 2):
        a("\tldp q%d, q%d, [x2], #32" % (q, q + 1))
    a("\tldr x2, [x0, #256]\n\tmsr nzcv, x2")
    a("\tldr x2, [x0, #248]\n\tmov sp, x2")
    for r in range(1, 29, 2):
        a("\tldp x%d, x%d, [x0, #%d]" % (r, r + 1, 8 * r))
    a("\tldp x29, x30, [x0, #232]")
    a("\tldr x0, [x0]")
    a("\t.inst 0x%08x" % word)
    a("\tstp x0, x1, [sp, #-512]")
    a("\tadrp x0, _vh_saved@PAGE\n\tadd x0, x0, _vh_saved@PAGEOFF\n\tldr x0, [x0]")
    for r in range(2, 30, 2):
        a("\tstp x%d, x%d, [x0, #%d]" % (r, r + 1, 8 * r))
    a("\tstr x30, [x0, #240]")
    a("\tldp x2, x3, [sp, #-512]\n\tstp x2, x3, [x0]")
    a("\tmov x2, sp\n\tstr x2, [x0, #248]")
    a("\tmrs x2, nzcv\n\tstr x2, [x0, #256]")
    a("\tadd x2, x0, #272")
    for q in range(0, 32, 2):
        a("\tstp q%d, q%d, [x2], #32" % (q, q + 1))
    a("\tadrp x1, _vh_saved@PAGE\n\tadd x1, x1, _vh_saved@PAGEOFF\n\tldr x2, [x1, #8]\n\tmov sp, x2")
    for k, (r1, r2) in enumerate([(19, 20), (21, 22), (23, 24), (25, 26), (27, 28), (29, 30)]):
        a("\tldp x%d, x%d, [sp, #%d]" % (r1, r2, 16 * k))
    for k, (r1, r2) in enumerate([(8, 9), (10, 11), (12, 13), (14, 15)]):
        a("\tldp d%d, d%d, [sp, #%d]" % (r1, r2, 96 + 16 * k))
    a("\tadd sp, sp, #176\n\tret")
    return "\n".join(L) + "\n"


def cbytes(b):
    return "{" + ",".join("0x%02x" % x for x in b) + "}"


def main(out):
    V = gen_vectors()
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "vectors.S.tmp"), "w") as f:
        f.write("// generated by tests/memory/fixture/gen.py - do not edit\n\t.text\n")
        for i, v in enumerate(V):
            f.write(harness(i, v.word))
        f.write("\t.data\n\t.p2align 3\n\t.globl _vh_saved\n_vh_saved:\n\t.quad 0, 0\n")
    with open(os.path.join(out, "vectors.h.tmp"), "w") as f:
        f.write("/* generated by tests/memory/fixture/gen.py - do not edit */\n")
        f.write("#define NVEC %d\n#define VWIN %d\n#define VWIN_LO (%d)\n" % (len(V), WIN, WIN_LO))
        f.write("#ifndef VEC_HOST\n")
        for i in range(len(V)):
            f.write("extern void vh_%d(struct hregs *) __asm__(\"_vh_%d\");\n" % (i, i))
        f.write("#define VH(i) vh_##i\n#else\n#define VH(i) 0\n#endif\n")
        f.write("static const struct vec VECS[NVEC] = {\n")
        for i, v in enumerate(V):
            amask = sum(1 << r for r in v.addr)
            offs = ",".join(str(v.addr.get(r, 0)) for r in range(32))
            omask = sum(1 << r for r in v.out_addr)
            f.write('{"%s", "%s", 0x%08xu, VH(%d), 0x%xu, {%s}, {%s}, {%s}, 0x%xu, %s, %s, 0x%08xu, %d},\n' % (
                v.id, v.family, v.word, i, amask, offs, ",".join("0x%xull" % x for x in v.x0),
                ",".join("0x%xull" % x for x in v.x1), omask, cbytes(v.mem0), cbytes(v.mem1), v.nzcv, v.fault))
        f.write("};\n")
    os.replace(os.path.join(out, "vectors.S.tmp"), os.path.join(out, "vectors.S"))
    os.replace(os.path.join(out, "vectors.h.tmp"), os.path.join(out, "vectors.h"))
    print("%d vectors (%d expected faults)" % (len(V), sum(v.fault for v in V)))


if __name__ == "__main__":
    main(sys.argv[1])
