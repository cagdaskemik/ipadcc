"""ARMv8.0 replacements for LSE atomics, RCpc loads/stores and XPACI.

describe(site) is a pure function of the site and returns one of
  {"action": "inline", "word", "rule"}                      one replacement word
  {"action": "stub", "words", "fixups", "helpers", "rule"}  the site becomes `B stub`
  {"action": "block", "rule"}                               no replacement, the word stays

  * Every register is live except the encoded outputs, x16/x17, FP and LR included. x18, x29 and x30
    are never scratch.
  * Scratch registers are saved in a frame below the 128-byte Darwin red zone and SP is restored
    exactly. SP-relative targets below SP-128 are blocked, so an access can't overlap the spill area.
    Operand registers keep their values until the architectural write, and saved values stay above SP
    where a conservative GC scan sees them.
  * NZCV is preserved: CAS compares with EOR/CBNZ, min/max save it around the loop.
  * Between LDXR and STXR there is only register data processing.
  * Ordering is never weaker than the original: LDAPR/LDAPUR -> LDAR, STLUR -> STLR, <op>A -> LDAXR,
    <op>L -> STLXR, <op>AL -> both plus DMB ISH, which makes the pair as strong as one AL atomic.
    A CAS mismatch loads with the same acquire, then CLREX, and writes nothing.
  * Misaligned or unmapped addresses fault in the stub as they would at the site.
  * XPACI is the identity when bits 63..47 are zero, because this chip has no pointer authentication.
    Anything else runs UDF, so the SIGILL handler records it and stops. Never a guess.
"""
from tools.a64 import NOP, SP, ZR, Asm
from tools.memory.classify import MEMORY_FAMILIES, classify
from tools.memory.decode import decode

WIDTH = {1: "b", 2: "h", 4: "w", 8: "x"}
RED_ZONE = 128
XPACI_CANON_BITS = 47
XPACI_STOP = 0x1a47         # UDF immediate
# scratch preference: caller-saved temporaries first; never x18/x29/x30
SCRATCH = [9, 10, 11, 12, 13, 14, 15, 16, 17, 0, 1, 2, 3, 4, 5, 6, 7, 8,
           19, 20, 21, 22, 23, 24, 25, 26, 27, 28]


def _word(site):
    w = site.get("word")
    if isinstance(w, str):
        w = int(w, 16)
    if not isinstance(w, int) or not 0 <= w <= 0xffffffff:
        raise ValueError("site word missing or invalid: %r" % (site.get("word"),))
    return w


# ---------------------------------------------------------------- frames

def _offset(a, rd, rn, imm):
    if imm >= 0:
        a.add_imm(rd, rn, imm)
    else:
        a.sub_imm(rd, rn, -imm)


class _Frame:
    """Scratch registers saved below the red zone; SP restored exactly."""

    def __init__(self, a, n, avoid):
        self.a = a
        self.regs = [r for r in SCRATCH if r not in avoid][:n]
        assert len(self.regs) == n
        self.size = RED_ZONE + 16 * ((n + 1) // 2)

    def push(self):
        a = self.a
        a.sub_imm(SP, SP, self.size)
        self._pairs(a.stp, a.str)
        return self.regs

    def pop(self):
        a = self.a
        self._pairs(a.ldp, a.ldr)
        a.add_imm(SP, SP, self.size)

    def _pairs(self, pair, one):
        r = self.regs
        for i in range(0, len(r) - 1, 2):
            pair(r[i], r[i + 1], SP, 8 * i)
        if len(r) % 2:
            one(r[-1], SP, 8 * (len(r) - 1))

    def base(self, rn, tmp, imm=0):
        """tmp = original value of base register rn (SP-aware) + imm."""
        _offset(self.a, tmp, rn, self.size + imm if rn == SP else imm)


def _stub(a, rule):
    a.finish()
    assert a.fixups and a.fixups[-1] == [len(a.words) - 1, "B", "resume"]
    return {"action": "stub", "words": list(a.words), "fixups": [list(f) for f in a.fixups],
            "helpers": {}, "rule": rule}


# ---------------------------------------------------------------- PAC

def _xpaci(d):
    rd = d["rt"]
    if rd == ZR:
        return {"action": "inline", "word": NOP, "rule": "pac.xpaci.zr"}
    a = Asm()
    f = _Frame(a, 1, {rd})
    (s,) = f.push()
    a.lsr_imm(s, rd, XPACI_CANON_BITS)
    a.cbnz(s, ".slow")
    f.pop()
    a.b("resume")
    a.label(".slow")
    f.pop()
    a.udf(XPACI_STOP)     # possibly signed/tagged: stop with evidence
    a.b("resume")         # unreachable; keeps every exit an explicit B resume
    return _stub(a, "pac.xpaci.canon")


# ---------------------------------------------------------------- RCpc / RCpc2

def _ldapr(d):
    w = WIDTH[d["size"]]
    a = Asm()
    a.ldar(d["size"], d["rt"], d["rn"])
    return {"action": "inline", "word": a.words[0], "rule": "rcpc.ldapr.%s.ldar" % w}


def _sxt(a, d, rt):
    if d["sext"] and rt != ZR:
        a.sbfx(rt, rt, 0, 8 * d["size"], sf=int(d["sext"] == 64))


def _ldapur(d):
    size, rt, rn, imm, sext = d["size"], d["rt"], d["rn"], d["imm"], d["sext"]
    w = WIDTH[size]
    name = "rcpc2.ldapur%s.%s" % ("s%d" % sext if sext else "", w)
    a = Asm()
    if imm == 0:
        a.ldar(size, rt, rn)
        if not sext or rt == ZR:
            return {"action": "inline", "word": a.words[0], "rule": name + ".ldar"}
        _sxt(a, d, rt)
        a.b("resume")
        return _stub(a, name + ".sxt")
    if rt != ZR and rt != rn:
        _offset(a, rt, rn, imm)          # Rt is overwritten by the load; base intact
        a.ldar(size, rt, rt)
        _sxt(a, d, rt)
        a.b("resume")
        return _stub(a, name + ".addr")
    f = _Frame(a, 1, {rt, rn})
    (t,) = f.push()
    f.base(rn, t, imm)
    if rt == ZR:
        a.ldar(size, ZR, t)
        f.pop()
    else:                                # rt == rn: write Rt only with the load
        a.ldar(size, t, t)
        _sxt(a, d, t)
        a.mov(rt, t)
        f.pop()
    a.b("resume")
    return _stub(a, name + ".frame")


def _stlur(d):
    size, rt, rn, imm = d["size"], d["rt"], d["rn"], d["imm"]
    w = WIDTH[size]
    a = Asm()
    if imm == 0:
        a.stlr(size, rt, rn)
        return {"action": "inline", "word": a.words[0], "rule": "rcpc2.stlur.%s.stlr" % w}
    f = _Frame(a, 1, {rt, rn})
    (t,) = f.push()
    f.base(rn, t, imm)
    a.stlr(size, rt, t)
    f.pop()
    a.b("resume")
    return _stub(a, "rcpc2.stlur.%s.frame" % w)


# ---------------------------------------------------------------- LSE

def _rmw(d):
    size, op, order, rs, rt, rn = d["size"], d["op"], d["order"], d["rs"], d["rt"], d["rn"]
    sf = int(size == 8)
    acq, rel = order in ("a", "al"), order in ("l", "al")
    minmax = op in ("smax", "smin", "umax", "umin")
    names = ["old", "st"] + ([] if op == "swp" else ["new"]) + (["addr"] if rn == SP else []) + \
        (["nzcv"] if minmax else [])
    a = Asm()
    f = _Frame(a, len(names), {rs, rt, rn})
    R = dict(zip(names, f.push()))
    o, s = R["old"], R["st"]
    base = R.get("addr", rn)
    if rn == SP:
        f.base(SP, base)
    if minmax:
        a.mrs_nzcv(R["nzcv"])
    a.label(".retry")
    a.ldxr(size, o, base, acq)
    if op == "swp":
        val = rs
    else:
        n = R["new"]
        val = n
        if op == "add":
            a.add(n, o, rs, sf)
        elif op == "clr":
            a.logic("bic", n, o, rs, sf)
        elif op == "eor":
            a.logic("eor", n, o, rs, sf)
        elif op == "set":
            a.logic("orr", n, o, rs, sf)
        else:
            cond = {"smax": "gt", "smin": "lt", "umax": "hi", "umin": "lo"}[op]
            if size < 4 and op[0] == "s":
                a.sbfx(s, o, 0, 8 * size, sf=0)       # s is free until ST{L}XR
                a.sbfx(n, rs, 0, 8 * size, sf=0)
                a.cmp(s, n, sf=0)
                a.csel(n, s, n, cond, sf=0)
            elif size < 4:
                a.ubfx(n, rs, 0, 8 * size, sf=0)
                a.cmp(o, n, sf=0)
                a.csel(n, o, n, cond, sf=0)
            else:
                a.cmp(o, rs, sf)
                a.csel(n, o, rs, cond, sf)
    a.stxr(size, s, val, base, rel)
    a.cbnz(s, ".retry", sf=0)
    if acq and rel:
        a.dmb_ish()
    if minmax:
        a.msr_nzcv(R["nzcv"])
    if rt != ZR:
        a.mov(rt, o)                     # LD{A}XR already zero-extended at width
    f.pop()
    a.b("resume")
    return _stub(a, "lse.%s.%s.%s.llsc%s" % (op, order, WIDTH[size], ".dmb" if acq and rel else ""))


def _cas(d):
    size, order, rs, rt, rn = d["size"], d["order"], d["rs"], d["rt"], d["rn"]
    sf = int(size == 8)
    acq, rel = order in ("a", "al"), order in ("l", "al")
    names = ["old", "tmp"] + (["addr"] if rn == SP else [])
    a = Asm()
    f = _Frame(a, len(names), {rs, rt, rn})
    R = dict(zip(names, f.push()))
    o, t = R["old"], R["tmp"]
    base = R.get("addr", rn)
    if rn == SP:
        f.base(SP, base)
    a.label(".retry")
    a.ldxr(size, o, base, acq)
    a.logic("eor", t, o, rs, sf)                 # compare at width without touching NZCV
    if size < 4:
        a.ubfx(t, t, 0, 8 * size, sf=0)
    a.cbnz(t, ".miss", sf)
    a.stxr(size, t, rt, base, rel)
    a.cbnz(t, ".retry", sf=0)
    if acq and rel:
        a.dmb_ish()
    a.b(".done")
    a.label(".miss")
    a.clrex()
    a.label(".done")
    if rs != ZR:
        a.mov(rs, o)
    f.pop()
    a.b("resume")
    return _stub(a, "lse.cas.%s.%s.llsc%s" % (order, WIDTH[size], ".dmb" if acq and rel else ""))


EMIT = {"xpaci": _xpaci, "ldapr": _ldapr, "ldapur": _ldapur, "stlur": _stlur, "rmw": _rmw, "cas": _cas}


def describe(site):
    word = _word(site)
    fam = classify(word)
    declared = site.get("family", fam)
    if declared not in MEMORY_FAMILIES and fam not in MEMORY_FAMILIES:
        return {"action": "block", "rule": "memory.unowned-family"}
    if declared != fam:
        return {"action": "block", "rule": "memory.word-mismatch"}
    if site.get("kind", "code") != "code":
        return {"action": "block", "rule": "memory.not-code"}
    d = decode(word)
    if d is None:
        if fam == "pac":
            return {"action": "block", "rule": "pac.unsupported"}
        if (word & 0xbfa07c00) == 0x08207c00:
            return {"action": "block", "rule": "lse.casp.gated"}
        return {"action": "block", "rule": "lse.unallocated"}
    if d["kind"] in ("ldapur", "stlur") and d["rn"] == SP and d["imm"] < -RED_ZONE:
        return {"action": "block", "rule": "rcpc2.sp-below-redzone"}
    return EMIT[d["kind"]](d)
