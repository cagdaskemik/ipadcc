"""Independent A64 decoder for the post-v8.0 families in the census.

Derived from the Arm ARM encoding tables, not from llvm-mc and not from either emitter. `decode(word)` returns
None (not one of our families) or a dict {family, mnemonic, fields, regs} where `regs` is the operand register
order that llvm-mc prints (used for a textual cross-check) as (bank, number) pairs; number 31 = zr/sp per encoding.
Word is authoritative; the llvm text is only cross-checked.
"""
import re, struct

ORD = {(0, 0): "none", (1, 0): "a", (0, 1): "l", (1, 1): "al"}
SZ = {0: "b", 1: "h", 2: "", 3: ""}
LDOP = ["add", "clr", "eor", "set", "smax", "smin", "umax", "umin"]


def bits(w, hi, lo):
    return (w >> lo) & ((1 << (hi - lo + 1)) - 1)


def sext(v, n):
    return v - (1 << n) if v & (1 << (n - 1)) else v


def _r(bank, n):
    return (bank, n)


def decode(w):
    rd, rn, rm = w & 31, bits(w, 9, 5), bits(w, 20, 16)
    size = bits(w, 31, 30)
    # --- LSE: CAS / CASP ------------------------------------------------------------------------------
    if w & 0x3fa07c00 == 0x08a07c00:  # CAS{A}{L}{B,H}
        L, o0 = bits(w, 22, 22), bits(w, 15, 15)
        rs = rm
        mn = "cas" + ("a" if L else "") + ("l" if o0 else "") + SZ[size]
        bank = "x" if size == 3 else "w"
        return dict(family="lse", mnemonic=mn, regs=[_r(bank, rs), _r(bank, rd), _r("xsp", rn)],
                    fields=dict(op="cas", rs=rs, rt=rd, rn=rn, width=8 << size, order=ORD[(L, o0)]))
    if w & 0xbfa07c00 == 0x08207c00:  # CASP{A}{L}
        L, o0 = bits(w, 22, 22), bits(w, 15, 15)
        sz = bits(w, 30, 30)
        bank = "x" if sz else "w"
        mn = "casp" + ("a" if L else "") + ("l" if o0 else "")
        return dict(family="lse", mnemonic=mn,
                    regs=[_r(bank, rm), _r(bank, rm + 1), _r(bank, rd), _r(bank, rd + 1), _r("xsp", rn)],
                    fields=dict(op="casp", rs=rm, rt=rd, rn=rn, width=32 << sz, order=ORD[(L, o0)]),
                    invalid=(rm & 1) or (rd & 1))
    # --- LSE LD<op>/SWP and RCpc LDAPR (same encoding class) -------------------------------------------
    if w & 0x3f200c00 == 0x38200000:
        A, R, o3, opc = bits(w, 23, 23), bits(w, 22, 22), bits(w, 15, 15), bits(w, 14, 12)
        bank = "x" if size == 3 else "w"
        if o3 == 1 and opc == 0b100 and A == 1 and R == 0 and rm == 31:
            return dict(family="rcpc", mnemonic="ldapr" + SZ[size], regs=[_r(bank, rd), _r("xsp", rn)],
                        fields=dict(op="ldapr", rt=rd, rn=rn, width=8 << size, order="a"))
        if o3 == 0:
            op = LDOP[opc]
        elif opc == 0:
            op = "swp"
        else:
            return None  # other o3=1 encodings: unallocated/unrelated
        mn = ("swp" if op == "swp" else "ld" + op) + ("a" if A else "") + ("l" if R else "") + SZ[size]
        return dict(family="lse", mnemonic=mn, regs=[_r(bank, rm), _r(bank, rd), _r("xsp", rn)],
                    fields=dict(op=op, rs=rm, rt=rd, rn=rn, width=8 << size, order=ORD[(A, R)]))
    # --- RCpc2 LDAPUR/STLUR ---------------------------------------------------------------------------
    if w & 0x3f200c00 == 0x19000000:
        opc = bits(w, 23, 22)
        imm = sext(bits(w, 20, 12), 9)
        if opc == 0:
            mn, op, bank, sign = "stlur" + SZ[size], "stlur", ("x" if size == 3 else "w"), False
            dw = 8 << size
        elif opc == 1:
            mn, op, bank, sign = "ldapur" + SZ[size], "ldapur", ("x" if size == 3 else "w"), False
            dw = 64 if size == 3 else 32
        elif opc == 2:
            if size == 3:
                return None  # PRFUM-like slot, unallocated in RCpc2
            mn, op, bank, sign = "ldapurs" + ("w" if size == 2 else SZ[size]), "ldapurs", "x", True
            dw = 64
        else:
            if size >= 2:
                return None
            mn, op, bank, sign = "ldapurs" + SZ[size], "ldapurs", "w", True
            dw = 32
        return dict(family="rcpc2", mnemonic=mn, regs=[_r(bank, rd), _r("xsp", rn)], imm=imm,
                    fields=dict(op=op, rt=rd, rn=rn, width=8 << size, imm=imm,
                                order="l" if opc == 0 else "a", signed=sign, dest_width=dw))
    # --- PAC XPACI/XPACD ------------------------------------------------------------------------------
    if w & 0xffffffe0 == 0xdac143e0:
        return dict(family="pac", mnemonic="xpaci", regs=[_r("x", rd)], fields=dict(op="xpaci", rd=rd))
    if w & 0xffffffe0 == 0xdac147e0:
        return dict(family="pac", mnemonic="xpacd", regs=[_r("x", rd)], fields=dict(op="xpacd", rd=rd))
    # --- FJCVTZS --------------------------------------------------------------------------------------
    if w & 0xfffffc00 == 0x1e7e0000:
        return dict(family="fjcvtzs", mnemonic="fjcvtzs", regs=[_r("w", rd), _r("d", rn)],
                    fields=dict(rd=rd, rn=rn, width=32))
    # --- FRINT32/64 Z/X scalar and vector -------------------------------------------------------------
    if w & 0xffbe7c00 == 0x1e284000:
        ft, op = bits(w, 22, 22), bits(w, 16, 15)
        mn = ["frint32z", "frint32x", "frint64z", "frint64x"][op]
        bank = "d" if ft else "s"
        return dict(family="frint", mnemonic=mn, regs=[_r(bank, rd), _r(bank, rn)],
                    fields=dict(rd=rd, rn=rn, width=32 if op < 2 else 64, mode="z" if op in (0, 2) else "x",
                                esize=64 if ft else 32, lanes=1))
    if w & 0x9fbefc00 == 0x0e21e800:
        # FRINT32Z/64Z (U=0) and 32X/64X (U=1) vector: 0 Q U 01110 0 sz 10000 1111 op 10 Rn Rd
        Q, U, sz, op = bits(w, 30, 30), bits(w, 29, 29), bits(w, 22, 22), bits(w, 12, 12)
        if sz == 1 and Q == 0:
            return None
        mn = "frint" + ("64" if op else "32") + ("x" if U else "z")
        arr = ("2d" if sz else ("4s" if Q else "2s"))
        return dict(family="frint", mnemonic=mn, regs=[_r("v", rd), _r("v", rn)], arr=[arr, arr],
                    fields=dict(rd=rd, rn=rn, width=64 if op else 32, mode="x" if U else "z",
                                esize=64 if sz else 32, lanes=(2 if sz else (4 if Q else 2))))
    # --- CRC32 ----------------------------------------------------------------------------------------
    if w & 0x7fe0e000 == 0x1ac04000:
        sf, C, sz = bits(w, 31, 31), bits(w, 12, 12), bits(w, 11, 10)
        if (sz == 3) != bool(sf):
            return None
        mn = "crc32" + ("c" if C else "") + "bhwx"[sz]
        return dict(family="crc", mnemonic=mn, regs=[_r("w", rd), _r("w", rn), _r("x" if sz == 3 else "w", rm)],
                    fields=dict(rd=rd, rn=rn, rm=rm, width=8 << sz, poly="crc32c" if C else "crc32"))
    # --- Dot product ----------------------------------------------------------------------------------
    if w & 0x9fe0fc00 == 0x0e809400:
        Q, U = bits(w, 30, 30), bits(w, 29, 29)
        return dict(family="dot", mnemonic="udot" if U else "sdot", regs=[_r("v", rd), _r("v", rn), _r("v", rm)],
                    arr=["4s" if Q else "2s", "16b" if Q else "8b", "16b" if Q else "8b"],
                    fields=dict(rd=rd, rn=rn, rm=rm, width=32, lanes=4 if Q else 2, signed=not U))
    if w & 0x9fc0f400 == 0x0f80e000:
        Q, U, L, M, H = bits(w, 30, 30), bits(w, 29, 29), bits(w, 21, 21), bits(w, 20, 20), bits(w, 11, 11)
        m = bits(w, 19, 16) | (M << 4)
        return dict(family="dot", mnemonic="udot" if U else "sdot", regs=[_r("v", rd), _r("v", rn), _r("v", m)],
                    arr=["4s" if Q else "2s", "16b" if Q else "8b", "4b"], index=(H << 1) | L,
                    fields=dict(rd=rd, rn=rn, rm=m, width=32, lanes=4 if Q else 2, signed=not U, index=(H << 1) | L))
    # --- SHA3 / SHA512 --------------------------------------------------------------------------------
    if w & 0xffc08000 == 0xce000000:
        ra = bits(w, 14, 10)
        mn = "bcax" if bits(w, 21, 21) else "eor3"
        return dict(family="sha3", mnemonic=mn, regs=[_r("v", rd), _r("v", rn), _r("v", rm), _r("v", ra)],
                    arr=["16b"] * 4, fields=dict(rd=rd, rn=rn, rm=rm, ra=ra, width=128))
    if w & 0xffe0f000 == 0xce608000:
        o = bits(w, 11, 10)
        if o == 3:
            return dict(family="sha3", mnemonic="rax1", regs=[_r("v", rd), _r("v", rn), _r("v", rm)],
                        arr=["2d"] * 3, fields=dict(rd=rd, rn=rn, rm=rm, width=64, lanes=2))
        mn = ["sha512h", "sha512h2", "sha512su1"][o]
        if o < 2:
            return dict(family="sha512", mnemonic=mn, regs=[_r("q", rd), _r("q", rn), _r("v", rm)],
                        arr=[None, None, "2d"], fields=dict(rd=rd, rn=rn, rm=rm, width=64, lanes=2))
        return dict(family="sha512", mnemonic=mn, regs=[_r("v", rd), _r("v", rn), _r("v", rm)],
                    arr=["2d"] * 3, fields=dict(rd=rd, rn=rn, rm=rm, width=64, lanes=2))
    if w & 0xfffffc00 == 0xcec08000:
        return dict(family="sha512", mnemonic="sha512su0", regs=[_r("v", rd), _r("v", rn)], arr=["2d"] * 2,
                    fields=dict(rd=rd, rn=rn, width=64, lanes=2))
    if w & 0xffe00000 == 0xce800000:
        imm = bits(w, 15, 10)
        return dict(family="sha3", mnemonic="xar", regs=[_r("v", rd), _r("v", rn), _r("v", rm)], imm=imm,
                    arr=["2d"] * 3, fields=dict(rd=rd, rn=rn, rm=rm, imm=imm, width=64, lanes=2))
    # --- FP16 -----------------------------------------------------------------------------------------
    return _fp16(w, rd, rn, rm)


def fp16_imm8(imm8):
    """VFPExpandImm for binary16 → (bits16, float)."""
    a, b, cd, efgh = imm8 >> 7, (imm8 >> 6) & 1, (imm8 >> 4) & 3, imm8 & 15
    exp = ((b ^ 1) << 4) | ((b * 3) << 2) | cd
    h = (a << 15) | (exp << 10) | (efgh << 6)
    return h, struct.unpack("<e", struct.pack("<H", h))[0]


def _fp16(w, rd, rn, rm):
    Q = bits(w, 30, 30)
    arr = "8h" if Q else "4h"
    if w & 0xffe0fc1f in (0x1ee02000, 0x1ee02010):  # FCMP/FCMPE Hn,Hm
        e = bits(w, 4, 4)
        return dict(family="fp16", mnemonic="fcmpe" if e else "fcmp", regs=[_r("h", rn), _r("h", rm)],
                    fields=dict(rn=rn, rm=rm, width=16, signaling=bool(e)))
    if w & 0xffe0fc1f in (0x1ee02008, 0x1ee02018):  # FCMP/FCMPE Hn,#0.0
        if rm != 0:
            return None
        e = bits(w, 4, 4)
        return dict(family="fp16", mnemonic="fcmpe" if e else "fcmp", regs=[_r("h", rn)], zero=True,
                    fields=dict(rn=rn, width=16, zero=True, signaling=bool(e)))
    if w & 0xffe00c00 == 0x1ee00c00:  # FCSEL Hd,Hn,Hm,cond
        cond = bits(w, 15, 12)
        return dict(family="fp16", mnemonic="fcsel", regs=[_r("h", rd), _r("h", rn), _r("h", rm)], cond=cond,
                    fields=dict(rd=rd, rn=rn, rm=rm, width=16, cond=cond))
    if w & 0xbfe0fc00 == 0x0e402400:
        return dict(family="fp16", mnemonic="fcmeq", regs=[_r("v", rd), _r("v", rn), _r("v", rm)], arr=[arr] * 3,
                    fields=dict(rd=rd, rn=rn, rm=rm, width=16, lanes=8 if Q else 4))
    if w & 0xbffffc00 == 0x2ef8f800:
        return dict(family="fp16", mnemonic="fneg", regs=[_r("v", rd), _r("v", rn)], arr=[arr] * 2,
                    fields=dict(rd=rd, rn=rn, width=16, lanes=8 if Q else 4))
    if w & 0x7ffffc00 == 0x1ef80000:  # FCVTZS Wd/Xd, Hn
        sf = bits(w, 31, 31)
        return dict(family="fp16", mnemonic="fcvtzs", regs=[_r("x" if sf else "w", rd), _r("h", rn)],
                    fields=dict(rd=rd, rn=rn, width=64 if sf else 32, esize=16))
    if w & 0x7ffffc00 == 0x1ef90000:  # FCVTZU Wd/Xd, Hn
        sf = bits(w, 31, 31)
        return dict(family="fp16", mnemonic="fcvtzu", regs=[_r("x" if sf else "w", rd), _r("h", rn)],
                    fields=dict(rd=rd, rn=rn, width=64 if sf else 32, esize=16))
    if w & 0x7ffefc00 == 0x1ee20000:  # SCVTF/UCVTF Hd, Wn/Xn
        sf, U = bits(w, 31, 31), bits(w, 16, 16)
        return dict(family="fp16", mnemonic="ucvtf" if U else "scvtf", regs=[_r("h", rd), _r("x" if sf else "w", rn)],
                    fields=dict(rd=rd, rn=rn, width=64 if sf else 32, esize=16, signed=not U))
    if w & 0x7ffefc00 == 0x1ee60000:  # FMOV Wd/Xd,Hn (op 110) / FMOV Hd,Wn/Xn (op 111)
        sf, toh = bits(w, 31, 31), bits(w, 16, 16)
        g = _r("x" if sf else "w", rn if toh else rd)
        h = _r("h", rd if toh else rn)
        return dict(family="fp16", mnemonic="fmov", regs=[h, g] if toh else [g, h],
                    fields=dict(rd=rd, rn=rn, width=64 if sf else 32, esize=16, dir="g2h" if toh else "h2g"))
    if w & 0xdffffc00 == 0x5e79d800:  # SCVTF/UCVTF Hd,Hn (scalar SIMD)
        U = bits(w, 29, 29)
        return dict(family="fp16", mnemonic="ucvtf" if U else "scvtf", regs=[_r("h", rd), _r("h", rn)],
                    fields=dict(rd=rd, rn=rn, width=16, esize=16, signed=not U))
    if w & 0x9ffffc00 == 0x0e79d800:  # SCVTF/UCVTF vector half
        U = bits(w, 29, 29)
        return dict(family="fp16", mnemonic="ucvtf" if U else "scvtf", regs=[_r("v", rd), _r("v", rn)], arr=[arr] * 2,
                    fields=dict(rd=rd, rn=rn, width=16, esize=16, lanes=8 if Q else 4, signed=not U))
    if w & 0xbff8fc00 == 0x0f00fc00:  # FMOV Vd.<4h|8h>, #imm
        imm8 = (bits(w, 18, 16) << 5) | bits(w, 9, 5)
        hb, val = fp16_imm8(imm8)
        return dict(family="fp16", mnemonic="fmov", regs=[_r("v", rd)], arr=[arr], fimm=val,
                    fields=dict(rd=rd, width=16, lanes=8 if Q else 4, imm=hb))
    if w & 0xffe01fe0 == 0x1ee01000:  # FMOV Hd, #imm (scalar)
        imm8 = bits(w, 20, 13)
        hb, val = fp16_imm8(imm8)
        return dict(family="fp16", mnemonic="fmov", regs=[_r("h", rd)], fimm=val,
                    fields=dict(rd=rd, width=16, imm=hb))
    return None


# ------------------------------------------------------------------------------------------------------
# Textual cross-check against llvm-mc operand text
_TOK = re.compile(r"\b(?:(wzr|xzr|wsp|sp)|([wxhsdqbv])(\d+)(?:\.(\d+[bhsd]|[bhsd]))?)\b")


def parse_regs(ops):
    out = []
    for m in _TOK.finditer(ops.split("//")[0]):
        if m.group(1):
            out.append((m.group(1)[0] if m.group(1) != "sp" else "x", 31, None, m.group(1)))
        else:
            out.append((m.group(2), int(m.group(3)), m.group(4), None))
    return out


def crosscheck(d, mnemonic, ops):
    """Return list of mismatch strings (empty = consistent)."""
    errs = []
    if d["mnemonic"] != mnemonic:
        # LLVM prints ST<op> aliases when Rt = zr and no acquire; accept the alias as the same instruction.
        f = d["fields"]
        alias = d["family"] == "lse" and f["op"] in LDOP and f["rt"] == 31 and f["order"] in ("none", "l") \
            and mnemonic == "st" + f["op"] + ("l" if f["order"] == "l" else "") + {8: "b", 16: "h"}.get(f["width"], "")
        if not alias:
            errs.append(f"mnemonic {mnemonic}!={d['mnemonic']}")
    got = parse_regs(ops)
    want = d["regs"]
    if len(got) != len(want):
        errs.append(f"nregs {len(got)}!={len(want)}")
        return errs
    for i, ((gb, gn, garr, gname), (wb, wn)) in enumerate(zip(got, want)):
        if wb == "xsp":
            ok = (gb == "x" and gn == wn) and (wn != 31 or gname == "sp")
        else:
            ok = gb == wb and gn == wn and (wn != 31 or gname in (None, wb + "zr", "wzr", "xzr") or wb in "vqhsdb")
        if ok and d.get("arr") and d["arr"][i] is not None and garr != d["arr"][i]:
            ok = False
        if not ok:
            errs.append(f"reg{i} {gb}{gn}{'.' + garr if garr else ''}!={wb}{wn}")
    if "imm" in d and d["family"] in ("rcpc2", "sha3"):
        m = re.search(r"#(-?(?:0x[0-9a-f]+|\d+))", ops)
        v = int(m.group(1), 0) if m else 0
        if v != d["imm"]:
            errs.append(f"imm {v}!={d['imm']}")
    if "fimm" in d:
        m = re.search(r"#(-?[0-9.e+]+)", ops)
        if not m or float(m.group(1)) != d["fimm"]:
            errs.append(f"fimm {m.group(1) if m else None}!={d['fimm']}")
    if d.get("zero"):
        if not re.search(r"#0\.0\b", ops):
            errs.append("expected #0.0")
    if "cond" in d:
        conds = ["eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"]
        c = ops.rsplit(",", 1)[-1].strip()
        if c != conds[d["cond"]] and not (d["cond"] == 2 and c == "cs") and not (d["cond"] == 3 and c == "cc"):
            errs.append(f"cond {c}!={conds[d['cond']]}")
    return errs
