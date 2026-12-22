"""decode(word) -> {"family", "form", "fields"} for the numeric families, or None.

A second implementation of the decoders in shim/numeric, kept separate on purpose: the stubs and the
trap handler must accept the same words, and tests/numeric/test_emit.py compares them.
"""


def _b(w, hi, lo):
    return (w >> lo) & ((1 << (hi - lo + 1)) - 1)


def decode(w):
    w &= 0xFFFFFFFF
    d, n, m, a = w & 31, _b(w, 9, 5), _b(w, 20, 16), _b(w, 14, 10)
    if w & 0xFFFFFC00 == 0x1E7E0000:
        return {"family": "fjcvtzs", "form": "fjcvtzs", "fields": {"rd": d, "rn": n}}
    if w & 0xFF3E7C00 == 0x1E284000 and _b(w, 23, 22) <= 1:
        op = _b(w, 16, 15)
        dbl = _b(w, 23, 22)
        return {"family": "frint", "form": "frint%d%s.%s" % (64 if op & 2 else 32, "x" if op & 1 else "z", "d" if dbl else "s"),
                "fields": {"rd": d, "rn": n, "width": 64 if dbl else 32, "intsize": 64 if op & 2 else 32,
                           "x": op & 1, "vector": 0}}
    if w & 0x9FBFEC00 == 0x0E21E800:
        q, sz = w >> 30 & 1, w >> 22 & 1
        if sz and not q:
            return None
        isz = 64 if w >> 12 & 1 else 32
        x = w >> 29 & 1
        arr = "2d" if sz else ("4s" if q else "2s")
        return {"family": "frint", "form": "frint%d%s.%s" % (isz, "x" if x else "z", arr),
                "fields": {"rd": d, "rn": n, "width": 64 if sz else 32, "intsize": isz, "x": x, "vector": 1,
                           "lanes": (2 if sz else (4 if q else 2)), "q": q}}
    r = _fp16(w, d, n, m)
    if r:
        return r
    if w & 0x7FE0E000 == 0x1AC04000:
        sf, sz, c = w >> 31, _b(w, 11, 10), w >> 12 & 1
        if (sf == 1) != (sz == 3):
            return None
        return {"family": "crc", "form": "crc32%s%s" % ("c" if c else "", "bhwx"[sz]),
                "fields": {"rd": d, "rn": n, "rm": m, "width": 8 << sz, "c": c}}
    if w & 0x9FE0FC00 == 0x0E809400 or w & 0x9FC0F400 == 0x0F80E000:
        idx = w & 0x9FC0F400 == 0x0F80E000
        q, u = w >> 30 & 1, w >> 29 & 1
        f = {"rd": d, "rn": n, "rm": m, "lanes": 4 if q else 2, "q": q, "u": u, "indexed": int(idx)}
        if idx:
            f["index"] = ((w >> 11 & 1) << 1) | (w >> 21 & 1)
        return {"family": "dot", "form": "%sdot%s.%s" % ("u" if u else "s", ".idx" if idx else "", "4s" if q else "2s"),
                "fields": f}
    if w & 0xFFE08000 == 0xCE000000:
        return {"family": "sha3", "form": "eor3", "fields": {"rd": d, "rn": n, "rm": m, "ra": a}}
    if w & 0xFFE08000 == 0xCE200000:
        return {"family": "sha3", "form": "bcax", "fields": {"rd": d, "rn": n, "rm": m, "ra": a}}
    if w & 0xFFE0FC00 == 0xCE608C00:
        return {"family": "sha3", "form": "rax1", "fields": {"rd": d, "rn": n, "rm": m}}
    if w & 0xFFE00000 == 0xCE800000:
        return {"family": "sha3", "form": "xar", "fields": {"rd": d, "rn": n, "rm": m, "imm": _b(w, 15, 10)}}
    ops = {0xCE608000: "sha512h", 0xCE608400: "sha512h2", 0xCE608800: "sha512su1"}
    if w & 0xFFE0FC00 in ops:
        return {"family": "sha512", "form": ops[w & 0xFFE0FC00], "fields": {"rd": d, "rn": n, "rm": m}}
    if w & 0xFFFFFC00 == 0xCEC08000:
        return {"family": "sha512", "form": "sha512su0", "fields": {"rd": d, "rn": n}}
    return None


def _fp16(w, d, n, m):
    F = lambda form, **kw: {"family": "fp16", "form": form, "fields": dict(kw)}
    if w & 0x5F200000 == 0x1E200000 and _b(w, 23, 22) == 3 and not (w >> 29 & 1):
        sf = w >> 31
        if not sf:
            k = w & 0xFFFFFC00
            if k == 0x1EE04000:
                return F("fmov.h", rd=d, rn=n)
            if k == 0x1EE0C000:
                return F("fabs.h", rd=d, rn=n)
            if k == 0x1EE14000:
                return F("fneg.h", rd=d, rn=n)
            if w & 0xFFE01FE0 == 0x1EE01000:
                return F("fmov.h.imm", rd=d, imm=_b(w, 20, 13))
            if w & 0xFFE0FC07 == 0x1EE02000:
                z, e = w >> 3 & 1, w >> 4 & 1
                if z and m:
                    return None
                return F("fcmp%s.h%s" % ("e" if e else "", ".zero" if z else ""), rn=n, **({} if z else {"rm": m}))
            if w & 0xFFE00C00 == 0x1EE00C00:
                return F("fcsel.h", rd=d, rn=n, rm=m, cond=_b(w, 15, 12))
        if w & 0x7F20FC00 == 0x1E200000:
            rmode, opc = _b(w, 20, 19), _b(w, 18, 16)
            W = 64 if sf else 32
            r = "wx"[sf]
            if rmode == 0 and opc in (2, 3):
                return F("%scvtf.h.%s" % ("su"[opc - 2], r), rd=d, rn=n, width=W)
            if rmode == 0 and opc == 6:
                return F("fmov.%s.h" % r, rd=d, rn=n, width=W)
            if rmode == 0 and opc == 7:
                return F("fmov.h.%s" % r, rd=d, rn=n, width=W)
            if opc in (0, 1):
                return F("fcvt%s%s.%s.h" % ("npmz"[rmode], "su"[opc], r), rd=d, rn=n, width=W)
            if rmode == 0 and opc in (4, 5):
                return F("fcvta%s.%s.h" % ("su"[opc - 4], r), rd=d, rn=n, width=W)
        return None
    if w & 0xBFF8FC00 == 0x0F00FC00:
        q = w >> 30 & 1
        return F("fmov.%s.imm" % ("8h" if q else "4h"), rd=d, imm=(_b(w, 18, 16) << 5) | _b(w, 9, 5), q=q)
    three_v, three_s = w & 0x9F60C400 == 0x0E400400, w & 0xDF60C400 == 0x5E400400
    two_v, two_s = w & 0x9F7E0C00 == 0x0E780800, w & 0xDF7E0C00 == 0x5E780800
    if not (three_v or three_s or two_v or two_s):
        return None
    scalar = three_s or two_s
    q = 1 if scalar else w >> 30 & 1
    arr = "h" if scalar else ("8h" if q else "4h")
    u, a = w >> 29 & 1, w >> 23 & 1
    if three_v or three_s:
        t = {(4, 0, 0): "fcmeq", (4, 1, 0): "fcmge", (4, 1, 1): "fcmgt", (5, 1, 0): "facge", (5, 1, 1): "facgt"}
        k = (_b(w, 13, 11), u, a)
        return F("%s.%s" % (t[k], arr), rd=d, rn=n, rm=m, q=q, scalar=int(scalar)) if k in t else None
    opc = _b(w, 16, 12)
    t = {(0, 1, 12): "fcmgt.zero", (0, 1, 13): "fcmeq.zero", (0, 1, 14): "fcmlt.zero",
         (1, 1, 12): "fcmge.zero", (1, 1, 13): "fcmle.zero",
         (0, 0, 29): "scvtf", (1, 0, 29): "ucvtf",
         (0, 0, 26): "fcvtns", (0, 0, 27): "fcvtms", (0, 0, 28): "fcvtas", (0, 1, 26): "fcvtps", (0, 1, 27): "fcvtzs",
         (1, 0, 26): "fcvtnu", (1, 0, 27): "fcvtmu", (1, 0, 28): "fcvtau", (1, 1, 26): "fcvtpu", (1, 1, 27): "fcvtzu"}
    if not scalar:
        t[(0, 1, 15)] = "fabs"
        t[(1, 1, 15)] = "fneg"
    k = (u, a, opc)
    return F("%s.%s" % (t[k], arr), rd=d, rn=n, q=q, scalar=int(scalar)) if k in t else None
