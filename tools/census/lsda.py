"""C++ landing pads as flow entries: __unwind_info LSDA index → __gcc_except_tab call-site tables.

Landing pad = function start + call-site landing-pad offset (Itanium LSDA). Strict: unsupported encodings or
out-of-range values raise LsdaError, so a malformed table never silently adds entries.
"""
import struct


class LsdaError(Exception):
    pass


def _uleb(b, p):
    r = s = 0
    while True:
        if p >= len(b):
            raise LsdaError("uleb past end")
        x = b[p]; p += 1
        r |= (x & 0x7f) << s; s += 7
        if not x & 0x80:
            return r, p


def _enc(b, p, enc):
    f = enc & 0x0f
    if enc & 0x70 not in (0x00,):
        raise LsdaError(f"unsupported pointer application {enc:#x}")
    if f == 0x01:
        return _uleb(b, p)
    if f == 0x03:
        return struct.unpack_from("<I", b, p)[0], p + 4
    if f == 0x04:
        return struct.unpack_from("<Q", b, p)[0], p + 8
    raise LsdaError(f"unsupported pointer format {enc:#x}")


def lsda_index(img):
    """[(function_va, lsda_va)] from __unwind_info."""
    ui = next((s for s in img.sections if s.sect == "__unwind_info"), None)
    if ui is None:
        return []
    b = bytes(img.m[ui.offset:ui.offset + ui.size])
    ver, _, _, _, _, ioff, icnt = struct.unpack_from("<7I", b, 0)
    if ver != 1:
        raise LsdaError(f"unwind_info version {ver}")
    idx = [struct.unpack_from("<3I", b, ioff + 12 * k) for k in range(icnt)]
    lo, hi = idx[0][2], idx[-1][2]
    base = next(g.vmaddr for g in img.segments if g.name == "__TEXT")
    return [(base + f, base + l) for f, l in (struct.unpack_from("<2I", b, o) for o in range(lo, hi, 8))]


def landing_pads(img):
    """Return (pads:set[va], n_lsda)."""
    pads = set()
    idx = lsda_index(img)
    for fva, lva in idx:
        sec = img.section_at(lva)
        if sec is None or sec.sect != "__gcc_except_tab":
            raise LsdaError(f"LSDA {lva:#x} outside __gcc_except_tab")
        b = bytes(img.m[sec.off(lva):sec.offset + sec.size])
        p = 0
        lpenc = b[p]; p += 1
        if lpenc != 0xff:
            raise LsdaError(f"{lva:#x}: LPStart encoding {lpenc:#x}")
        ttenc = b[p]; p += 1
        if ttenc != 0xff:
            _, p = _uleb(b, p)
        csenc = b[p]; p += 1
        cslen, p = _uleb(b, p)
        end = p + cslen
        while p < end:
            _, p = _enc(b, p, csenc)
            _, p = _enc(b, p, csenc)
            lp, p = _enc(b, p, csenc)
            _, p = _uleb(b, p)
            if lp:
                pads.add(fva + lp)
        if p != end:
            raise LsdaError(f"{lva:#x}: call-site table overrun")
    return pads, len(idx)
