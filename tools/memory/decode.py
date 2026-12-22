"""decode(word) -> operands of a memory-class instruction, or None.

A second implementation of ipa_memory_decode (shim/runtime/ipa_memory.c), kept separate on purpose: the
stubs and the trap handler must read a word the same way, and tests/memory/test_emit.py compares them.
"""

KINDS = [None, "xpaci", "ldapr", "ldapur", "stlur", "rmw", "cas"]
OPS = ["add", "clr", "eor", "set", "smax", "smin", "umax", "umin", "swp", None]
ORDERS = ["none", "a", "l", "al"]


def decode(word):
    w = word & 0xffffffff
    rt, rn, rs = w & 31, (w >> 5) & 31, (w >> 16) & 31
    d = {"kind": None, "size": 0, "op": None, "order": "none", "rn": rn, "rt": rt, "rs": rs, "sext": 0,
         "dst64": 0, "imm": 0}
    if w & 0xffffffe0 == 0xdac143e0:
        d.update(kind="xpaci", dst64=1, rn=0, rs=0)
        return d
    size = 1 << (w >> 30)
    if w & 0x3ffffc00 == 0x38bfc000:
        d.update(kind="ldapr", size=size, order="a", dst64=int(size == 8), rs=0)
        return d
    if w & 0x3f200c00 == 0x19000000:
        opc = (w >> 22) & 3
        imm = (w >> 12) & 0x1ff
        if imm & 0x100:
            imm -= 0x200
        d.update(imm=imm, size=size, rs=0)
        if opc == 0:
            d.update(kind="stlur", order="l")
        elif opc == 1:
            d.update(kind="ldapur", order="a", dst64=int(size == 8))
        elif opc == 2:
            if size == 8:
                return None
            d.update(kind="ldapur", order="a", sext=64, dst64=1)
        else:
            if size >= 4:
                return None
            d.update(kind="ldapur", order="a", sext=32)
        return d
    if w & 0x3fa07c00 == 0x08a07c00:
        d.update(kind="cas", size=size, order=ORDERS[((w >> 22) & 1) | (((w >> 15) & 1) << 1)],
                 dst64=int(size == 8))
        return d
    if w & 0x3f200c00 == 0x38200000:
        o3, opc = (w >> 15) & 1, (w >> 12) & 7
        if o3 and opc:
            return None
        d.update(kind="rmw", size=size, op="swp" if o3 else OPS[opc],
                 order=ORDERS[((w >> 23) & 1) | (((w >> 22) & 1) << 1)], dst64=int(size == 8))
        return d
    return None
