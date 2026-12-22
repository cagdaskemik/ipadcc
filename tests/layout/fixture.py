"""A small Mach-O with the shape of the real one, and a run directory around it. Needs no toolchain."""
import contextlib
import hashlib
import json
import os
import struct

from tools import macho
from tools.layout import stages

BASE = 0x100000000
P = 0x4000
NOP, RET = 0xd503201f, 0xd65f03c0
XPACI, LDADD, FJCVTZS, LDAPR = 0xdac143fe, 0xb8200041, 0x1e7e0020, 0xf8bfc020
CODE = [XPACI, NOP, LDADD, NOP, LDAPR, RET, NOP, FJCVTZS, LDADD, RET, 0xf8200041, RET]
FAMILY = {XPACI: "pac", LDADD: "lse", 0xf8200041: "lse", FJCVTZS: "fjcvtzs", LDAPR: "rcpc"}
# name, vm offset, vm size, protection, section
SEGS = [("__TEXT", 0, 2 * P, 5, "__text"), ("__TEXT.1", 0x100000, P, 5, "__text"),
        ("__DATA_CONST", 0x104000, P, 3, "__const"), ("__DATA", 0x200000, P, 3, "__data"),
        ("__BUN", 0x204000, P, 1, "__bun")]
IMPORTS = ["_puts", "_malloc"]


def _segment(name, vm, size, off, prot, sect=None, skip=0):
    s = b"" if sect is None else struct.pack("<16s16s2Q8I", sect.encode(), name.encode(), vm + skip, size - skip,
                                             off + skip, 4, 0, 0, 0, 0, 0, 0)
    return struct.pack("<II16s4Q4I", 0x19, 72 + len(s), name.encode(), vm, size, off, size, prot, prot,
                       bool(sect), 0) + s


def _fixups(nsegs):
    """One chained pointer page in __DATA_CONST (segment 3), two imports."""
    starts = struct.pack(f"<{nsegs + 1}I", nsegs, *(40 if i == 3 else 0 for i in range(nsegs)))
    assert len(starts) <= 40
    starts = starts.ljust(40, b"\0") + struct.pack("<IHHQIHH", 24, P, 2, 0x104000, 0, 1, 0x10)
    names, table = b"\0", b""
    for n in IMPORTS:
        table += struct.pack("<I", 1 | len(names) << 9)
        names += n.encode() + b"\0"
    imp = 32 + len(starts)
    blob = struct.pack("<8I", 0, 32, imp, imp + len(table), len(IMPORTS), 1, 0, 0) + starts + table + names
    return blob.ljust(len(blob) + 7 & ~7, b"\0")


def pristine():
    body, cmds, off = b"", [struct.pack("<II16s4Q4I", 0x19, 72, b"__PAGEZERO", 0, BASE, 0, 0, 0, 0, 0, 0)], 0
    for name, vm, size, prot, sect in SEGS:
        skip = 0x2000 if name == "__TEXT" else 0
        cmds.append(_segment(name, BASE + vm, size, off, prot, sect, skip))
        data = bytearray((name.encode() + b"-") * size)[:size]
        if prot == 5:
            data[skip:] = (struct.pack(f"<{len(CODE)}I", *CODE) * size)[:size - skip]
            data[:skip] = bytes(skip)
        if name == "__DATA_CONST":
            struct.pack_into("<QQ", data, 0x10, 2 << 51 | 0x2000, 1 << 63)     # a rebase, then a bind of import 0
        body += data
        off += size
    blobs = [(0x80000034, _fixups(len(SEGS) + 2)), (0x80000033, b"exports!"), ("sym", b"\x01" * 32),
             ("str", b"\0_main\0_puts\0\0\0\0"), (0x26, b"starts!!"), (0x1d, b"\xfa\xde\x0c\xc0".ljust(64, b"s"))]
    at, le = {}, b""
    for kind, data in blobs:
        at[kind] = (off + len(le), len(data))
        le += data.ljust(len(data) + 15 & ~15, b"\0")
    le = le[:at[0x1d][0] - off + 64]
    cmds.append(_segment("__LINKEDIT", BASE + 0x208000, P, off, 1)[:48] + struct.pack("<Q", len(le))
                + struct.pack("<4I", 1, 1, 0, 0))
    cmds += [struct.pack("<4I", k, 16, *at[k]) for k in (0x80000034, 0x80000033)]
    cmds += [struct.pack("<6I", 2, 24, at["sym"][0], 2, *at["str"]), struct.pack("<20I", 0xb, 80, *[0] * 18),
             struct.pack("<II16s", 0x1b, 24, b"0123456789abcdef"),
             struct.pack("<6I", 0x32, 24, 1, 13 << 16, 26 << 16, 0),
             struct.pack("<II2Q", 0x80000028, 24, 0x2000, 0),
             struct.pack("<6I32s", 0xc, 56, 24, 2, 0x10000, 0x10000, b"/usr/lib/libSystem.B.dylib")]
    cmds += [struct.pack("<4I", k, 16, *at[k]) for k in (0x26, 0x1d)]
    head = struct.pack("<8I", 0xfeedfacf, 0x100000c, 0, 2, len(cmds), sum(map(len, cmds)), 0x85, 0) + b"".join(cmds)
    return head + body[len(head):] + le


def command(b, cmd, name=None):
    """Offset of a load command."""
    off = 32
    for _ in range(struct.unpack_from("<I", b, 16)[0]):
        c, size = struct.unpack_from("<II", b, off)
        if c == cmd and (name is None or bytes(b[off + 8:off + 24]).rstrip(b"\0") == name.encode()):
            return off
        off += size
    raise KeyError(cmd)


def sign(path):
    """Does what ldid does to the file: a new, larger signature at the same place, its load command moved behind the
    others, and __LINKEDIT grown to hold it."""
    with open(path, "rb") as f:
        b = bytearray(f.read())
    sig, end = command(b, 0x1d), 32 + struct.unpack_from("<I", b, 20)[0]
    b[sig:end] = b[sig + 16:end] + b[sig:sig + 16]
    sig, le = end - 16, command(b, 0x19, "__LINKEDIT")
    at, size = struct.unpack_from("<I", b, sig + 8)[0], 0x5000
    b = b[:at] + b"\xfa\xde\x0c\xc0".ljust(size, b"S")
    filesize = len(b) - struct.unpack_from("<Q", b, le + 40)[0]
    struct.pack_into("<I", b, sig + 12, size)
    struct.pack_into("<Q", b, le + 32, filesize + P - 1 & ~(P - 1))
    struct.pack_into("<Q", b, le + 48, filesize)
    with open(path, "wb") as f:
        f.write(b)


def run_dir(R, mode="release"):
    """input.json, sites.jsonl and base, made with the same tools the build uses."""
    os.makedirs(R)
    src, base = os.path.join(R, "pristine"), os.path.join(R, "base")
    data = pristine()
    sha = hashlib.sha256(data).hexdigest()
    with open(src, "wb") as f:
        f.write(data)
    with contextlib.redirect_stdout(None):
        macho.patch_build(src, base)
        macho.add_dylib(base, "@rpath/libshim.dylib")
    with open(os.path.join(R, "input.json"), "w") as f:
        json.dump({"v": 1, "version": "fixture", "sha256": sha, "uuid": b"0123456789abcdef".hex(), "path": src,
                   "image_base": hex(BASE), "mode": mode}, f)
    with open(os.path.join(R, "sites.jsonl"), "w") as f:
        for seg, vm, off, n in (("__TEXT", 0x2000, 0x2000, 40), ("__TEXT.1", 0x100000, 2 * P, 24)):
            for k in range(n):
                w = struct.unpack_from("<I", data, off + 4 * k)[0]
                if w in FAMILY:
                    f.write(json.dumps({"v": 1, "sha256": sha, "va": hex(BASE + vm + 4 * k), "off": hex(off + 4 * k),
                                        "word": f"{w:#010x}", "family": FAMILY[w], "seg": seg, "sect": "__text",
                                        "kind": "data" if seg == "__TEXT.1" and k > 12 else "code"}) + "\n")
    return base


def build(R):
    run_dir(R)
    stages.plan(R)
    stages.apply(R)
    sign(os.path.join(R, "claude"))
    return R


def rows(R):
    with open(os.path.join(R, "patches.jsonl")) as f:
        return [json.loads(line) for line in f]


def write_rows(R, rs):
    with open(os.path.join(R, "patches.jsonl"), "w") as f:
        f.writelines(json.dumps(r) + "\n" for r in rs)
