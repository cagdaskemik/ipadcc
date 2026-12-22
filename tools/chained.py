#!/usr/bin/env python3
"""List chained-fixup imports, or move some to another library.
usage: chained.py list <file> [sym...]
       chained.py retarget <file> <new_ordinal> sym...   (in place)
"""
import struct
import sys
from collections import Counter

from layout.fixups import IMPORT_SIZE, parse
from macho import cmds


def main(op, path, *args):
    with open(path, "rb" if op == "list" else "r+b") as f:
        head = f.read(1 << 20)
        off, size = next(struct.unpack_from("<II", head, o + 8) for _, o, cmd, _ in cmds(head) if cmd == 0x80000034)
        f.seek(off)
        blob = bytearray(f.read(size))
        fix = parse(blob)
        fmt = fix["imports_format"]
        entries = [(k, fix["imports_offset"] + k * IMPORT_SIZE[fmt], *imp) for k, imp in enumerate(fix["imports"])]
        if op == "list":
            for k, p, ordinal, weak, name in entries:
                if name in args:
                    print(k, hex(off + p), "fmt", fmt, "ord", ordinal, "weak", weak, name)
            print(dict(Counter((o, w) for _, _, o, w, _ in entries)))
            return
        new, names = int(args[0]), set(args[1:])
        found = [e for e in entries if e[4] in names]
        assert len(found) == len(names), (found, names)
        for _, p, ordinal, _, name in found:
            struct.pack_into("<H" if fmt == 3 else "<B", blob, p, new)     # the ordinal is the entry's low bits
            print("retargeted", name, ordinal, "->", new)
        f.seek(off)
        f.write(blob)


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in ("list", "retarget"):
        sys.exit(__doc__)
    main(*sys.argv[1:])
