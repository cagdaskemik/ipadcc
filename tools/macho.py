#!/usr/bin/env python3
"""Minimal thin arm64 Mach-O load-command lister/patcher (no vtool on Linux).

usage:
  macho.py list <file>
  macho.py add-dylib <file> <install-name>   (in place)
  macho.py patch-build <in> <out> [platform=2] [minos=16.0] [sdk=16.5]
"""
import struct, sys, shutil

LC = {
    0x19: "LC_SEGMENT_64", 0x2: "LC_SYMTAB", 0xb: "LC_DYSYMTAB", 0xe: "LC_LOAD_DYLINKER",
    0xc: "LC_LOAD_DYLIB", 0x80000018: "LC_LOAD_WEAK_DYLIB", 0x1b: "LC_UUID",
    0x32: "LC_BUILD_VERSION", 0x80000028: "LC_MAIN", 0x2a: "LC_SOURCE_VERSION",
    0x26: "LC_FUNCTION_STARTS", 0x29: "LC_DATA_IN_CODE", 0x1d: "LC_CODE_SIGNATURE",
    0x80000033: "LC_DYLD_EXPORTS_TRIE", 0x80000034: "LC_DYLD_CHAINED_FIXUPS",
    0x80000022: "LC_DYLD_INFO_ONLY", 0x22: "LC_DYLD_INFO", 0x24: "LC_VERSION_MIN_MACOSX",
    0x25: "LC_VERSION_MIN_IPHONEOS", 0x8000001c: "LC_RPATH", 0x2b: "LC_DYLIB_CODE_SIGN_DRS",
    0x2e: "LC_LINKER_OPTIMIZATION_HINT", 0x2d: "LC_LINKER_OPTION", 0x2c: "LC_ENCRYPTION_INFO_64",
    0x80000023: "LC_REEXPORT_DYLIB", 0x35: "LC_FILESET_ENTRY", 0x31: "LC_NOTE",
}

def ver(v):
    return f"{v>>16}.{(v>>8)&0xff}.{v&0xff}"

def enc(s):
    p = [int(x) for x in s.split(".")] + [0, 0]
    return (p[0] << 16) | (p[1] << 8) | p[2]

def cmds(b):
    magic, cpu, sub, ft, ncmds, sz, flags, _ = struct.unpack_from("<IiiIIIII", b, 0)
    assert magic == 0xfeedfacf, hex(magic)
    off = 32
    for i in range(ncmds):
        cmd, cs = struct.unpack_from("<II", b, off)
        yield i, off, cmd, cs
        off += cs

def first_section(b):
    """File offset of the first section's bytes, where the space for load commands ends."""
    offs = [struct.unpack_from("<I", b, off + 72 + 80 * k + 48)[0] for _, off, cmd, _ in cmds(b) if cmd == 0x19
            for k in range(struct.unpack_from("<I", b, off + 64)[0])]
    return min(o for o in offs if o)

def lst(path):
    b = open(path, "rb").read(1 << 20)
    magic, cpu, sub, ft, ncmds, sz, flags, _ = struct.unpack_from("<IiiIIIII", b, 0)
    print(f"cpu={cpu:#x} sub={sub:#x} filetype={ft} ncmds={ncmds} sizeofcmds={sz} flags={flags:#x}")
    for i, off, cmd, cs in cmds(b):
        name = LC.get(cmd, hex(cmd))
        extra = ""
        if cmd == 0x19:
            seg = b[off+8:off+24].rstrip(b"\0").decode()
            vmaddr, vmsize, fo, fs, maxp, initp, ns, fl = struct.unpack_from("<QQQQiiII", b, off+24)
            extra = f"{seg} vm={vmaddr:#x}+{vmsize:#x} file={fo:#x}+{fs:#x} prot={initp}/{maxp} nsects={ns}"
        elif cmd in (0xc, 0x80000018, 0xe, 0x8000001c, 0x80000023):
            so = struct.unpack_from("<I", b, off+8)[0]
            extra = b[off+so:off+cs].split(b"\0")[0].decode()
        elif cmd == 0x32:
            plat, minos, sdk, nt = struct.unpack_from("<IIII", b, off+8)
            tools = [struct.unpack_from("<II", b, off+24+8*t) for t in range(nt)]
            extra = f"platform={plat} minos={ver(minos)} sdk={ver(sdk)} tools={[(t, ver(v)) for t, v in tools]}"
        elif cmd in (0x1d, 0x26, 0x29, 0x80000033, 0x80000034, 0x2b, 0x2e):
            do, ds = struct.unpack_from("<II", b, off+8)
            extra = f"dataoff={do:#x} size={ds:#x}"
        elif cmd == 0x80000028:
            eo, ss = struct.unpack_from("<QQ", b, off+8)
            extra = f"entryoff={eo:#x}"
        print(f"{i:3d} @{off:#06x} {name:28s} {cs:5d} {extra}")
    hdr_end, first_sect = 32 + sz, first_section(b)
    print(f"header end={hdr_end:#x} first section fileoff={first_sect:#x} slack={first_sect-hdr_end} bytes")

def patch_build(src, dst, plat="2", minos="16.0", sdk="16.5"):
    if src != dst:
        shutil.copyfile(src, dst)
    with open(dst, "r+b") as f:
        b = bytearray(f.read(1 << 20))
        n = 0
        for i, off, cmd, cs in cmds(b):
            if cmd == 0x32:
                struct.pack_into("<III", b, off+8, int(plat), enc(minos), enc(sdk))
                n += 1
            elif cmd in (0x24,):
                raise SystemExit("LC_VERSION_MIN_MACOSX present; handle manually")
        assert n == 1, n
        f.seek(0); f.write(b)
    print(f"patched LC_BUILD_VERSION -> platform={plat} minos={minos} sdk={sdk}")

def add_dylib(path, name):
    """Append an LC_LOAD_DYLIB at the end of the load commands (in place). Prints the new ordinal."""
    with open(path, "r+b") as f:
        b = bytearray(f.read(1 << 20))
        magic, cpu, sub, ft, ncmds, sz, flags, _ = struct.unpack_from("<IiiIIIII", b, 0)
        nd = 0
        for i, off, cmd, cs in cmds(b):
            if cmd in (0xc, 0x80000018, 0x80000023, 0x8000001f):
                nd += 1
                if b[off+24:off+cs].split(b"\0")[0].decode() == name:
                    raise SystemExit("already present")
        nb = name.encode() + b"\0"
        cs = (24 + len(nb) + 7) & ~7
        end = 32 + sz
        assert end + cs <= first_section(b), "no header slack"
        assert not any(b[end:end+cs]), "slack not zero"
        lc = struct.pack("<IIIIII", 0xc, cs, 24, 2, 0x10000, 0x10000) + nb
        b[end:end+cs] = lc.ljust(cs, b"\0")
        struct.pack_into("<II", b, 16, ncmds + 1, sz + cs)
        f.seek(0); f.write(b)
    print(f"added LC_LOAD_DYLIB {name} ordinal={nd+1}")

if __name__ == "__main__":
    a = sys.argv[1:]
    if a[0] == "list":
        lst(a[1])
    elif a[0] == "add-dylib":
        add_dylib(a[1], a[2])
    elif a[0] == "patch-build":
        patch_build(*a[1:])
    else:
        print(__doc__)
