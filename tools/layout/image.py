"""The layout's Mach-O reader. Refuses what the writer can't move, so nothing is carried over blindly."""
import hashlib
import mmap
import struct

PAGE = 0x4000
MH_MAGIC_64, CPU_ARM64, MH_EXECUTE = 0xfeedfacf, 0x0100000c, 2
LC_SEGMENT_64, LC_SYMTAB, LC_DYSYMTAB, LC_MAIN, LC_ENC64 = 0x19, 0x2, 0xb, 0x80000028, 0x2c
LC_CHAINED, LC_SIGNATURE, LC_UUID, LC_BUILD, LC_LOAD_DYLIB = 0x80000034, 0x1d, 0x1b, 0x32, 0xc
DYLIBS = (LC_LOAD_DYLIB, 0x80000018, 0x80000023)     # commands that take a library ordinal
LINKEDIT_DATA = {0x26: "FUNCTION_STARTS", 0x29: "DATA_IN_CODE", LC_SIGNATURE: "CODE_SIGNATURE",
                 0x80000033: "EXPORTS_TRIE", LC_CHAINED: "CHAINED_FIXUPS", 0x2b: "DYLIB_CODE_SIGN_DRS",
                 0x2e: "LINKER_OPTIMIZATION_HINT"}
NO_OFFSETS = {0xe: "LOAD_DYLINKER", LC_LOAD_DYLIB: "LOAD_DYLIB", 0x80000018: "LOAD_WEAK_DYLIB",
              0x80000023: "REEXPORT_DYLIB", LC_UUID: "UUID", LC_BUILD: "BUILD_VERSION", 0x2a: "SOURCE_VERSION",
              0x8000001c: "RPATH", 0x25: "VERSION_MIN_IPHONEOS", LC_MAIN: "MAIN"}
# LC_MAIN's entryoff is relative to __TEXT, which never moves


class LayoutError(ValueError):
    pass


def round_up(x, a=PAGE):
    return (x + a - 1) & ~(a - 1)


class Macho:
    """Parsed thin arm64 MH_EXECUTE over a read-only mmap."""

    def __init__(self, path):
        self.f = open(path, "rb")
        try:
            self.m = mmap.mmap(self.f.fileno(), 0, access=mmap.ACCESS_READ)
        except Exception:
            self.f.close()
            raise
        try:
            self._parse()
        except Exception:
            self.close()
            raise

    def _parse(self):
        b = self.m
        magic, cpu, _, ft, ncmds, szc, _, _ = struct.unpack_from("<IiiIIIII", b, 0)
        if magic != MH_MAGIC_64:
            raise LayoutError(f"not a thin 64-bit Mach-O (magic {magic:#x})")
        if cpu & 0xffffffff != CPU_ARM64 or ft != MH_EXECUTE:
            raise LayoutError(f"unsupported cpu {cpu:#x} / filetype {ft}")
        self.sizeofcmds = szc
        self.cmds, self.segs, self.ledata = [], [], []
        off = 32
        for i in range(ncmds):
            cmd, cs = struct.unpack_from("<II", b, off)
            if cs < 8 or cs % 8 or off + cs > 32 + szc:
                raise LayoutError(f"load command {i} malformed")
            raw = bytes(b[off:off + cs])
            self.cmds.append({"i": i, "off": off, "cmd": cmd, "size": cs, "raw": raw})
            if cmd == LC_SEGMENT_64:
                self._seg(raw)
            elif cmd in LINKEDIT_DATA:
                self.cmds[-1]["data"] = do, ds = struct.unpack_from("<II", raw, 8)
                self.ledata.append((LINKEDIT_DATA[cmd], do, ds))
            elif cmd == LC_SYMTAB:
                so, ns, sto, sts = struct.unpack_from("<IIII", raw, 8)
                self.ledata += [("SYMTAB.sym", so, ns * 16), ("SYMTAB.str", sto, sts)]
            elif cmd == LC_DYSYMTAB:
                d = struct.unpack_from("<18I", raw, 8)
                if d[7] or d[9] or d[11] or d[15] or d[17]:
                    raise LayoutError("dysymtab toc/modtab/extref/extrel/locrel unsupported")
                if d[13]:
                    self.ledata.append(("DYSYMTAB.indirect", d[12], d[13] * 4))
            elif cmd == LC_ENC64:
                co, csz, cid = struct.unpack_from("<III", raw, 8)
                if cid or co + csz > self.seg("__TEXT")["filesize"]:
                    raise LayoutError("encrypted image, or an encryption range outside __TEXT")
            elif cmd in (0x22, 0x80000022):
                raise LayoutError("LC_DYLD_INFO unsupported (chained fixups only)")
            elif cmd not in NO_OFFSETS:
                raise LayoutError(f"unhandled load command {cmd:#x}")
            off += cs
        if off != 32 + szc:
            raise LayoutError("load commands do not fill sizeofcmds")
        self.size = len(b)
        self._validate()

    def _seg(self, raw):
        name = raw[8:24].rstrip(b"\0").decode()
        vm, vs, fo, fs, _, _, ns, _ = struct.unpack_from("<QQQQiiII", raw, 24)
        sects = []
        for s in range(ns):
            so = 72 + s * 80
            addr, size, off, _, _, nreloc = struct.unpack_from("<QQIIII", raw, so + 32)
            if nreloc:
                raise LayoutError(f"section relocations unsupported ({name})")
            sects.append({"sect": raw[so:so + 16].rstrip(b"\0").decode(), "addr": addr, "size": size,
                          "offset": off})
        self.segs.append({"name": name, "vmaddr": vm, "vmsize": vs, "fileoff": fo, "filesize": fs,
                          "sections": sects, "raw": raw})

    def _validate(self):
        segs = self.segs
        names = [s["name"] for s in segs]
        if len(set(names)) != len(names):
            raise LayoutError("duplicate segment names")
        if names[-1] != "__LINKEDIT":
            raise LayoutError("__LINKEDIT must be the last segment command")
        mapped = [s for s in segs if s["vmsize"]]
        vms = [s for s in mapped if s["name"] != "__PAGEZERO"]
        for a, b in zip(vms, vms[1:]):
            if b["vmaddr"] < a["vmaddr"] + a["vmsize"]:
                raise LayoutError(f"segments not in ascending VM order: {a['name']} {b['name']}")
        fsegs = [s for s in vms if s["filesize"]]
        if fsegs[0]["fileoff"] != 0 or fsegs[0]["name"] != "__TEXT":
            raise LayoutError("__TEXT must map file offset 0")
        for a, b in zip(fsegs, fsegs[1:]):
            if b["fileoff"] != a["fileoff"] + round_up(a["filesize"]) and b["fileoff"] != a["fileoff"] + a["filesize"]:
                raise LayoutError(f"file gap/overlap between {a['name']} and {b['name']}")
            if b["fileoff"] % PAGE:
                raise LayoutError(f"{b['name']} fileoff not page aligned")
        le = segs[-1]
        if le["fileoff"] + le["filesize"] != self.size:
            raise LayoutError("trailing bytes after __LINKEDIT")
        lo, hi = le["fileoff"], le["fileoff"] + le["filesize"]
        iv = sorted((o, o + n, k) for k, o, n in self.ledata if n)
        for o, e, k in iv:
            if not (lo <= o and e <= hi):
                raise LayoutError(f"{k} outside __LINKEDIT")
        for (o0, e0, k0), (o1, e1, k1) in zip(iv, iv[1:]):
            if o1 < e0:
                raise LayoutError(f"linkedit overlap {k0}/{k1}")
        cur = lo
        for o, e, k in iv + [(hi, hi, "end")]:
            if any(self.m[cur:o]):
                raise LayoutError(f"unexplained non-zero linkedit bytes at {cur:#x}-{o:#x}")
            cur = max(cur, e)
        self.first_sect = min(s["offset"] for g in segs for s in g["sections"] if s["offset"])
        if 32 + self.sizeofcmds > self.first_sect:
            raise LayoutError("load commands overlap section data")

    def seg(self, name):
        return next(s for s in self.segs if s["name"] == name)

    def blob_range(self, kind):
        """(file offset, size) of a linkedit blob."""
        for k, o, n in self.ledata:
            if k == kind:
                return o, n
        raise LayoutError(f"no {kind} in __LINKEDIT")

    def blob(self, kind):
        o, n = self.blob_range(kind)
        return bytes(self.m[o:o + n])

    def off(self, va):
        """File offset of a mapped address."""
        for s in self.segs:
            if s["vmaddr"] <= va < s["vmaddr"] + s["filesize"]:
                return s["fileoff"] + va - s["vmaddr"]
        raise LayoutError(f"VA {va:#x} not file-backed")

    @property
    def uuid(self):
        return next((c["raw"][8:24].hex() for c in self.cmds if c["cmd"] == LC_UUID), None)

    def close(self):
        self.m.close()
        self.f.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def pool_gaps(img, high_size=0x1000000):
    """Where stubs may go, name -> (lo, hi): the hole above __TEXT, the hole below __DATA, and new space where
    __LINKEDIT is now (it moves up)."""
    mapped = [s for s in img.segs if s["vmsize"] and s["name"] != "__PAGEZERO"]
    text, const, linkedit = img.seg("__TEXT"), img.seg("__DATA_CONST"), img.seg("__LINKEDIT")
    pools = {"native": (text["vmaddr"] + text["vmsize"], mapped[mapped.index(text) + 1]["vmaddr"]),
             "low": (const["vmaddr"] + const["vmsize"], img.seg("__DATA")["vmaddr"]),
             "high": (linkedit["vmaddr"], linkedit["vmaddr"] + high_size)}
    for k, (lo, hi) in pools.items():
        if lo % PAGE or hi % PAGE or lo >= hi:
            raise LayoutError(f"pool {k} {lo:#x}-{hi:#x} invalid")
    return pools


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while b := f.read(1 << 22):
            h.update(b)
    return h.hexdigest()
