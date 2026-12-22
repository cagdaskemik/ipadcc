"""Independent thin arm64 Mach-O reader for census work (read-only, shares no code with the writer in tools/layout).

Exposes segments, sections (with flags), LC_FUNCTION_STARTS, LC_DATA_IN_CODE, UUID and entry offset, plus
word access by VA through mmap. Unknown structural problems raise ValueError.
"""
import mmap, struct, hashlib, uuid as _uuid

S_ATTR_PURE_INSTRUCTIONS = 0x80000000
S_ATTR_SOME_INSTRUCTIONS = 0x00000400
CODE_FLAGS = S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
LC_SEGMENT_64, LC_UUID, LC_MAIN = 0x19, 0x1b, 0x80000028
LC_FUNCTION_STARTS, LC_DATA_IN_CODE = 0x26, 0x29


class Section:
    __slots__ = ("seg", "sect", "segname_field", "addr", "size", "offset", "flags", "index")

    def __init__(self, **kw):
        for k, v in kw.items():
            setattr(self, k, v)

    @property
    def is_code(self):
        return bool(self.flags & CODE_FLAGS)

    def contains(self, va):
        return self.addr <= va < self.addr + self.size

    def off(self, va):
        return self.offset + (va - self.addr)


class Segment:
    __slots__ = ("name", "vmaddr", "vmsize", "fileoff", "filesize", "maxprot", "initprot", "sections")

    def __init__(self, **kw):
        for k, v in kw.items():
            setattr(self, k, v)


def uleb(b, i):
    r = s = 0
    while True:
        c = b[i]; i += 1
        r |= (c & 0x7f) << s; s += 7
        if not c & 0x80:
            return r, i


class Image:
    def __init__(self, path):
        self.path = path
        self._f = open(path, "rb")
        self.m = mmap.mmap(self._f.fileno(), 0, access=mmap.ACCESS_READ)
        b = self.m
        magic, cpu, sub, ft, ncmds, sz, flags, _ = struct.unpack_from("<IiiIIIII", b, 0)
        if magic != 0xfeedfacf or cpu != 0x0100000c:
            raise ValueError(f"not thin arm64 Mach-O: magic={magic:#x} cpu={cpu:#x}")
        self.filetype, self.ncmds, self.sizeofcmds, self.flags = ft, ncmds, sz, flags
        self.segments, self.sections, self.uuid, self.entryoff = [], [], None, None
        self.function_starts_blob = None
        self.data_in_code = []
        off = 32
        idx = 0
        for _ in range(ncmds):
            cmd, cs = struct.unpack_from("<II", b, off)
            if cs < 8 or off + cs > 32 + sz:
                raise ValueError(f"bad load command at {off:#x}")
            if cmd == LC_SEGMENT_64:
                name = b[off + 8:off + 24].rstrip(b"\0").decode()
                vmaddr, vmsize, fo, fs, maxp, initp, ns, fl = struct.unpack_from("<QQQQiiII", b, off + 24)
                seg = Segment(name=name, vmaddr=vmaddr, vmsize=vmsize, fileoff=fo, filesize=fs,
                              maxprot=maxp, initprot=initp, sections=[])
                for s in range(ns):
                    so = off + 72 + s * 80
                    sn = b[so:so + 16].rstrip(b"\0").decode()
                    sg = b[so + 16:so + 32].rstrip(b"\0").decode()
                    addr, size, foff = struct.unpack_from("<QQI", b, so + 32)
                    sfl = struct.unpack_from("<I", b, so + 64)[0]
                    idx += 1
                    sec = Section(seg=name, sect=sn, segname_field=sg, addr=addr, size=size, offset=foff,
                                  flags=sfl, index=idx)
                    seg.sections.append(sec); self.sections.append(sec)
                self.segments.append(seg)
            elif cmd == LC_UUID:
                self.uuid = str(_uuid.UUID(bytes=bytes(b[off + 8:off + 24]))).upper()
            elif cmd == LC_MAIN:
                self.entryoff = struct.unpack_from("<Q", b, off + 8)[0]
            elif cmd == LC_FUNCTION_STARTS:
                do, ds = struct.unpack_from("<II", b, off + 8)
                self.function_starts_blob = (do, ds)
            elif cmd == LC_DATA_IN_CODE:
                do, ds = struct.unpack_from("<II", b, off + 8)
                for e in range(do, do + ds, 8):
                    o, ln, kind = struct.unpack_from("<IHH", b, e)
                    self.data_in_code.append((o, ln, kind))
            off += cs
        self.image_base = next(s.vmaddr for s in self.segments if s.name == "__TEXT")

    def close(self):
        self.m.close(); self._f.close()

    def sha256(self):
        h = hashlib.sha256()
        for i in range(0, len(self.m), 1 << 24):
            h.update(self.m[i:i + (1 << 24)])
        return h.hexdigest()

    def code_sections(self):
        return [s for s in self.sections if s.is_code]

    def section_at(self, va):
        for s in self.sections:
            if s.contains(va):
                return s
        return None

    def segment_at(self, va):
        for s in self.segments:
            if s.vmaddr <= va < s.vmaddr + s.vmsize:
                return s
        return None

    def word_at_off(self, off):
        return struct.unpack_from("<I", self.m, off)[0]

    def word_at(self, va):
        return self.word_at_off(self.section_at(va).off(va))

    def function_starts(self):
        """Sorted unique VAs from LC_FUNCTION_STARTS (ULEB deltas from __TEXT vmaddr)."""
        if not self.function_starts_blob:
            return []
        do, ds = self.function_starts_blob
        b = self.m[do:do + ds]
        out, i, a = [], 0, self.image_base
        while i < len(b):
            d, i = uleb(b, i)
            if d == 0:
                break
            a += d; out.append(a)
        return out
