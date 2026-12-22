"""LC_DYLD_CHAINED_FIXUPS parsing and segment insertion."""
import struct

PTR_FORMATS = {2: "DYLD_CHAINED_PTR_64", 6: "DYLD_CHAINED_PTR_64_OFFSET"}
IMPORT_SIZE = {1: 4, 2: 8, 3: 16}     # imports_format -> entry size
START_NONE, START_MULTI = 0xffff, 0x8000


class FixupError(ValueError):
    pass


def parse(blob):
    if len(blob) < 28:
        raise FixupError("short chained fixups header")
    ver, starts_off, imp_off, sym_off, nimp, ifmt, sfmt = struct.unpack_from("<7I", blob, 0)
    if ver != 0:
        raise FixupError(f"fixups_version {ver}")
    if ifmt not in IMPORT_SIZE or sfmt != 0:
        raise FixupError(f"imports_format {ifmt} symbols_format {sfmt} unsupported")
    seg_count = struct.unpack_from("<I", blob, starts_off)[0]
    seg_offs = list(struct.unpack_from(f"<{seg_count}I", blob, starts_off + 4))
    segs = []
    for i, so in enumerate(seg_offs):
        if not so:
            segs.append(None)
            continue
        base = starts_off + so
        size, page_size, fmt, seg_off, maxv, npages = struct.unpack_from("<IHHQIH", blob, base)
        if fmt not in PTR_FORMATS:
            raise FixupError(f"segment {i}: pointer_format {fmt} unsupported")
        starts = list(struct.unpack_from(f"<{npages}H", blob, base + 22))
        if any(s != START_NONE and s & START_MULTI for s in starts):
            raise FixupError(f"segment {i}: multi-start pages unsupported")
        segs.append({"index": i, "struct_off": base, "size": size, "page_size": page_size, "format": fmt,
                     "segment_offset": seg_off, "max_valid_pointer": maxv, "page_starts": starts,
                     "raw": bytes(blob[base:base + size])})
    isz = IMPORT_SIZE[ifmt]
    imports = []
    for k in range(nimp):
        p = imp_off + k * isz
        if ifmt == 3:
            v = struct.unpack_from("<Q", blob, p)[0]
            ordn, weak, no = v & 0xffff, (v >> 16) & 1, v >> 32
        elif ifmt == 2:
            v, addend = struct.unpack_from("<Ii", blob, p)
            ordn, weak, no = v & 0xff, (v >> 8) & 1, v >> 9
        else:
            v = struct.unpack_from("<I", blob, p)[0]
            ordn, weak, no = v & 0xff, (v >> 8) & 1, v >> 9
        end = blob.index(b"\0", sym_off + no)
        imports.append((ordn, weak, bytes(blob[sym_off + no:end]).decode()))
    return {"version": ver, "starts_offset": starts_off, "imports_offset": imp_off, "symbols_offset": sym_off,
            "imports_count": nimp, "imports_format": ifmt, "seg_count": seg_count, "seg_info": seg_offs,
            "segments": segs, "imports": imports}


def insert_segments(blob, old_to_new, new_count):
    """Return a rebuilt blob whose starts_in_image has new_count entries; old segment i moves to
    old_to_new[i]; inserted segments get offset 0 (no fixups). Everything after the starts_in_image
    array is shifted verbatim by an 8-aligned delta and every offset that points past it is updated."""
    f = parse(blob)
    so, n = f["starts_offset"], f["seg_count"]
    if sorted(old_to_new) != list(range(n)) or len(set(old_to_new.values())) != n:
        raise FixupError("segment mapping does not cover all old segments")
    arr_end = so + 4 + 4 * n
    targets = [f["imports_offset"], f["symbols_offset"]] + [so + o for o in f["seg_info"] if o]
    if min(targets) < arr_end:
        raise FixupError("chained fixups data precedes end of starts_in_image; layout unsupported")
    if so < 28:
        raise FixupError("starts_in_image overlaps header")
    delta = (4 * (new_count - n) + 7) & ~7
    new_offs = [0] * new_count
    for i, o in enumerate(f["seg_info"]):
        new_offs[old_to_new[i]] = o + delta if o else 0
    hdr = bytearray(blob[:so])
    struct.pack_into("<I", hdr, 8, f["imports_offset"] + delta)
    struct.pack_into("<I", hdr, 12, f["symbols_offset"] + delta)
    arr = struct.pack(f"<I{new_count}I", new_count, *new_offs)
    pad = b"\0" * (delta - 4 * (new_count - n))
    out = bytes(hdr) + arr + pad + bytes(blob[arr_end:])
    return out
