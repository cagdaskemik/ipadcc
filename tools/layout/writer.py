"""Mach-O writer: insert r-x segments without sections (pools) into gaps of the address space.

No existing address, protection, section index or byte changes. Pools take file space in address order,
so later file offsets move and every load command field holding one is translated. __LINKEDIT moves up
only when a pool takes its place. The chained fixups get an empty entry per new segment.
"""
import os
import struct

from . import fixups as fx
from .image import (LC_CHAINED, LC_DYSYMTAB, LC_SEGMENT_64, LC_SYMTAB, LINKEDIT_DATA, PAGE, LayoutError, Macho,
                    round_up)


def plan_insert(img, pools):
    """pools: [(name, vmaddr, vmsize)] -> plan dict with new segment order and offset translations."""
    pools = sorted(pools, key=lambda p: p[1])
    segs = img.segs
    names = {s["name"] for s in segs}
    le = segs[-1]
    vms = [s for s in segs if s["vmsize"] and s["name"] != "__PAGEZERO"]
    ins = []  # (pool, next_segment_name)
    for name, lo, size in pools:
        if not name.startswith("__") or len(name) > 16 or name in names:
            raise LayoutError(f"bad/duplicate pool name {name!r}")
        names.add(name)
        if lo % PAGE or size % PAGE or size <= 0:
            raise LayoutError(f"pool {name} {lo:#x}+{size:#x} not page aligned")
        hi = lo + size
        if lo >= le["vmaddr"]:
            prev_end = max(s["vmaddr"] + s["vmsize"] for s in vms if s is not le)
            if lo < prev_end:
                raise LayoutError(f"pool {name} overlaps segments")
            ins.append(((name, lo, size), "__LINKEDIT"))
            continue
        nxt = next((s for s in vms if s["vmaddr"] >= hi), None)
        prv = [s for s in vms if s["vmaddr"] + s["vmsize"] <= lo]
        if nxt is None or not prv or prv[-1] is not vms[vms.index(nxt) - 1]:
            raise LayoutError(f"pool {name} {lo:#x}-{hi:#x} is not inside a VM gap")
        if nxt is le:
            raise LayoutError(f"pool {name} below __LINKEDIT must use a gap between mapped segments")
        ins.append(((name, lo, size), nxt["name"]))
    for (a, _), (b, _) in zip(ins, ins[1:]):
        if b[1] < a[1] + a[2]:
            raise LayoutError(f"pools {a[0]} and {b[0]} overlap")
    le_new_vm = max([le["vmaddr"]] + [p[1] + p[2] for p, n in ins if n == "__LINKEDIT"])
    # file insertion points: before the next original segment's (old) fileoff
    points = sorted(((img.seg(n)["fileoff"], p) for p, n in ins), key=lambda t: (t[0], t[1][1]))
    fileoff, run = {}, 0
    for pos, p in points:
        fileoff[p[0]] = pos + run
        run += p[2]
    hdr_need = 72 * len(pools)
    end = 32 + img.sizeofcmds
    if end + hdr_need > img.first_sect:
        raise LayoutError(f"header slack {img.first_sect - end} < {hdr_need}")
    if any(img.m[end:end + hdr_need]):
        raise LayoutError("header slack not zero")
    return {"pools": [p for p, _ in ins], "next": {p[0]: n for p, n in ins}, "points": points,
            "pool_fileoff": fileoff, "linkedit_vmaddr": le_new_vm}


def shift_of(points, old_off):
    return sum(p[2] for pos, p in points if pos <= old_off)


def write(src, dst, pools):
    """Write `src` with the pools inserted to `dst`."""
    with Macho(src) as img:
        _write(img, plan_insert(img, pools), dst)


def _write(img, plan, dst):
    points = plan["points"]
    le = img.segs[-1]
    fx_off, fx_size = img.blob_range("CHAINED_FIXUPS")
    old_blob = img.blob("CHAINED_FIXUPS")
    seg_count = fx.parse(old_blob)["seg_count"]
    if seg_count != len(img.segs):
        raise LayoutError(f"chained seg_count {seg_count} != {len(img.segs)} segments")
    # new segment order: VM order with pools inserted before their next segment; pagezero stays first
    pool_by_next = {}
    for p in plan["pools"]:
        pool_by_next.setdefault(plan["next"][p[0]], []).append(p)
    order = [n for s in img.segs for n in [p[0] for p in pool_by_next.get(s["name"], [])] + [s["name"]]]
    new_blob = fx.insert_segments(old_blob, {i: order.index(s["name"]) for i, s in enumerate(img.segs)}, len(order))
    g = round_up(len(new_blob) - fx_size, 16) if len(new_blob) > fx_size else 0

    def T(off):  # translate a pristine file offset
        t = off + shift_of(points, off)
        if off >= fx_off + fx_size:
            t += g
        return t

    # build new load commands
    cmds = []
    for c in img.cmds:
        raw = bytearray(c["raw"])
        if c["cmd"] == LC_SEGMENT_64:
            s = next(x for x in img.segs if x["raw"] == c["raw"])
            for p in pool_by_next.get(s["name"], []):
                cmds.append(_pool_cmd(p, plan["pool_fileoff"][p[0]]))
            if s["filesize"]:
                struct.pack_into("<Q", raw, 40, T(s["fileoff"]))
            for k, sec in enumerate(s["sections"]):
                if sec["offset"]:
                    struct.pack_into("<I", raw, 72 + k * 80 + 48, T(sec["offset"]))
            if s is le:
                fs = le["filesize"] + g
                struct.pack_into("<QQQQ", raw, 24, plan["linkedit_vmaddr"], max(le["vmsize"], round_up(fs)),
                                 T(le["fileoff"]), fs)
        elif c["cmd"] in LINKEDIT_DATA:
            do, ds = struct.unpack_from("<II", raw, 8)
            if c["cmd"] == LC_CHAINED:
                struct.pack_into("<II", raw, 8, T(do), len(new_blob))
            else:
                struct.pack_into("<I", raw, 8, T(do))
        elif c["cmd"] == LC_SYMTAB:
            so, ns, sto, sts = struct.unpack_from("<IIII", raw, 8)
            struct.pack_into("<I", raw, 8, T(so) if ns else so)
            struct.pack_into("<I", raw, 16, T(sto) if sts else sto)
        elif c["cmd"] == LC_DYSYMTAB:
            io_, n = struct.unpack_from("<II", raw, 56)
            if n:
                struct.pack_into("<I", raw, 56, T(io_))
        cmds.append(bytes(raw))
    hdr_cmds = b"".join(cmds)
    with open(dst, "wb") as out:
        cur = 0
        for pos, p in points + [(le["fileoff"], None)]:
            while cur < pos:
                chunk = bytes(img.m[cur:min(pos, cur + (1 << 24))])
                if cur == 0:
                    head = chunk[:16] + struct.pack("<II", len(cmds), len(hdr_cmds)) + chunk[24:32] + hdr_cmds
                    chunk = head + chunk[len(head):]
                out.write(chunk)
                cur += len(chunk)
            if p is not None:
                out.write(b"\0" * p[2])
        out.write(img.m[le["fileoff"]:fx_off])
        out.write(new_blob.ljust(fx_size + g, b"\0"))
        out.write(img.m[fx_off + fx_size:])
    os.chmod(dst, 0o755)


def _pool_cmd(p, fileoff):
    name, vm, size = p
    return struct.pack("<II16sQQQQiiII", LC_SEGMENT_64, 72, name.encode(), vm, size, fileoff, size, 5, 5, 0, 0)
