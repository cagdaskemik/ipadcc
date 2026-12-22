"""Checks a layout against its inputs without using the writer or the encoder.

base_edits(pristine, base)      the only edits before the layout: build version, one added dylib, imports moved to it
compare(base, out, pools, ...)  every byte of the output is predicted from base, the plan and the ledger
ledger(rows, sites, base, out)  one row per site, and each stub's branches go where the row says
Each returns a list of problems. Only the code signature is not predicted; compare() returns its range.
"""
import struct
from bisect import bisect_left
from collections import deque

from . import fixups as fx
from .image import (LC_BUILD, LC_CHAINED, LC_DYSYMTAB, LC_LOAD_DYLIB, LC_SEGMENT_64, LC_SIGNATURE, LC_SYMTAB, DYLIBS,
                    LINKEDIT_DATA, LayoutError, round_up)

CHUNK = 1 << 24
RET = 0xd65f03c0
UNCHANGED = ("trap", "data", "unresolved", "block")


def _first_diff(exp, got):
    return next(i for i in range(max(len(exp), len(got))) if exp[i:i + 1] != got[i:i + 1])


def _header(img, cmds):
    """Mach header of `img` with these load commands instead of its own."""
    return bytes(img.m[:16]) + struct.pack("<II", len(cmds), sum(map(len, cmds))) + bytes(img.m[24:32]) + b"".join(cmds)


def _header_problem(exp, out):
    got = bytes(out.m[:len(exp)])
    if exp == got:
        return []
    at = _first_diff(exp, got)
    cmd = next((c for c in out.cmds if c["off"] <= at < c["off"] + c["size"]), None)
    where = f"load command {cmd['i']} ({cmd['cmd']:#x}) +{at - cmd['off']:#x}" if cmd else "mach header"
    return [f"{where} differs from plan at offset {at:#x}"]


# ---------------------------------------------------------------- pristine -> base

def base_edits(pristine, base):
    """(problems, names of the imports moved to the added dylib)."""
    kinds = [c["cmd"] for c in base.cmds[len(pristine.cmds):]]
    added = [c["raw"] for c in base.cmds[len(pristine.cmds):]]
    if len(base.cmds) < len(pristine.cmds) or kinds not in ([], [LC_LOAD_DYLIB]):
        return ["base adds something other than one dylib"], []
    cmds = [x["raw"][:8] + y["raw"][8:20] + x["raw"][20:] if x["cmd"] == LC_BUILD else x["raw"]
            for x, y in zip(pristine.cmds, base.cmds)]
    exp = _header(pristine, cmds + added)
    problems = _header_problem(exp, base)
    if pristine.size != base.size:
        return problems + ["base size differs from pristine"], []
    blob_off, _ = pristine.blob_range("CHAINED_FIXUPS")
    f = fx.parse(pristine.blob("CHAINED_FIXUPS"))
    size = fx.IMPORT_SIZE[f["imports_format"]]
    lo = blob_off + f["imports_offset"]
    hi = lo + f["imports_count"] * size
    for a, b in ((len(exp), lo), (hi, base.size)):
        for i in range(a, b, CHUNK):
            x, y = pristine.m[i:min(b, i + CHUNK)], base.m[i:min(b, i + CHUNK)]
            if x != y:
                problems.append(f"base differs from pristine at offset {i + _first_diff(x, y):#x}")
                break
    ordinal = sum(c["cmd"] in DYLIBS for c in base.cmds) if added else None
    width = 2 if f["imports_format"] == 3 else 1      # bytes of the library ordinal, at the start of an entry
    moved = []
    for k in range(f["imports_count"]):
        x, y = pristine.m[lo + k * size:lo + (k + 1) * size], base.m[lo + k * size:lo + (k + 1) * size]
        if x != y:
            moved.append(f["imports"][k][2])
            if x[width:] != y[width:] or int.from_bytes(y[:width], "little") != ordinal:
                problems.append(f"import {moved[-1]} changed to something other than the added dylib")
    return problems, moved


# ---------------------------------------------------------------- base -> output

def _placed(base, pools):
    """Segments and pools of the output in address order: [(name, vmaddr, size or None, segment or None, fileoff)]."""
    le = base.seg("__LINKEDIT")
    top = max([le["vmaddr"]] + [lo + size for _, lo, size in pools if lo >= le["vmaddr"]])
    order = [(top if s is le else s["vmaddr"], s["name"], None, s) for s in base.segs]
    order = sorted(order + [(lo, name, size, None) for name, lo, size in pools], key=lambda r: r[0])
    out, waiting, shift = [], [], 0
    for vm, name, size, seg in order:
        if seg is None:
            waiting.append((name, vm, size))
            continue
        if seg["filesize"]:
            for p, lo, z in waiting:
                out.append((p, lo, z, None, seg["fileoff"] + shift))
                shift += z
            waiting = []
        out.append((name, vm, None, seg, seg["fileoff"] + shift if seg["filesize"] else 0))
    return out


def _fixups_blob(blob, base, placed):
    """The chained fixups with one empty starts entry per pool."""
    f = fx.parse(blob)
    start, n = f["starts_offset"], f["seg_count"]
    grow = round_up(4 * (len(placed) - n), 8)
    old = dict(zip((s["name"] for s in base.segs), f["seg_info"]))
    starts = [old.get(p[0], 0) for p in placed]
    return (blob[:8] + struct.pack("<II", f["imports_offset"] + grow, f["symbols_offset"] + grow) + blob[16:start]
            + struct.pack(f"<{len(placed) + 1}I", len(placed), *(o + grow if o else 0 for o in starts))
            + bytes(grow - 4 * (len(placed) - n)) + blob[start + 4 + 4 * n:])


def _commands(base, placed, shift_le, grow, fixups_size, signature, linkedit):
    """Load commands of the output. shift_le moves linkedit offsets, grow those behind the fixups as well."""
    end = sum(base.blob_range("CHAINED_FIXUPS"))

    def moved(off):
        return off + shift_le + (grow if off >= end else 0)
    at = {name: (vm, fileoff) for name, vm, _, _, fileoff in placed}
    pool_cmds, segs = {}, []
    for name, vm, size, seg, fileoff in placed:
        if seg is None:
            segs.append(struct.pack("<II16s4Q4I", LC_SEGMENT_64, 72, name.encode(), vm, size, fileoff, size,
                                    5, 5, 0, 0))
        else:
            pool_cmds[name], segs = segs, []
    out = []
    for c in base.cmds:
        if c["cmd"] == LC_SIGNATURE and signature:
            continue                    # the signer drops it and adds its own at the end
        raw = bytearray(c["raw"])

        def put(at, *values, fmt="I"):
            struct.pack_into(f"<{len(values)}{fmt}", raw, at, *values)
        if c["cmd"] == LC_SEGMENT_64:
            seg = next(s for s in base.segs if s["raw"] == c["raw"])
            vm, fileoff = at[seg["name"]]
            out += pool_cmds[seg["name"]]
            if seg["filesize"]:
                put(40, fileoff, fmt="Q")
            for k, s in enumerate(seg["sections"]):
                if s["offset"]:
                    put(72 + 80 * k + 48, s["offset"] - seg["fileoff"] + fileoff)
            if seg["name"] == "__LINKEDIT":
                put(24, vm, linkedit[0], fileoff, linkedit[1], fmt="Q")
        elif c["cmd"] == LC_CHAINED:
            put(8, moved(c["data"][0]), fixups_size)
        elif c["cmd"] in LINKEDIT_DATA:
            put(8, moved(c["data"][0]))
        elif c["cmd"] == LC_SYMTAB:
            symoff, nsyms, stroff, strsize = struct.unpack_from("<4I", raw, 8)
            put(8, moved(symoff) if nsyms else symoff)
            put(16, moved(stroff) if strsize else stroff)
        elif c["cmd"] == LC_DYSYMTAB:
            off, n = struct.unpack_from("<2I", raw, 56)
            put(56, moved(off) if n else off)
        out.append(bytes(raw))
    if signature:
        out.append(struct.pack("<4I", LC_SIGNATURE, 16, *signature))
    return out


def compare(base, out, pools, writes=(), signed=False):
    """(problems, signature range or None). writes: [(output offset, bytes)], the ledger's edits.
    With signed=True the signature and the __LINKEDIT size that covers it are the signer's."""
    problems = []
    placed = _placed(base, pools)
    le = base.seg("__LINKEDIT")
    le_off = placed[-1][4]
    shift_le = le_off - le["fileoff"]
    fx_off, fx_size = base.blob_range("CHAINED_FIXUPS")
    blob = _fixups_blob(base.blob("CHAINED_FIXUPS"), base, placed)
    grow = round_up(max(0, len(blob) - fx_size), 16)
    end = le["fileoff"] + le["filesize"]        # of what is compared, as a base offset
    filesize = le["filesize"] + grow
    vmsize = max(le["vmsize"], round_up(filesize))
    signature = None
    if signed:
        old = next((c["data"] for c in base.cmds if c["cmd"] == LC_SIGNATURE), None)
        end = old[0] if old else end
        signature = out.blob_range("CODE_SIGNATURE")
        le_out = out.seg("__LINKEDIT")
        vmsize, filesize = le_out["vmsize"], le_out["filesize"]
        if signature[0] != round_up(end + shift_le + grow, 16) or sum(signature) != out.size:
            problems.append(f"signature {signature[0]:#x}+{signature[1]:#x} is not the end of the file")
        if vmsize != round_up(filesize):
            problems.append(f"__LINKEDIT vmsize {vmsize:#x} does not fit its {filesize:#x} bytes")
    header = _header(base, _commands(base, placed, shift_le, grow, len(blob), signature, (vmsize, filesize)))
    problems += _header_problem(header, out)

    # the whole file as consecutive pieces: (label, output start, size, base offset | bytes | None for zeros)
    pieces = [("header", 0, len(header), header)]
    files = [p for p in placed if p[3] is None or p[3]["filesize"]]
    for (name, _, size, seg, fileoff), nxt in zip(files, files[1:]):
        lo = max(fileoff, len(header))
        pieces.append((name, lo, nxt[4] - lo, None if seg is None else lo - fileoff + seg["fileoff"]))
    after = fx_off + fx_size
    pieces += [("__LINKEDIT", le_off, fx_off - le["fileoff"], le["fileoff"]),
               ("chained fixups", fx_off + shift_le, fx_size + grow, blob.ljust(fx_size + grow, b"\0")),
               ("__LINKEDIT", after + shift_le + grow, end - after, after)]
    if signature:
        pad = end + shift_le + grow
        pieces += [("signature padding", pad, signature[0] - pad, None), ("signature", *signature, "excluded")]
    executable = {name for name, _, _, seg, _ in placed if seg is None or seg["raw"][60] & 4}
    problems += _pieces(pieces, executable, sorted(writes), base, out)
    return problems + _consistent(base, out), signature


def _pieces(pieces, executable, writes, base, out):
    """Compare the output with the pieces, which must follow each other without a gap, after applying the writes."""
    problems = []
    cur = done = 0
    starts = [w[0] for w in writes]
    for label, lo, size, src in pieces:
        if lo != cur:
            raise LayoutError(f"check does not cover {cur:#x}-{lo:#x} before {label}")
        cur += size
        mine = deque(writes[bisect_left(starts, lo):bisect_left(starts, cur)] if label in executable else ())
        done += len(mine)
        if src == "excluded" or label == "header":
            continue
        for i in range(lo, cur, CHUNK):
            end = min(cur, i + CHUNK)
            if src is None:
                exp = bytearray(end - i)
            elif isinstance(src, bytes):
                exp = bytearray(src[i - lo:end - lo])
            else:
                exp = bytearray(base.m[src + i - lo:src + end - lo])
            while mine and mine[0][0] < end:
                at, data = mine[0]
                a, b = max(at, i), min(at + len(data), end)
                exp[a - i:b - i] = data[a - at:b - at]
                if at + len(data) > end:
                    break               # the rest is in the next chunk
                mine.popleft()
            got = out.m[i:end]
            if exp != got:
                problems.append(f"{label}: unexplained byte at output offset {i + _first_diff(exp, got):#x}")
                break
    if cur != out.size:
        problems.append(f"output is {out.size:#x} bytes, plan says {cur:#x}")
    if done != len(writes):
        problems.append(f"{len(writes) - done} ledger writes outside executable segments")
    return problems


def _consistent(base, out):
    """What the kernel and dyld need, read from the output alone, in case plan and prediction are wrong together."""
    problems = []
    for s in out.segs:
        for x in s["sections"]:
            if x["offset"] and x["offset"] - s["fileoff"] != x["addr"] - s["vmaddr"]:
                problems.append(f"section {s['name']},{x['sect']}: file offset and address disagree")
    old, new = (fx.parse(i.blob("CHAINED_FIXUPS")) for i in (base, out))
    if old["imports"] != new["imports"]:
        problems.append("chained imports differ")
    starts = {s["name"]: f and f["raw"] for s, f in zip(base.segs, old["segments"])}
    if new["seg_count"] != len(out.segs):
        problems.append("chained fixups do not cover every segment")
    for s, f in zip(out.segs, new["segments"]):
        if (f and f["raw"]) != starts.get(s["name"]):
            problems.append(f"chained starts of {s['name']} differ")
    return problems


# ---------------------------------------------------------------- ledger

def branch(word, pc):
    """(op, target) of a PC-relative branch, else None. Not shared with tools/a64.py: this checks what that wrote."""
    def target(lsb, bits):
        v = word >> lsb & (1 << bits) - 1
        return pc + 4 * (v - (1 << bits) if v >> bits - 1 else v)
    if word >> 26 & 0x1f == 0b00101:
        return "BL" if word >> 31 else "B", target(0, 26)
    if word >> 25 == 0b0101010 or word >> 25 & 0x3f == 0b011010:
        return "cond", target(5, 19)
    if word >> 25 & 0x3f == 0b011011:
        return "cond", target(5, 14)
    return None


def _branches(block, va):
    """Branches that leave the block, as (from, to, op)."""
    out = []
    for i, (w,) in enumerate(struct.iter_unpack("<I", block)):
        b = branch(w, va + 4 * i)
        if b and not va <= b[1] < va + len(block):
            out.append((va + 4 * i, b[1], b[0]))
    return out


def ledger(rows, sites, base, out):
    problems = []
    if [r["va"] for r in rows] != [s["va"] for s in sites]:
        have, want = {r["va"] for r in rows}, {s["va"] for s in sites}
        return [f"ledger rows are not the census sites: missing {sorted(want - have)[:3]}, "
                f"extra {sorted(have - want)[:3]}"]
    helpers = {}
    for r in rows:
        for b in r["blocks"]:
            va, data = int(b["va"], 16), bytes.fromhex(b["bytes"])
            if out.off(va) != int(b["out_off"], 16):
                problems.append(f"{b['id']}: out_off is not where {b['va']} is mapped")
            if b["role"] == "helper":
                helpers[b["id"]] = va
                if _branches(data, va) or data[-4:] != struct.pack("<I", RET):
                    problems.append(f"{b['id']}: helper leaves its own code")
    for r, s in zip(rows, sites):
        bad = _row(r, s, base, out, helpers)
        if bad:
            problems.append(f"{r['va']}: {bad}")
    return problems


def _row(r, s, base, out, helpers):
    va, old, new, action = int(r["va"], 16), int(r["old"], 16), int(r["new"], 16), r["action"]
    if old != int(s["word"], 16):
        return "old word is not the census word"
    if (base.off(va), out.off(va)) != (int(r["off"], 16), int(r["out_off"], 16)):
        return "offsets do not match the address"
    if s["kind"] != "code" and action not in ("data", "unresolved"):
        return f"{action} on a site that is not code"
    if action != "stub":
        if r["blocks"] or r["edges"] or r["resume"] is not None:
            return f"{action} with a stub"
        if (new == old) != (action in UNCHANGED) or action not in UNCHANGED + ("inline",):
            return f"{action} with word {r['old']} -> {r['new']}"
        return None
    stubs = [b for b in r["blocks"] if b["role"] == "stub"]
    if len(stubs) != 1:
        return "needs exactly one stub"
    at, data, resume = int(stubs[0]["va"], 16), bytes.fromhex(stubs[0]["bytes"]), va + 4
    if branch(new, va) != ("B", at):
        return "site does not branch to its stub"
    if r["resume"] != hex(resume) or branch(struct.unpack("<I", data[-4:])[0], at + len(data) - 4) != ("B", resume):
        return f"stub does not return to {resume:#x}"
    allowed = {helpers.get(ref) for ref in r["refs"] if ref != stubs[0]["id"]}
    edges = _branches(data, at)
    for pc, to, op in edges:
        if to not in allowed and (op, to) != ("B", resume):
            return f"{op} at {pc:#x} goes to {to:#x}, not to a helper or back"
    if sorted((int(e["from"], 16), int(e["to"], 16), e["op"]) for e in r["edges"]) != sorted([(va, at, "B")] + edges):
        return "recorded edges are not the branches in the stub"
    return None
