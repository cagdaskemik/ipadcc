"""Turns census sites into the patch ledger: one row per site, with the stub and helper bytes it needs."""
import struct
from collections import Counter

from tools.memory.emit import describe as memory
from tools.numeric.emit import describe as numeric

from .image import LayoutError, pool_gaps, round_up
from .islands import Allocator, PlacementError
from .writer import plan_insert, shift_of

EMITTERS = {**dict.fromkeys(("lse", "rcpc", "rcpc2", "pac"), memory),
            **dict.fromkeys(("fjcvtzs", "frint", "fp16", "crc", "dot", "sha3", "sha512"), numeric)}


def _decide(site, allow):
    """The emitter's answer for a site, or why it isn't asked."""
    kind, family = site["kind"], site["family"]
    if kind != "code":
        return {"action": "data" if kind == "data" else "unresolved", "rule": f"kind:{kind}"}
    if allow is not None and site["va"] not in allow:
        return {"action": "trap", "rule": "pilot:not-allowed"}
    if family not in EMITTERS:
        return {"action": "unresolved", "rule": f"family:{family}"}
    return EMITTERS[family](site)


def _place(pools, sites, decided, fallback):
    """Place all stubs. With fallback, a site no pool can reach keeps its word for the emulator."""
    fallen = Counter()
    while True:
        al = Allocator(pools)
        for s in sites:
            if decided[s["va"]]["action"] == "stub":
                al.reserve(int(s["va"], 16), decided[s["va"]])
        try:
            return al.finish(), al.usage, fallen
        except PlacementError as e:
            if not fallback or any(u["reason"].split(":")[0] not in ("blind", "reach") for u in e.uncovered):
                raise
            family = {s["va"]: s["family"] for s in sites}
            for u in e.uncovered:       # at least one, so this ends
                va = hex(u["va"])
                decided[va] = {"action": "trap", "rule": f"fallback:{u['reason']}"}
                fallen[family[va]] += 1


def _segments(gaps, usage):
    """The used ends of each gap as pool segments [(name, vmaddr, size)]."""
    tag = {v: k[0].upper() for k, v in gaps.items()}
    out = []
    for u in usage:
        lo, hi = u["pool"]
        bottom, top = round_up(u["bottom_used"]), round_up(u["top_used"])
        if bottom + top > hi - lo:
            raise LayoutError(f"pool {lo:#x}-{hi:#x}: both ends share a page")
        if bottom:
            out.append((f"__IPA_{tag[lo, hi]}0", lo, bottom))
        if top:
            out.append((f"__IPA_{tag[lo, hi]}1", hi - top, top))
    return sorted(out, key=lambda p: p[1])


def build(img, sites, allow=None, fallback=False):
    """Returns (rows, pools, {"usage", "fallback"}). allow: addresses to patch, None for all."""
    gaps = pool_gaps(img)
    decided = {s["va"]: _decide(s, allow) for s in sites}
    placed, usage, fallen = _place(sorted(gaps.values()), sites, decided, fallback)
    pools = _segments(gaps, usage)
    plan = plan_insert(img, pools)
    fileoff = [(lo, lo + size, plan["pool_fileoff"][name]) for name, lo, size in pools]

    def block(role, name, va, data):
        off = next(o + va - lo for lo, hi, o in fileoff if lo <= va < hi)
        return {"id": name, "role": role, "va": hex(va), "out_off": hex(off), "bytes": data.hex()}
    rows = []
    for s in sites:
        va, d = int(s["va"], 16), decided[s["va"]]
        off = img.off(va)
        old = f"{int(s['word'], 16):#010x}"
        row = {"v": 1, "sha256": s["sha256"], "va": hex(va), "off": hex(off),
               "out_off": hex(off + shift_of(plan["points"], off)), "old": old, "new": old, "action": d["action"],
               "rule": d["rule"], "resume": None, "blocks": [], "refs": [], "edges": []}
        if d["action"] == "inline":
            row["new"] = f"{d['word']:#010x}"
        elif d["action"] == "stub":
            p = placed[va]
            data = dict(p["writes"])
            row["new"] = f"{struct.unpack('<I', data[va])[0]:#010x}"
            row["resume"] = hex(va + 4)
            row["blocks"].append(block("stub", f"stub:{va:#x}", p["stub"], data[p["stub"]]))
            row["blocks"] += [block("helper", f"helper:{n}@{h:#x}", h, data[h])
                              for n, h in sorted(p["helpers"].items()) if h in data]
            row["refs"] = [f"stub:{va:#x}"] + [f"helper:{n}@{h:#x}" for n, h in sorted(p["helpers"].items())]
            row["edges"] = [{"from": hex(f), "to": hex(t), "op": op} for f, t, op in p["edges"]]
        rows.append(row)
    return rows, pools, {"usage": usage, "fallback": dict(fallen)}


def writes(rows):
    """[(output offset, bytes)] of every changed word and every block."""
    w = [(int(r["out_off"], 16), struct.pack("<I", int(r["new"], 16))) for r in rows if r["new"] != r["old"]]
    w += [(int(b["out_off"], 16), bytes.fromhex(b["bytes"])) for r in rows for b in r["blocks"]]
    w.sort()
    for (a, x), (b, _) in zip(w, w[1:]):
        if b < a + len(x):
            raise LayoutError(f"intersecting writes at output offset {b:#x}")
    return w
