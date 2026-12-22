"""Places the stubs in the pools.

A pool is a (lo, hi) address range that becomes a new r-x segment. Each has two fronts: sites below the
pool are packed upward from lo, sites above it downward from hi, and in each front the farthest site gets
the slot nearest the edge, because it has the least reach to spare. Helpers are stored once per pool.
The result does not depend on the order of reserve() calls. finish() checks every branch at its final
address and raises PlacementError if one doesn't reach; nothing falls back silently.
"""
import struct

from tools import a64

POOL_ALIGN = 0x4000


class PlacementError(Exception):
    """uncovered: list of {"va": int, "size": int, "reason": str}."""

    def __init__(self, reason, uncovered=()):
        self.reason = reason
        self.uncovered = sorted(uncovered, key=lambda u: u["va"])
        tail = ", ".join(f"{u['va']:#x}({u['size']}B:{u['reason']})" for u in self.uncovered[:8])
        more = f" (+{len(self.uncovered) - 8} more)" if len(self.uncovered) > 8 else ""
        super().__init__(f"{reason}: {len(self.uncovered)} uncovered {tail}{more}")


def _check_pools(pools):
    prev = 0
    for lo, hi in pools:
        if lo >= hi or lo % POOL_ALIGN or hi % POOL_ALIGN:
            raise ValueError(f"pool {lo:#x}-{hi:#x} empty or misaligned")
        if lo < prev:
            raise ValueError(f"pools not sorted/disjoint at {lo:#x}")
        prev = hi
    return list(pools)


def _words_bytes(words):
    return b"".join(struct.pack("<I", w) for w in words)


def _check_desc(va, d):
    if not isinstance(d, dict) or d.get("action") != "stub":
        raise ValueError(f"{va:#x}: allocator only takes action=stub descriptions")
    words, fixups, helpers = d.get("words"), d.get("fixups", []), d.get("helpers", {})
    if not words or not all(isinstance(w, int) and 0 <= w < 1 << 32 for w in words):
        raise ValueError(f"{va:#x}: bad words")
    seen = set()
    for fx in fixups:
        i, op, tgt = fx
        if not (0 <= i < len(words)) or i in seen:
            raise ValueError(f"{va:#x}: bad/duplicate fixup index {i}")
        seen.add(i)
        if op not in ("B", "BL"):
            raise ValueError(f"{va:#x}: bad fixup op {op}")
        if tgt != "resume" and tgt not in helpers:
            raise ValueError(f"{va:#x}: fixup target {tgt!r} undeclared")
        if op == "BL" and tgt == "resume":
            raise ValueError(f"{va:#x}: BL to resume clobbers LR")
    last = [fx for fx in fixups if fx[0] == len(words) - 1]
    if not last or last[0][1] != "B" or last[0][2] != "resume":
        raise ValueError(f"{va:#x}: final word must be fixup B resume")
    for name, hw in helpers.items():
        if not hw or not all(isinstance(w, int) and 0 <= w < 1 << 32 for w in hw):
            raise ValueError(f"{va:#x}: helper {name} bad words")
        if hw[-1] != a64.RET:
            raise ValueError(f"{va:#x}: helper {name} must end in RET")
        if not any(fx[2] == name for fx in fixups):
            raise ValueError(f"{va:#x}: helper {name} declared but unreferenced")


class Allocator:
    def __init__(self, pools):
        self.pools = _check_pools(pools)
        self.req = {}
        self.helper_bytes = {}  # name -> bytes, must be identical across sites
        self.usage = None

    # ---------------------------------------------------------------- queue
    def reserve(self, site_va, description):
        va = int(site_va)
        if va & 3:
            raise ValueError(f"site {va:#x} misaligned")
        if va in self.req:
            raise ValueError(f"duplicate site {va:#x}")
        for lo, hi in self.pools:
            if lo <= va < hi:
                raise ValueError(f"site {va:#x} inside pool {lo:#x}")
        _check_desc(va, description)
        for name, hw in description.get("helpers", {}).items():
            b = _words_bytes(hw)
            if self.helper_bytes.setdefault(name, b) != b:
                raise ValueError(f"helper {name} content differs at {va:#x}")
        self.req[va] = description

    # --------------------------------------------------------------- reach
    def candidates(self, va, size):
        """[(pool index, front, distance)] of the pools whose nearest edge is in reach both ways."""
        out = []
        for k, (lo, hi) in enumerate(self.pools):
            if hi <= va:
                p, front = hi - size, "top"
            else:
                p, front = lo, "bottom"
            if p < lo or p + size > hi:
                continue
            if a64.in_reach(va, p) and a64.in_reach(p + size - 4, va + 4):
                out.append((k, front, abs(va - (hi if front == "top" else lo))))
        return out

    # --------------------------------------------------------------- finish
    def finish(self):
        if not self.pools:
            raise PlacementError("no pools", [{"va": v, "size": 4 * len(d["words"]), "reason": "no pool"}
                                              for v, d in self.req.items()])
        sizes = {va: 4 * len(d["words"]) for va, d in self.req.items()}
        assign, blind = {}, []
        for va in sorted(self.req):
            c = self.candidates(va, sizes[va])
            if c:
                # largest pool first, then nearest edge, then lowest index: static and order independent
                c.sort(key=lambda t: (-(self.pools[t[0]][1] - self.pools[t[0]][0]), t[2], t[0]))
                assign[va] = c[0][:2]
            else:
                blind.append({"va": va, "size": sizes[va], "reason": "blind"})
        if blind:
            raise PlacementError("sites out of reach of every pool", blind)

        fronts = {}
        for va, (k, f) in assign.items():
            fronts.setdefault((k, f), []).append(va)
        stub_at, cursors = {}, {}
        for k, (lo, hi) in enumerate(self.pools):
            bot, top = lo, hi
            for va in sorted(fronts.get((k, "bottom"), [])):  # farthest = lowest first
                stub_at[va] = bot
                bot += sizes[va]
            for va in sorted(fronts.get((k, "top"), []), reverse=True):  # farthest = highest first
                top -= sizes[va]
                stub_at[va] = top
            cursors[k] = [bot, top]
        # helpers per pool, sorted by name, beside the larger front's inner end
        helper_at, helper_owner = {}, {}
        for k, (lo, hi) in enumerate(self.pools):
            names = sorted({n for va, (kk, _) in assign.items() if kk == k for n in self.req[va].get("helpers", {})})
            bot, top = cursors[k]
            if hi - top > bot - lo:
                for n in reversed(names):
                    top -= len(self.helper_bytes[n])
                    helper_at[(k, n)] = top
            else:
                for n in names:
                    helper_at[(k, n)] = bot
                    bot += len(self.helper_bytes[n])
            if bot > top:
                raise PlacementError(f"pool {lo:#x}-{hi:#x} capacity exceeded by {bot - top} bytes",
                                     [{"va": v, "size": sizes[v], "reason": "capacity"}
                                      for v, (kk, _) in assign.items() if kk == k])
            cursors[k] = [bot, top]
            for n in names:
                owner = min(va for va, (kk, _) in assign.items() if kk == k and n in self.req[va].get("helpers", {}))
                helper_owner[(k, n)] = owner

        # resolve and verify every edge at actual PCs
        out, uncovered = {}, []
        for va in sorted(self.req):
            d, p, (k, _) = self.req[va], stub_at[va], assign[va]
            hv = {n: helper_at[(k, n)] for n in d.get("helpers", {})}
            words = list(d["words"])
            edges = [(va, p, "B")]
            try:
                for i, op, tgt in d["fixups"]:
                    pc = p + 4 * i
                    to = va + 4 if tgt == "resume" else hv[tgt]
                    words[i] = a64.branch(op, pc, to)
                    edges.append((pc, to, op))
                site_word = a64.branch("B", va, p)
            except a64.ReachError as e:
                uncovered.append({"va": va, "size": sizes[va], "reason": f"reach:{e}"})
                continue
            writes = [(va, struct.pack("<I", site_word)), (p, _words_bytes(words))]
            for n, hva in hv.items():
                if helper_owner[(k, n)] == va:
                    writes.append((hva, self.helper_bytes[n]))
            out[va] = {"stub": p, "helpers": hv, "edges": sorted(edges), "writes": sorted(writes)}
        if uncovered:
            raise PlacementError("edge verification failed", uncovered)
        self._check_writes(out)
        self.usage = self._usage(stub_at, helper_at, cursors)
        return out

    # --------------------------------------------------------------- checks
    def _check_writes(self, out):
        iv = sorted((a, a + len(b), va) for va, pl in out.items() for a, b in pl["writes"])
        for (a0, a1, v0), (b0, b1, v1) in zip(iv, iv[1:]):
            if b0 < a1:
                raise PlacementError("intersecting writes", [{"va": v1, "size": b1 - b0,
                                                              "reason": f"overlap {v0:#x}@{b0:#x}"}])
        for a0, a1, va in iv:
            if a0 == va:
                continue
            if not any(lo <= a0 and a1 <= hi for lo, hi in self.pools):
                raise PlacementError("write outside the pools", [{"va": va, "size": a1 - a0,
                                                                "reason": f"stray {a0:#x}"}])

    def _usage(self, stub_at, helper_at, cursors):
        usage = []
        for k, (lo, hi) in enumerate(self.pools):
            bot, top = cursors[k]
            usage.append({"pool": [lo, hi], "bottom_used": bot - lo, "top_used": hi - top, "free": top - bot,
                          "stubs": sum(1 for p in stub_at.values() if lo <= p < hi),
                          "helpers": sorted(n for (kk, n) in helper_at if kk == k)})
        return usage

