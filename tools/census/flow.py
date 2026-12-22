"""Which words are code: follow control flow from known entry points.

A word is proved code only when execution can get there: start at the roots (see entry_points), run forward to the next terminator, and follow every direct branch and
decoded jump table met on the way. A word nobody reaches proves nothing by looking like a branch, and taking an address
(ADR, ADRP+ADD, a pointer in data) isn't a jump, so neither adds an entry. What stays unreached stays unproved.

Terminators: RET/RETAA/RETAB, B, BR/BRAA.., BRK, UDF (0x0000xxxx), ERET. The caller adds words no CPU can decode.
BL falls through.
"""
import bisect

import numpy as np

from .lsda import landing_pads

CHUNK = 1 << 22
NEVER = 1 << 62
FRAME = 0xa9bf7bfd, 0x910003fd  # stp x29, x30, [sp, #-16]! ; mov x29, sp


def entry_points(img):
    """Roots by name. Bun's compiled JavaScript has no function starts, so there a function is recognised by its frame
    setup: two exact words, 64 bits that no constant in the code matches by chance."""
    roots = {"fstart": [a for a in img.function_starts() if (s := img.section_at(a)) and s.is_code],
             "landing-pad": landing_pads(img)[0], "frame": []}
    for s in img.code_sections():
        if s.seg == "__BUN_CODE":
            w = np.frombuffer(img.m, dtype="<u4", count=s.size // 4, offset=s.offset)
            roots["frame"] += (s.addr + 4 * np.nonzero((w[:-1] == FRAME[0]) & (w[1:] == FRAME[1]))[0]).tolist()
    return roots


def _uniq(a):
    a = np.sort(a)  # np.unique hashes first, which is ten times slower here
    return a[np.diff(a, prepend=-1) != 0]


def _sx(v, n):
    return v - ((v >> (n - 1) & 1) << n)


def _terminators(w):
    return (((w & 0xfffffc1f) == 0xd65f0000) | (w == 0xd65f0bff) | (w == 0xd65f0fff)   # RET, RETAA/AB
            | ((w & 0xfc000000) == 0x14000000)                                        # B
            | ((w & 0xfffffc1f) == 0xd61f0000) | ((w & 0xfefff800) == 0xd61f0800)     # BR, BRAA/BRAB/BRAAZ..
            | ((w & 0xffe0001f) == 0xd4200000)                                        # BRK
            | ((w & 0xffff0000) == 0x00000000)                                        # UDF
            | (w == 0xd69f03e0))                                                      # ERET


def branch_targets(w, pc):
    """Targets of the direct branches among words w at addresses pc."""
    out = []
    for hit, shift, bits in (((w & 0x7c000000) == 0x14000000, 0, 26),                                 # B, BL
                             (((w & 0xff000010) == 0x54000000) | ((w & 0x7e000000) == 0x34000000), 5, 19),  # B.cond, CB(N)Z
                             ((w & 0x7e000000) == 0x36000000, 5, 14)):                                # TB(N)Z
        out.append(pc[hit] + 4 * _sx((w[hit] >> shift).astype(np.int64) & ((1 << bits) - 1), bits))
    return np.concatenate(out)


def _adr(x):
    return _sx((x >> 5 & 0x7ffff) << 2 | x >> 29 & 3, 21)


def _adrp_add(p, x, pc, reg):
    """Address built by `adrp r, page ; add reg, r, #lo` (words p, x; p at pc), or None."""
    if x & 0xffc0001f == 0x91000000 | reg and p & 0x9f00001f == 0x90000000 | x >> 5 & 31:
        return (pc & ~0xfff) + (_adr(p) << 12) + (x >> 10 & 0xfff)
    return None


LOADS = {0xb8a06800: (4, True), 0x38606800: (1, False), 0x78606800: (2, False)}  # ldrsw, ldrb, ldrh with a register index


def indirect_targets(img, words, br, func=None):
    """Targets of the BR at address br, where `words` are the instructions just before it: a long jump
    (adrp/add/br) or a jump table. None when it is neither.

    clang:  adrp/add tab ; adr base ; ldr{b,h,sw} e, [tab, i] ; add x, base, e, lsl #n ; br x
    JSC:    adrp/add x, tab ; ldrsw e, [x, i] ; add x, x, e ; br x        (offsets from the table itself)

    A compare of the index gives the table's length. clang leaves it out when the index type already limits it; such a
    table is read for the 256 values of a byte, or until an entry leaves the function `func` = (start, end). Reading
    past its real end still only gives addresses inside a compiled function, which holds nothing but instructions.
    """
    n = len(words)
    pc = lambda j: br - 4 * (n - j)
    xb = img.word_at(br) >> 5 & 31
    if n >= 2:
        t = _adrp_add(words[-2], words[-1], br - 8, xb)
        if t is not None:
            return {t}
    add = base = load = tab = bound = None
    for j in range(n - 1, -1, -1):
        x = words[j]
        if add is None:
            if x & 0xff20001f == 0x8b000000 | xb and not x >> 22 & 3:
                add = (x >> 5 & 31, x >> 16 & 31, x >> 10 & 63)  # base register, entry register, shift
        elif load is None and x & 31 == add[1] and x & 0xffe0ec00 in LOADS:
            load = (LOADS[x & 0xffe0ec00], x >> 5 & 31, x >> 16 & 31)  # entry type, table register, index register
        elif base is None and x & 0x9f00001f == 0x10000000 | add[0]:
            base = pc(j) + _adr(x)
        elif load and tab is None and j and _adrp_add(words[j - 1], x, pc(j - 1), load[1]) is not None:
            tab = _adrp_add(words[j - 1], x, pc(j - 1), load[1])
        elif load and bound is None and x & 0x7fc0001f == 0x7100001f and x >> 5 & 31 == load[2]:
            bound = x >> 10 & 0xfff  # cmp index, #n ; the branch after it tells whether n itself is allowed
            bound += words[j + 1] & 0xff00001f != 0x54000002  # b.hs leaves only 0..n-1
    if load and add[0] == load[1]:
        base = tab
    if None in (add, base, load, tab) or bound is None and func is None:
        return None
    (size, signed), s = load[0], img.section_at(tab)
    if s is None or s.is_code:
        return None
    room = (s.addr + s.size - tab) // size
    if bound is not None and bound > room:
        return None
    out = set()
    for i in range(min(room, 256) if bound is None else bound):
        o = s.off(tab) + i * size
        t = base + (int.from_bytes(img.m[o:o + size], "little", signed=signed) << add[2])
        if bound is None:
            if t & 3 or not func[0] <= t < func[1]:
                break
        else:
            to = img.section_at(t)
            if to is None or not to.is_code or t & 3 or abs(t - br) > 1 << 20:
                return None  # one bad entry means the table or its bound was misread
        out.add(t)
    return out or None


class Flow:
    """Everything reachable from `roots` ({name: addresses}); `undecodable` addresses stop the flow."""

    def __init__(self, img, roots, undecodable=()):
        self.img = img
        self.fstarts = sorted(roots.get("fstart", ()))
        self.secs = sorted((s.addr, s.addr + s.size, s.offset) for s in img.code_sections())
        self.lo, self.hi, self.off = (np.array(c, dtype=np.int64) for c in zip(*self.secs))
        self.words = np.frombuffer(img.m, dtype="<u4", count=len(img.m) // 4)
        ends = [self.hi - 4, np.array(sorted(undecodable), dtype=np.int64)]
        for lo, hi, off in self.secs:
            for a in range(lo, hi, 4 * CHUNK):
                n = min(CHUNK, (hi - a) // 4)
                ends.append(a + 4 * np.nonzero(_terminators(self.words[(off + a - lo) // 4:][:n]))[0])
        # A run is the stretch between two stops; reached[r] is the lowest address in it that execution enters.
        self.stops = _uniq(np.concatenate(ends))
        self.reached = np.full(len(self.stops), NEVER, dtype=np.int64)
        self.via = np.zeros(len(self.stops), dtype=np.int8)
        self.names = [*roots, "branch", "indirect"]
        self.tables = dict(decoded=0, unknown=0)
        todo = [(k, np.array(sorted(v), dtype=np.int64)) for k, v in enumerate(roots.values())]
        while todo:
            fresh = [self._enter(k, e) for k, e in todo]
            direct, indirect = [], []
            for start, end in fresh:
                for pc in self._pcs(start, end):
                    w = self.words[self._index(pc)]
                    direct.append(branch_targets(w, pc))
                    for br in pc[(w & 0xfffffc1f) == 0xd61f0000].tolist():
                        indirect += self._indirect(br)
            todo = [(len(roots) + k, _uniq(np.array(e, dtype=np.int64)))
                    for k, e in enumerate((np.concatenate(direct) if direct else [], indirect)) if len(e)]
        del self.words  # the image can't be closed while an array still looks into it

    def _section(self, va):
        i = np.searchsorted(self.lo, va, side="right") - 1
        return i, (i >= 0) & (va < self.hi[i]) & (va & 3 == 0)

    def _index(self, va):
        i, _ = self._section(va)
        return (va - self.lo[i] + self.off[i]) >> 2

    def _enter(self, how, entries):
        """Mark sorted entries reached; return the newly covered [start, end) stretches."""
        e = entries[self._section(entries)[1]]
        r = np.searchsorted(self.stops, e)
        new = (np.diff(r, prepend=-1) != 0) & (e < self.reached[r])  # the lowest entry of each run
        r, e = r[new], e[new]
        end = np.minimum(self.reached[r], self.stops[r] + 4)
        self.reached[r], self.via[r] = e, how
        return e, end

    @staticmethod
    def _pcs(start, end):
        """Addresses of all words in the stretches, in pieces that keep memory small."""
        n = (end - start) >> 2
        total = np.cumsum(n)
        cut = np.searchsorted(total, np.arange(CHUNK, total[-1] + CHUNK, CHUNK)) + 1 if len(n) else []
        a = 0
        for b in np.unique(np.minimum(cut, len(n))).tolist() if len(n) else []:
            m = n[a:b]
            skip = np.repeat(start[a:b] - 4 * (np.cumsum(m) - m), m)
            yield skip + 4 * np.arange(m.sum())
            a = b

    def _indirect(self, br, back=40):
        i, _ = self._section(np.int64(br))
        k = int(self._index(np.int64(br)))
        lo = max(k - back, int(self.off[i]) >> 2)
        f = bisect.bisect_right(self.fstarts, br)
        after = self.fstarts[f] if f < len(self.fstarts) else NEVER
        func = (self.fstarts[f - 1], min(after, self.secs[i][1])) if f and self.fstarts[f - 1] >= self.secs[i][0] else None
        t = indirect_targets(self.img, self.words[lo:k].tolist(), br, func)
        self.tables["unknown" if t is None else "decoded"] += 1
        return t or ()

    def reaches(self, va):
        """Bool per address: does execution get there?"""
        va = np.asarray(va, dtype=np.int64)
        return self.reached[np.searchsorted(self.stops, va)] <= va

    def prove(self, va):
        """Evidence that va is executed, or None."""
        r = np.searchsorted(self.stops, va)
        e = int(self.reached[r])
        return f"flow:{self.names[self.via[r]]}@{e:#x}+{va - e:#x}" if e <= va else None
