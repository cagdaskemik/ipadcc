"""Undecodable words in Bun's compiled JavaScript that are shown to be data: the running code reads them.

Two ways: a literal load (LDR from pc + offset), and the word right after a call into a runtime helper, which picks it up
through the return address. Only loads and calls that execution reaches count.
"""
import collections

import numpy as np

from .flow import CHUNK, branch_targets

HELPER_CALLS = 16  # a callee seen this often in front of undecodable words reads them; fewer stay unexplained


def explain(img, sec, flow, undecodable):
    """{va: evidence list} for the undecodable words of section `sec` that reached code reads."""
    literals = set()
    for a in range(sec.addr, sec.addr + sec.size, 4 * CHUNK):
        n = min(CHUNK, (sec.addr + sec.size - a) // 4)
        w = np.frombuffer(img.m, dtype="<u4", count=n, offset=sec.off(a))
        load = np.nonzero((w & 0x3b000000) == 0x18000000)[0]
        pc = a + 4 * load
        off = (w[load] >> 5 & 0x7ffff).astype(np.int64)
        off -= off >> 18 << 19
        literals.update((pc + 4 * off)[flow.reaches(pc)].tolist())
    callee = {}
    for va in undecodable:
        if sec.contains(va - 4):
            w = np.array([img.word_at(va - 4)], dtype=np.uint32)
            if w[0] >> 26 == 0x25 and flow.reaches(va - 4):  # BL
                callee[va] = int(branch_targets(w, np.array([va - 4], dtype=np.int64))[0])
    calls = collections.Counter(callee.values())
    out = collections.defaultdict(list)
    for va in undecodable:
        if va in literals or va - 4 in literals:  # a literal is 4 or 8 bytes
            out[va].append("aot:ldr-literal")
        if calls[callee.get(va)] >= HELPER_CALLS:
            out[va].append(f"aot:thunk-arg:{callee[va]:#x}")
    return out
