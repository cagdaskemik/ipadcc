"""Strict raw oracle TSV reader and pristine-word reconciliation.

Raw row: addr segment section class mnemonic operands word (7 tab-separated fields, operands may be empty).
`reconcile(image, rows)` checks every row against the pristine file: VA inside the named code section (flags),
file offset translation, exact word, ascending unique VAs, word alignment, and known class names.
"""
import collections

KNOWN_CLASSES = {"LSE_atomic", "RCPC_ldapr", "RCPC2_ldapur_stlur", "PAC_xpac", "PAC_sign_auth_reg", "PAC_branch",
                 "PAC_ldraa", "JSCVT_fjcvtzs", "CRC32", "SHA3_SHA512_SM", "DOTPROD", "FRINTTS_v85", "FCMA_v83",
                 "RDM_v81", "FLAGM", "SB_SSBS", "BF16", "FP16_arith", "OTHER", "UNDECODABLE"}


class RawError(ValueError):
    pass


def read(path):
    rows = []
    with open(path, encoding="utf-8") as f:
        for ln, line in enumerate(f, 1):
            if not line.endswith("\n"):
                raise RawError(f"{path}:{ln}: truncated final line")
            p = line[:-1].split("\t")
            if len(p) != 7:
                raise RawError(f"{path}:{ln}: expected 7 fields, got {len(p)}")
            a, seg, sect, cls, mn, ops, w = p
            if not (a.startswith("0x") and w.startswith("0x") and len(w) == 10):
                raise RawError(f"{path}:{ln}: bad addr/word format")
            try:
                va, word = int(a, 16), int(w, 16)
            except ValueError:
                raise RawError(f"{path}:{ln}: non-hex addr/word")
            if cls not in KNOWN_CLASSES:
                raise RawError(f"{path}:{ln}: unknown class {cls!r}")
            if cls == "UNDECODABLE" and (mn != "-" or ops):
                raise RawError(f"{path}:{ln}: double reject with mnemonic")
            if cls != "UNDECODABLE" and (not mn or mn == "-"):
                raise RawError(f"{path}:{ln}: candidate without mnemonic")
            rows.append((va, seg, sect, cls, mn, ops, word))
    return rows


def reconcile(img, rows):
    """Return (diagnostics list, per-row offsets). Any diagnostic is a failure."""
    diags, offs = [], []
    secs = img.code_sections()
    prev = None
    for i, (va, seg, sect, cls, mn, ops, word) in enumerate(rows):
        if va & 3:
            diags.append(f"row {i}: unaligned {va:#x}")
        if prev is not None and va <= prev:
            diags.append(f"row {i}: not strictly ascending ({va:#x} after {prev:#x})")
        prev = va
        s = next((s for s in secs if s.contains(va)), None)
        if s is None:
            other = img.section_at(va)
            diags.append(f"row {i}: {va:#x} not in a code section (in {other.seg + ',' + other.sect if other else 'none'})")
            offs.append(None); continue
        if (s.seg, s.sect) != (seg, sect):
            diags.append(f"row {i}: {va:#x} section {seg},{sect} != image {s.seg},{s.sect}")
        off = s.off(va)
        offs.append(off)
        got = img.word_at_off(off)
        if got != word:
            diags.append(f"row {i}: {va:#x} word {word:#010x} != pristine {got:#010x}")
    return diags, offs


def totals(rows):
    c = collections.Counter()
    for va, seg, sect, cls, mn, ops, word in rows:
        c["double_reject" if cls == "UNDECODABLE" else "candidate"] += 1
    c["total"] = len(rows)
    return dict(c)
