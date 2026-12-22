"""`python3 -m tools.census build "$R" [--raw TSV]` → raw.tsv, sites.jsonl, ranges.jsonl, census.json.

Caller holds the box lock (only the outermost driver locks). Steps:
  1. input.json identity (v, sha256, uuid, image_base, path) checked against the pristine file.
  2. raw.tsv: a fresh strict oracle run (default) or a supplied saved TSV (--raw, probe input only);
     either way every row is reconciled against pristine bytes, section and flags.
  3. Each candidate is decoded independently (tools.census.decode) and cross-checked against llvm text.
     Unhandled/mismatched rows fail. Double rejects are retained with family unknown.
  4. Independent exact-decoder sweep of every code-section word: any word our decoder claims that the oracle did
     not reject (or vice versa) fails.
  5. Evidence and kind per row, reviewed ranges, totals. Nonzero exit with diagnostics on any failure.
"""
import collections, hashlib, json, os, re, shutil

import numpy as np

from . import decode as D
from . import raw as RAW
from .image import Image
from .flow import Flow, entry_points
from .inline_data import explain

FAMILY_OF_CLASS = {"LSE_atomic": "lse", "RCPC_ldapr": "rcpc", "RCPC2_ldapur_stlur": "rcpc2", "PAC_xpac": "pac",
                   "JSCVT_fjcvtzs": "fjcvtzs", "FRINTTS_v85": "frint", "FP16_arith": "fp16", "CRC32": "crc",
                   "DOTPROD": "dot"}
NATIVE_TEXT = {("__TEXT", "__text"), ("__TEXT.1", "__text"), ("__TEXT.2", "__text"), ("__TEXT.2", "__jsc_int"),
               ("__TEXT.2", "__jsc_bytecode"), ("__TEXT.2", "__jsc_wasm"), ("__TEXT.2", "__stubs")}
AOT = ("__BUN_CODE", "__bun_code")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class BuildError(Exception):
    pass


def h(x):
    return f"{x:#x}"


def write_atomic(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def sha256_file(p):
    d = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 24), b""):
            d.update(b)
    return d.hexdigest()


def load_input(R):
    p = os.path.join(R, "input.json")
    with open(p) as f:
        inp = json.load(f)
    need = ["v", "version", "sha256", "uuid", "image_base", "path", "mode"]
    miss = [k for k in need if k not in inp]
    if miss:
        raise BuildError(f"input.json missing {miss}")
    if inp["v"] != 1:
        raise BuildError(f"input.json unknown schema v={inp['v']}")
    if not HEX64.match(inp["sha256"]):
        raise BuildError("input.json sha256 not 64 lowercase hex")
    if not os.path.isabs(inp["path"]):
        raise BuildError("input.json path not absolute")
    if inp["mode"] not in ("probe", "canary", "pilot", "release"):
        raise BuildError(f"input.json mode {inp['mode']!r}")
    return inp


def check_identity(img, inp):
    d = []
    got = img.sha256()
    if got != inp["sha256"]:
        d.append(f"sha256 {got} != input {inp['sha256']}")
    if (img.uuid or "").upper() != str(inp["uuid"]).upper():
        d.append(f"uuid {img.uuid} != input {inp['uuid']}")
    ib = inp["image_base"]
    ib = int(ib, 16) if isinstance(ib, str) else ib
    if img.image_base != ib:
        d.append(f"image_base {img.image_base:#x} != input {ib:#x}")
    return d


# ---------------------------------------------------------------------------------------------------------------
def sweep_masks():
    """(mask, value) prefilters covering every encoding decode() can return (superset, exact check in decode)."""
    return [(0x3fa07c00, 0x08a07c00), (0xbfa07c00, 0x08207c00), (0x3f200c00, 0x38200000), (0x3f200c00, 0x19000000),
            (0xffffffe0, 0xdac143e0), (0xffffffe0, 0xdac147e0), (0xfffffc00, 0x1e7e0000), (0xffbe7c00, 0x1e284000),
            (0x9fbefc00, 0x0e21e800), (0x7fe0e000, 0x1ac04000), (0x9fe0fc00, 0x0e809400), (0x9fc0f400, 0x0f80e000),
            (0xffc08000, 0xce000000), (0xffe0f000, 0xce608000), (0xfffffc00, 0xcec08000), (0xffe00000, 0xce800000),
            (0xff200000, 0x1ee00000), (0xbfe0fc00, 0x0e402400), (0xbffffc00, 0x2ef8f800), (0xdffffc00, 0x5e79d800),
            (0x9ffffc00, 0x0e79d800), (0xbff8fc00, 0x0f00fc00), (0x7f200000, 0x1e200000)]


def sweep(img, cand_set):
    """Return (n_claimed, missing_from_oracle list, total words). Uses the independent decoder only."""
    masks = sweep_masks()
    missing, claimed, total = [], 0, 0
    for s in img.code_sections():
        n = s.size // 4
        total += n
        for c0 in range(0, n, 1 << 24):
            cn = min(1 << 24, n - c0)
            w = np.frombuffer(img.m, dtype="<u4", count=cn, offset=s.offset + 4 * c0)
            hit = np.zeros(cn, dtype=bool)
            for m, v in masks:
                hit |= (w & np.uint32(m)) == np.uint32(v)
            for i in np.nonzero(hit)[0].tolist():
                word = int(w[i])
                d = D.decode(word)
                if d is None:
                    continue
                claimed += 1
                va = s.addr + 4 * (c0 + i)
                if va not in cand_set:
                    missing.append((va, word, d["mnemonic"]))
    return claimed, missing, total


# ---------------------------------------------------------------------------------------------------------------
def build(R, raw_src=None, scan=None, log=print):
    R = os.path.abspath(R)
    inp = load_input(R)
    img = Image(inp["path"])
    diags = check_identity(img, inp)
    if diags:
        raise BuildError("identity: " + "; ".join(diags))
    rawp = os.path.join(R, "raw.tsv")
    if scan is None:
        scan = raw_src is None  # default (port.sh): always a fresh strict scan; never reuse a prior raw.tsv
    if scan:
        from tools import isaoracle
        log("census: strict oracle scan")
        isaoracle.scan(inp["path"], rawp, log=log)
        raw_origin = "oracle-scan"
    elif raw_src:
        if inp["mode"] != "probe":
            raise BuildError("saved raw TSV only allowed for probe mode; use --scan")
        shutil.copyfile(raw_src, rawp + ".tmp"); os.replace(rawp + ".tmp", rawp)
        raw_origin = f"saved:{sha256_file(raw_src)}"
    else:
        raise BuildError("internal: neither scan nor raw source")
    raw_sha = sha256_file(rawp)
    rows = RAW.read(rawp)
    rdiag, offs = RAW.reconcile(img, rows)
    diags += rdiag
    log(f"census: {len(rows)} raw rows reconciled, {len(rdiag)} diagnostics")

    log("census: following control flow from the entry points")
    roots = entry_points(img)
    flow = Flow(img, roots, [r[0] for r in rows if r[3] == "UNDECODABLE"])
    log("census: undecodable words that the compiled JavaScript reads as data")
    read_as_data = {}
    for s in img.code_sections():
        if (s.seg, s.sect) == AOT:
            read_as_data = explain(img, s, flow, [r[0] for r in rows if r[3] == "UNDECODABLE" and s.contains(r[0])])
    sites, fam_cnt, kind_cnt, seg_cnt = [], collections.Counter(), collections.Counter(), collections.Counter()
    cand_set = set()
    for (va, seg, sect, cls, mn, ops, word), off in zip(rows, offs):
        ev = [f"oracle:{raw_origin.split(':')[0]}:{raw_sha[:16]}"]
        fields, family, mnemonic = {}, "unknown", mn if mn != "-" else ""
        if cls == "UNDECODABLE":
            kind = "unresolved"
            ev.append("double-reject:llvm11-a9+full")
            if va in read_as_data:
                kind = "data"; ev += read_as_data[va]
            if D.decode(word) is not None:
                diags.append(f"{va:#x}: double reject but independent decoder claims {D.decode(word)['mnemonic']}")
        else:
            cand_set.add(va)
            d = D.decode(word)
            if d is None:
                diags.append(f"{va:#x}: unhandled candidate {cls} {mn} {ops} {word:#010x}")
                kind = "unresolved"
            else:
                errs = D.crosscheck(d, mn, ops)
                if errs:
                    diags.append(f"{va:#x}: decode mismatch {mn} {ops} {word:#010x}: {errs}")
                family, fields = d["family"], d["fields"]
                exp = FAMILY_OF_CLASS.get(cls)
                if cls == "SHA3_SHA512_SM":
                    exp = family if family in ("sha3", "sha512") else "?"
                elif cls == "OTHER":
                    exp = "fp16" if family == "fp16" else "?"
                if exp != family:
                    diags.append(f"{va:#x}: class {cls} vs decoded family {family}")
                ev.append(f"decode:{d['mnemonic']}")
                proof = flow.prove(va)
                if proof:
                    ev.append(proof)
                kind = "code" if proof else "unresolved"
                if not proof:
                    ev.append("flow:none")
                if (seg, sect) == AOT:
                    ev.append("aot:placement-unreviewed")
        row = dict(v=1, sha256=inp["sha256"], va=h(va), off=h(off if off is not None else 0), seg=seg, sect=sect,
                   word=f"{word:#010x}", raw_class=cls, family=family, mnemonic=mnemonic, operands=ops,
                   fields=fields, kind=kind, evidence=ev)
        sites.append(row)
        fam_cnt[family] += 1; kind_cnt[kind] += 1; seg_cnt[(seg, family)] += 1

    log("census: independent decoder sweep of all code-section words")
    claimed, missing, total_words = sweep(img, cand_set)
    for va, word, m in missing[:200]:
        diags.append(f"{va:#x}: independent decoder claims {m} {word:#010x} but oracle accepted it on apple-a9")
    if len(missing) > 200:
        diags.append(f"... {len(missing) - 200} more sweep misses")
    if claimed != len(cand_set):
        diags.append(f"sweep claimed {claimed} words, oracle candidates {len(cand_set)}")

    ranges = build_ranges(img, inp)
    tot = RAW.totals(rows)
    aot = [r for r in sites if (r["seg"], r["sect"]) == AOT and r["raw_class"] != "UNDECODABLE"]
    census = dict(v=1, sha256=inp["sha256"], version=inp["version"], uuid=img.uuid, mode=inp["mode"],
                  raw_origin=raw_origin, raw_sha256=raw_sha,
                  totals=dict(rows=tot["total"], candidates=tot.get("candidate", 0),
                              double_rejects=tot.get("double_reject", 0), aot_candidates=len(aot)),
                  by_family=dict(sorted(fam_cnt.items())), by_kind=dict(sorted(kind_cnt.items())),
                  by_segment_family={f"{s}/{f}": n for (s, f), n in sorted(seg_cnt.items())},
                  sweep=dict(code_words=total_words, decoder_claimed=claimed, missing_from_oracle=len(missing)),
                  entry_points={k: len(v) for k, v in roots.items()},
                  data_in_code_entries=len(img.data_in_code),
                  indirect_branches=flow.tables,
                  tools=dict(llvm_mc="11.1.0", census_decoder="tools.census.decode v1"),
                  diagnostics=diags, ok=not diags)
    write_atomic(os.path.join(R, "sites.jsonl"), "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in sites))
    write_atomic(os.path.join(R, "ranges.jsonl"), "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in ranges))
    write_atomic(os.path.join(R, "census.json"), json.dumps(census, indent=1) + "\n")
    img.close()
    return census


def build_ranges(img, inp):
    """Reviewed disjoint spans over all mapped VM. Relay is never emitted without explicit proof (none yet)."""
    rows = []
    for seg in img.segments:
        if seg.name in ("__PAGEZERO",) or seg.vmsize == 0:
            continue
        lo, hi = seg.vmaddr, seg.vmaddr + seg.vmsize
        cur = lo
        for s in sorted(seg.sections, key=lambda s: s.addr):
            if s.addr > cur:
                kind = "data" if (seg.name == "__TEXT" and cur == lo) else "unresolved"
                ev = ["macho:header+loadcmds"] if kind == "data" else ["sectionless-bytes"]
                if seg.initprot & 4:
                    ev.append("prot:x")
                rows.append((cur, s.addr, kind, ev))
            k, ev = classify_section(img, seg, s)
            rows.append((s.addr, s.addr + s.size, k, ev))
            cur = max(cur, s.addr + s.size)
        if cur < hi:
            ev = ["sectionless-bytes"] + (["prot:x"] if seg.initprot & 4 else [])
            rows.append((cur, hi, "data" if not seg.initprot & 4 else "unresolved", ev))
    rows.sort()
    for a, b in zip(rows, rows[1:]):
        if a[1] > b[0]:
            raise BuildError(f"overlapping ranges {a[:2]} {b[:2]}")
    return [dict(v=1, sha256=inp["sha256"], lo=h(lo), hi=h(hi), kind=k, evidence=ev) for lo, hi, k, ev in rows
            if hi > lo]


def classify_section(img, seg, s):
    name = f"{s.seg},{s.sect}"
    if (s.seg, s.sect) in NATIVE_TEXT:
        ev = [f"sect:{name}", f"flags:{s.flags:#x}"]
        if not img.data_in_code:
            ev.append("dic:none")
        return "code", ev
    if (s.seg, s.sect) == AOT:
        return "unresolved", [f"sect:{name}", f"flags:{s.flags:#x}", "aot:unreviewed"]
    if s.is_code:
        return "unresolved", [f"sect:{name}", f"flags:{s.flags:#x}", "code-flag:unknown-section"]
    return "data", [f"sect:{name}", f"flags:{s.flags:#x}"]
