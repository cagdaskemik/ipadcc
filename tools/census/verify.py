"""`python3 -m tools.census verify "$R" "$R/claude"`: reconcile the signed output with the patch ledger.

Caller holds the box lock (fresh oracle scan is heavy). Inputs: $R/input.json, $R/sites.jsonl, $R/patches.jsonl
(from tools.layout), signed executable. Checks (any failure → nonzero, $R/verify.json lists diagnostics):
  1. pristine file hash, ledger identity, schema v1, exactly one record per census site, sorted, no duplicates;
  2. per record: pristine word at off == old == site word; signed word at out_off == new; action rules
     (unchanged words only for residual actions; edits only on sites the census proved to be code;
     inline new word must not be post-v8.0; stub new word must be a
     B whose target is the ledger's entry and resume == va+4); block preimages/bytes present in output;
  3. fresh strict oracle scan (tools.isaoracle) of every executable byte of the signed output that is either in a
     pristine code section or not byte-identical to pristine (new pools, sectionless RX, changed words). Every
     reject must be a residual ledger site with new == old. Unchanged non-code RX bytes are accounted by
     reviewed `data` ranges and byte identity;
  4. byte diff of all pristine non-LINKEDIT segments by VA: every changed word must be a ledger write
     (site word or block bytes).
Residual traps are reported as partial coverage, never as full static coverage.
"""
import collections, json, os, struct

from .decode import decode
from .image import Image

RESIDUAL = {"trap", "data", "unresolved", "canary", "block"}
ACTIONS = RESIDUAL | {"inline", "stub"}
REQ = ("v", "sha256", "va", "off", "out_off", "old", "new", "action", "rule", "resume", "blocks", "refs", "edges")


def _i(s):
    return int(s, 16) if isinstance(s, str) else int(s)


def load_jsonl(p):
    with open(p) as f:
        return [json.loads(l) for l in f if l.strip()]


def seg_map(img):
    """VA → (segment) for executable segments; returns list of (vmaddr, vmend, fileoff, filesize, initprot, name)."""
    return [(g.vmaddr, g.vmaddr + g.vmsize, g.fileoff, g.filesize, g.initprot, g.name) for g in img.segments
            if g.vmsize]


def va_to_off(segs, va):
    for lo, hi, fo, fs, prot, name in segs:
        if lo <= va < hi:
            o = va - lo
            return fo + o if o < fs else None
    return None


def verify(R, signed, log=print, scan=True):
    R = os.path.abspath(R)
    with open(os.path.join(R, "input.json")) as f:
        inp = json.load(f)
    diags, notes = [], []
    pris, out = Image(inp["path"]), Image(signed)
    sites = load_jsonl(os.path.join(R, "sites.jsonl"))
    lp = os.path.join(R, "patches.jsonl")
    if not os.path.exists(lp):
        log("census verify: FAIL: no patches.jsonl, run tools.layout first"); return 2
    led = load_jsonl(lp)
    # 1. identity / schema / one record per site
    got = pris.sha256()
    if got != inp["sha256"]:
        diags.append(f"pristine sha256 {got} != input {inp['sha256']}")
    for r in led:
        miss = [k for k in REQ if k not in r]
        if miss:
            diags.append(f"ledger {r.get('va')}: missing {miss}"); continue
        if r["v"] != 1 or r["sha256"] != inp["sha256"]:
            diags.append(f"ledger {r['va']}: schema/identity mismatch")
        if r["action"] not in ACTIONS:
            diags.append(f"ledger {r['va']}: unknown action {r['action']}")
    vas = [_i(r["va"]) for r in led]
    if vas != sorted(vas) or len(set(vas)) != len(vas):
        diags.append("ledger not strictly sorted by va / duplicates")
    site_by_va = {_i(s["va"]): s for s in sites}
    led_by_va = {_i(r["va"]): r for r in led}
    missing = sorted(set(site_by_va) - set(led_by_va))
    extra = sorted(set(led_by_va) - set(site_by_va))
    if missing:
        diags.append(f"{len(missing)} census sites without ledger record, first {missing[0]:#x}")
    if extra:
        diags.append(f"{len(extra)} ledger records not in census, first {extra[0]:#x}")
    osegs = seg_map(out)
    writes = {}  # signed-output VA -> expected word (site words and block bytes)
    acts = collections.Counter()
    # 2. per-record checks
    for va, r in led_by_va.items():
        s = site_by_va.get(va)
        if s is None:
            continue
        acts[r["action"]] += 1
        old, new = _i(r["old"]), _i(r["new"])
        pw = pris.word_at_off(_i(r["off"]))
        if _i(r["off"]) != _i(s["off"]) or pw != old or old != _i(s["word"]):
            diags.append(f"{va:#x}: pristine/old/site word mismatch"); continue
        oo = _i(r["out_off"])
        if va_to_off(osegs, va) != oo:
            diags.append(f"{va:#x}: out_off {oo:#x} != signed VA translation {va_to_off(osegs, va)}")
            continue
        ow = out.word_at_off(oo)
        if ow != new:
            diags.append(f"{va:#x}: signed word {ow:#010x} != ledger new {new:#010x}")
        writes[va] = new
        a = r["action"]
        if a in RESIDUAL:
            if new != old:
                diags.append(f"{va:#x}: residual action {a} but word changed")
            if r["resume"] is not None:
                diags.append(f"{va:#x}: residual action with resume")
        elif s["kind"] != "code":
            diags.append(f"{va:#x}: {a} on a site that is not proved code ({s['kind']})")
        elif a == "inline":
            if new == old or decode(new) is not None:
                diags.append(f"{va:#x}: inline replacement is unchanged or post-v8.0")
        elif a == "stub":
            if new & 0xfc000000 != 0x14000000:
                diags.append(f"{va:#x}: stub site word is not B")
            else:
                imm = new & 0x3ffffff
                tgt = va + ((imm - (1 << 26) if imm >> 25 else imm) * 4)
                ents = [b for b in r["blocks"] if b.get("role") == "stub"]
                if not ents or all(_i(b["va"]) != tgt for b in ents):
                    diags.append(f"{va:#x}: B target {tgt:#x} is not the ledger stub block")
            if r["resume"] is None or _i(r["resume"]) != va + 4:
                diags.append(f"{va:#x}: stub resume != va+4")
        for b in r["blocks"]:
            bva = _i(b["va"]); data = bytes.fromhex(b["bytes"])
            boff = va_to_off(osegs, bva)
            if boff is None or _i(b["out_off"]) != boff:
                diags.append(f"{va:#x}: block {b.get('id')} out_off mismatch"); continue
            if bytes(out.m[boff:boff + len(data)]) != data:
                diags.append(f"{va:#x}: block {b.get('id')} bytes differ in signed output")
            for k in range(0, len(data) - 3, 4):
                writes[bva + k] = struct.unpack_from("<I", data, k)[0]
    # 4. byte diff by VA over pristine non-LINKEDIT segments
    changed_unexplained = 0
    for g in pris.segments:
        if g.name in ("__PAGEZERO", "__LINKEDIT") or not g.filesize:
            continue
        # the header and load commands before the first section change on purpose; layout verify checks them
        lo = min(s.addr for s in g.sections) if g.name == "__TEXT" else g.vmaddr
        n = (g.vmaddr + g.filesize - lo) // 4
        po = g.fileoff + (lo - g.vmaddr)
        oo = va_to_off(osegs, lo)
        if oo is None:
            diags.append(f"segment {g.name}: not mapped at the same VA in signed output"); continue
        a = bytes(pris.m[po:po + 4 * n]); b = bytes(out.m[oo:oo + 4 * n])
        if a == b:
            continue
        for k in range(0, 4 * n, 4):
            if a[k:k + 4] != b[k:k + 4]:
                va = lo + k
                if writes.get(va) != struct.unpack_from("<I", b, k)[0]:
                    changed_unexplained += 1
                    if changed_unexplained <= 20:
                        diags.append(f"{va:#x}: unexplained byte change in {g.name}")
    if changed_unexplained > 20:
        diags.append(f"... {changed_unexplained - 20} more unexplained changed words")
    # 3. fresh strict oracle scan of signed executable bytes
    scan_ranges = []
    pcode = [(s.addr, s.addr + s.size) for s in pris.code_sections()]
    for lo, hi, fo, fs, prot, name in osegs:
        if not prot & 4 or not fs:
            continue
        pseg = next((g for g in pris.segments if g.vmaddr == lo), None)
        if pseg is None:
            scan_ranges.append((lo, fo, fs & ~3))  # new executable segment (pool): scan everything
            continue
        for a, b in pcode:
            a2, b2 = max(a, lo), min(b, lo + fs)
            if a2 < b2:
                scan_ranges.append((a2, fo + (a2 - lo), (b2 - a2) & ~3))
        # changed words outside code sections inside existing RX segments
        for va in sorted(writes):
            if lo <= va < lo + fs and not any(a <= va < b for a, b in pcode):
                scan_ranges.append((va, fo + (va - lo), 4))
    rejects = []
    if scan:
        from tools import isaoracle
        log(f"census verify: strict oracle over {len(scan_ranges)} ranges, "
            f"{sum(z for _, _, z in scan_ranges) >> 20} MiB")
        rejects = isaoracle.scan_ranges(signed, scan_ranges)
        for va, cls, mn, ops, w in rejects:
            r = led_by_va.get(va)
            if r is None or r["action"] not in RESIDUAL or _i(r["new"]) != w:
                diags.append(f"{va:#x}: unaccounted executable reject {cls} {mn} {w:#010x}")
                if len(diags) > 400:
                    break
    else:
        notes.append("oracle scan skipped (--no-scan): not valid for promotion")
    residual = sum(1 for r in led if r["action"] in ("trap", "unresolved", "block", "canary")
                   and site_by_va.get(_i(r["va"]), {}).get("kind") != "data")
    rep = dict(v=1, sha256=inp["sha256"], signed_sha256=out.sha256(), actions=dict(acts),
               rejects_in_signed=len(rejects), residual_executable_sites=residual,
               coverage="full-static" if residual == 0 and not diags and scan else "partial",
               scanned_bytes=sum(z for _, _, z in scan_ranges), diagnostics=diags, notes=notes,
               ok=not diags and scan)
    pris.close(); out.close()
    tmp = os.path.join(R, "verify.json.tmp")
    with open(tmp, "w") as f:
        json.dump(rep, f, indent=1)
    os.replace(tmp, os.path.join(R, "verify.json"))
    log(f"census verify: {'ok' if rep['ok'] else 'FAIL'} actions={dict(acts)} rejects={len(rejects)} "
        f"residual={residual} coverage={rep['coverage']} diagnostics={len(diags)}")
    for d in diags[:30]:
        log("  " + d)
    return 0 if rep["ok"] else 1
