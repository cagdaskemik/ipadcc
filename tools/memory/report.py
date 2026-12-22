"""Offline reader for the runtime's stats file.

  python3 -m tools.memory.report <stats-file>              final snapshot rows (JSONL)
  python3 -m tools.memory.report <stats-file> --all        include zero cells
  python3 -m tools.memory.report <stats-file> --history    one-second snapshot rows
  python3 -m tools.memory.report <stats-file> --summary    one JSON object: status, rejects,
                                                          first_* evidence, maps, coverage
  python3 -m tools.memory.report <stats-file> --events     mapping/publication/ownership events
  python3 -m tools.memory.report <stats-file> --samples    bounded publication samples

Row fields: v, elapsed_ms, source, family, count, unique, top, lost,
first_unknown. Offsets are image-relative for main-image sources (e.g. 0x4818)
and mapping-relative otherwise; mapping IDs are "m<slot>g<gen>". History rows
come from the in-process one-second ring and carry unique=null, top=[] because
the site table is only current. Reads a copy or the live file; never writes.
"""
import json
import struct
import sys

from tools.memory import layout as L
from tools.memory.classify import FAMILIES, SOURCES


class StatsError(Exception):
    pass


def u64(b, off):
    return struct.unpack_from("<Q", b, off)[0]


def u32(b, off):
    return struct.unpack_from("<I", b, off)[0]


def i32(b, off):
    return struct.unpack_from("<i", b, off)[0]


def hx(v, width=0):
    return "0x%0*x" % (width, v)


def load(path):
    with open(path, "rb") as f:
        b = f.read()
    if len(b) < L.TOTAL_SIZE:
        raise StatsError("%s: short file (%d < %d bytes)" % (path, len(b), L.TOTAL_SIZE))
    if u64(b, L.OFF["magic"]) != L.MAGIC:
        raise StatsError("%s: bad magic (runtime never initialized the file?)" % path)
    if u32(b, L.OFF["version"]) != L.VERSION:
        raise StatsError("%s: unknown stats version %d" % (path, u32(b, L.OFF["version"])))
    if u64(b, L.OFF["total_size"]) != L.TOTAL_SIZE or u32(b, L.OFF["header_size"]) != 256:
        raise StatsError("%s: layout size mismatch" % path)
    return b


class Stats:
    def __init__(self, b):
        self.b = b
        o = L.OFF
        self.numer = u32(b, o["tb_numer"]) or 1
        self.denom = u32(b, o["tb_denom"]) or 1
        self.start_mach = u64(b, o["start_mach"])
        self.last_mach = u64(b, o["last_update_mach"])
        self.status = u32(b, o["status"])
        self.flags = u32(b, o["flags"])
        self.pid = i32(b, o["pid"])

    def ms(self, mach):
        if not mach or mach < self.start_mach:
            return 0
        return int((mach - self.start_mach) * self.numer // self.denom // 1000000)

    def cell(self, base, s, f):
        return u64(self.b, base + (s * L.NFAM + f) * 8)

    def maps(self):
        out = []
        n = min(u64(self.b, L.OFF["n_maps"]), L.NMAPS)
        for i in range(n):
            (seq, gen, source, flags, via, prot, lo, hi, base, created, order, fileoff) = L.MAP.unpack_from(
                self.b, L.OFF["maps"] + i * L.MAP.size)
            if not lo and not hi:
                continue
            out.append({"id": "m%dg%d" % (i, gen), "slot": i, "gen": gen, "source": SOURCES[source],
                        "live": bool(flags & 1), "static": bool(flags & 2), "via": L.VIA.get(via, via),
                        "prot": prot, "lo": hx(lo), "hi": hx(hi), "base": hx(base), "fileoff": hx(fileoff),
                        "created_ms": self.ms(created), "order": order})
        return out

    def sites(self):
        out = []
        for i in range(L.NSITES):
            key, count, word, fam, src, _pad, first = L.SITE.unpack_from(self.b, L.OFF["sites"] + i * L.SITE.size)
            if not key >> 63:
                continue
            slot, gen, off = (key >> 48) & 0xfff, (key >> 36) & 0xfff, key & 0xfffffffff
            out.append({"slot": slot, "gen": gen, "offset": off, "word": word, "family": fam, "source": src,
                        "count": count, "first_ms": self.ms(first)})
        return out

    def first(self, name):
        (setv, pc, off, value, word, slot, gen, source, fam, reason, _pad, tid) = L.FIRST.unpack_from(
            self.b, L.OFF[name])
        if setv != 1:
            return None
        return {"mapping": None if slot == 0xffff else "m%dg%d" % (slot, gen), "offset": hx(off),
                "word": hx(word, 8), "pc": hx(pc), "source": SOURCES[source] if source < len(SOURCES) else source,
                "family": FAMILIES[fam] if fam < len(FAMILIES) else fam,
                "reason": L.FIRST_REASON[reason] if reason < len(L.FIRST_REASON) else reason,
                "value": hx(value), "tid": hx(tid)}

    def rejects(self, base=None):
        base = L.OFF["rejects"] if base is None else base
        return {name: u64(self.b, base + i * 8) for i, name in enumerate(L.REJECTS)}


def rows(st, include_zero=False, top_n=10):
    sites = st.sites()
    fu = st.first("first_unknown")
    fu_key = None
    if fu:
        fu_key = (fu["source"], fu["family"])
    elapsed = st.ms(st.last_mach)
    out = []
    for s in range(L.NSRC):
        for f in range(L.NFAM):
            count = st.cell(L.OFF["counts"], s, f)
            lost = st.cell(L.OFF["lost"], s, f)
            if not include_zero and not count and not lost:
                continue
            mine = [x for x in sites if x["source"] == s and x["family"] == f]
            mine.sort(key=lambda x: (-x["count"], x["slot"], x["offset"]))
            top = [{"offset": hx(x["offset"]), "word": hx(x["word"], 8), "count": x["count"]} for x in mine[:top_n]]
            first = None
            if fu_key == (SOURCES[s], FAMILIES[f]):
                first = {"mapping": fu["mapping"], "offset": fu["offset"], "word": fu["word"]}
            out.append({"v": 1, "elapsed_ms": elapsed, "source": SOURCES[s], "family": FAMILIES[f],
                        "count": count, "unique": len(mine), "top": top, "lost": lost, "first_unknown": first})
    return out


def history(st, include_zero=False):
    head = u64(st.b, L.OFF["hist_head"])
    n = min(head, L.NHIST)
    out = []
    for k in range(head - n, head):
        base = L.OFF["hist"] + (k % L.NHIST) * L.HIST_SIZE
        mach, fp, rss, user_us, sys_us = L.HIST_HEAD.unpack_from(st.b, base)
        cbase = base + L.HIST_HEAD.size
        for s in range(L.NSRC):
            for f in range(L.NFAM):
                count = st.cell(cbase, s, f)
                if not include_zero and not count:
                    continue
                out.append({"v": 1, "elapsed_ms": st.ms(mach), "source": SOURCES[s], "family": FAMILIES[f],
                            "count": count, "unique": None, "top": [], "lost": 0, "first_unknown": None,
                            "snapshot": k, "phys_footprint": fp, "resident": rss, "user_us": user_us,
                            "system_us": sys_us})
    return out


def history_rejects(st):
    head = u64(st.b, L.OFF["hist_head"])
    n = min(head, L.NHIST)
    out = []
    for k in range(head - n, head):
        base = L.OFF["hist"] + (k % L.NHIST) * L.HIST_SIZE
        mach, fp, rss, user_us, sys_us = L.HIST_HEAD.unpack_from(st.b, base)
        rbase = base + L.HIST_HEAD.size + L.NSRC * L.NFAM * 8
        out.append({"snapshot": k, "elapsed_ms": st.ms(mach), "phys_footprint": fp, "resident": rss,
                    "user_us": user_us, "system_us": sys_us, "rejects": st.rejects(rbase)})
    return out


def events(st):
    head = u64(st.b, L.OFF["events_head"])
    n = min(head, L.NEVENTS)
    out = []
    for k in range(head - n, head):
        mach, kind, tid, a, b, c, d = L.EVENT.unpack_from(st.b, L.OFF["events"] + (k % L.NEVENTS) * L.EVENT.size)
        out.append({"seq": k, "elapsed_ms": st.ms(mach), "kind": L.VIA.get(kind, kind), "tid": hx(tid),
                    "a": hx(a), "b": hx(b), "c": hx(c), "d": hx(d)})
    return out


def samples(st):
    head = u64(st.b, L.OFF["samples_head"])
    n = min(head, L.NSAMPLES)
    out = []
    for k in range(head - n, head):
        vals = L.SAMPLE.unpack_from(st.b, L.OFF["samples"] + (k % L.NSAMPLES) * L.SAMPLE.size)
        mach, lo, ln, h, slot, gen, nunsup, _pad = vals[:8]
        offs, words = vals[8:12], vals[12:16]
        out.append({"seq": k, "elapsed_ms": st.ms(mach), "mapping": "m%dg%d" % (slot, gen), "lo": hx(lo),
                    "len": ln, "fnv64_4k": hx(h, 16), "unsupported_words": nunsup,
                    "first": [{"offset": hx(o), "word": hx(w, 8)} for o, w in zip(offs, words)][:min(nunsup, 4)]})
    return out


def summary(st):
    b = st.b
    o = L.OFF
    n_unattr = min(u64(b, o["unattr_n"]), L.NUNATTR)
    unattr = []
    for i in range(n_unattr):
        lo, hi, prot, tag, first = L.UNATTR.unpack_from(b, o["unattr"] + i * L.UNATTR.size)
        unattr.append({"lo": hx(lo), "hi": hx(hi), "prot": prot, "tag": tag, "first_ms": st.ms(first)})
    totals = {}
    for s in range(L.NSRC):
        for f in range(L.NFAM):
            c = st.cell(o["counts"], s, f)
            if c:
                totals["%s/%s" % (SOURCES[s], FAMILIES[f])] = c
    lost = sum(st.cell(o["lost"], s, f) for s in range(L.NSRC) for f in range(L.NFAM))
    status = L.STATUS[st.status] if st.status < len(L.STATUS) else st.status
    return {
        "v": 1,
        "pid": st.pid,
        "mode": b[o["mode"]:o["mode"] + 16].split(b"\0")[0].decode("ascii", "replace"),
        "status": status,
        "complete": status == "exited",
        "handler_installed": bool(st.flags & 1),
        "interposing_observed": bool(st.flags & 2),
        "reassert": bool(st.flags & 4),
        "sampler": bool(st.flags & 8),
        "elapsed_ms": st.ms(st.last_mach),
        "start_unix_ns": u64(b, o["start_unix_ns"]),
        "image_slide": hx(u64(b, o["image_slide"])),
        "image_vmbase": hx(u64(b, o["image_vmbase"])),
        "image_uuid": b[o["image_uuid"]:o["image_uuid"] + 16].hex(),
        "handler_addr": hx(u64(b, o["handler_addr"])),
        "totals": totals,
        "site_table": {"used": u64(b, o["sites_used"]), "capacity": L.NSITES, "lost": lost},
        "rejects": st.rejects(),
        "published_unsupported": {FAMILIES[f]: u64(b, o["published"] + f * 8) for f in range(L.NFAM)
                                  if u64(b, o["published"] + f * 8)},
        "first_unknown": st.first("first_unknown"),
        "first_unsafe": st.first("first_unsafe"),
        "first_foreign": st.first("first_foreign"),
        "maps": st.maps(),
        "unattributed_exec": unattr,
        "events": {"head": u64(b, o["events_head"]), "dropped": u64(b, o["events_dropped"])},
        "samples": u64(b, o["samples_head"]),
        "history_snapshots": u64(b, o["hist_head"]),
    }


def main(argv):
    if len(argv) < 2 or argv[1].startswith("-"):
        print(__doc__)
        return 2
    try:
        st = Stats(load(argv[1]))
    except (OSError, StatsError) as e:
        print("report: %s" % e, file=sys.stderr)
        return 1
    flags = set(argv[2:])
    w = sys.stdout.write
    if "--summary" in flags:
        w(json.dumps(summary(st), sort_keys=True) + "\n")
    elif "--events" in flags:
        for r in events(st):
            w(json.dumps(r, sort_keys=True) + "\n")
    elif "--samples" in flags:
        for r in samples(st):
            w(json.dumps(r, sort_keys=True) + "\n")
    elif "--history" in flags:
        for r in history(st, "--all" in flags):
            w(json.dumps(r, sort_keys=True) + "\n")
    else:
        for r in rows(st, "--all" in flags):
            w(json.dumps(r, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
