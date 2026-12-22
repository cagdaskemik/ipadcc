"""plan, apply and verify over a run directory R.

plan    input.json + sites.jsonl -> layout.json (pools, counts) and patches.jsonl (the ledger)
apply   base + plan -> claude, unsigned, checked before it gets its name
verify  the signed claude against pristine, base and plan -> layout-verify.json
Modes: release patches every site, pilot only those in pilot.json. Any mismatch raises StageError.
"""
import json
import os
from collections import Counter

from . import check, ledger, writer
from .image import Macho, sha256_file


class StageError(Exception):
    pass


def _write(path, text):
    with open(path + ".tmp", "w") as f:
        f.write(text)
    os.replace(path + ".tmp", path)


def _json(path, obj):
    _write(path, json.dumps(obj, indent=1, sort_keys=True) + "\n")


def _rows(path, sha):
    with open(path) as f:
        rows = [json.loads(line) for line in f]
    if any(r["v"] != 1 or r["sha256"] != sha for r in rows):
        raise StageError(f"{path} belongs to another input")
    return rows


def _input(R):
    with open(os.path.join(R, "input.json")) as f:
        inp = json.load(f)
    if inp["v"] != 1 or inp["mode"] not in ("pilot", "release"):
        raise StageError(f"input.json: v={inp['v']} mode={inp['mode']} not supported")
    if sha256_file(inp["path"]) != inp["sha256"]:
        raise StageError("the pristine file is not the one in input.json")
    return inp


def _sites(R, inp, img):
    sites = _rows(os.path.join(R, "sites.jsonl"), inp["sha256"])
    vas = [int(s["va"], 16) for s in sites]
    if vas != sorted(set(vas)):
        raise StageError("sites.jsonl is not strictly sorted by address")
    for va, s in zip(vas, sites):
        off = img.off(va)
        if int.from_bytes(img.m[off:off + 4], "little") != int(s["word"], 16):
            raise StageError(f"site word at {s['va']} is not in the pristine file")
    return sites


def _pilot(R, inp, sites):
    with open(os.path.join(R, "pilot.json")) as f:
        pilot = json.load(f)
    allow = set(pilot["allow_va"])
    unknown = allow - {s["va"] for s in sites}
    if pilot["sha256"] != inp["sha256"] or unknown:
        raise StageError(f"pilot.json is for another input or names unknown sites {sorted(unknown)[:5]}")
    return allow


def plan(R):
    inp = _input(R)
    release = inp["mode"] == "release"
    with Macho(inp["path"]) as img:
        sites = _sites(R, inp, img)
        rows, pools, info = ledger.build(img, sites, None if release else _pilot(R, inp, sites), fallback=release)
    actions = dict(Counter(r["action"] for r in rows))
    fallback = sum(info["fallback"].values())
    layout = {"v": 1, "sha256": inp["sha256"], "version": inp["version"], "mode": inp["mode"], "sites": len(rows),
              "sites_sha256": sha256_file(os.path.join(R, "sites.jsonl")),
              "pools": [{"name": n, "vmaddr": hex(v), "vmsize": hex(z)} for n, v, z in pools],
              "allocator_usage": [{**u, "pool": [hex(x) for x in u["pool"]]} for u in info["usage"]],
              "actions": actions, "fallback_by_family": info["fallback"],
              "remaining_traps": {"emitter_trap": actions.get("trap", 0) - fallback, "fallback": fallback,
                                  "unresolved_untouched": actions.get("unresolved", 0)}}
    _json(os.path.join(R, "layout.json"), layout)
    _write(os.path.join(R, "patches.jsonl"),
           "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in rows))
    return layout


def _load_plan(R, inp):
    with open(os.path.join(R, "layout.json")) as f:
        layout = json.load(f)
    if (layout["v"], layout["sha256"], layout["mode"]) != (1, inp["sha256"], inp["mode"]):
        raise StageError("layout.json is for another input or mode")
    if sha256_file(os.path.join(R, "sites.jsonl")) != layout["sites_sha256"]:
        raise StageError("sites.jsonl changed since plan")
    pools = [(p["name"], int(p["vmaddr"], 16), int(p["vmsize"], 16)) for p in layout["pools"]]
    return pools, _rows(os.path.join(R, "patches.jsonl"), inp["sha256"])


def _check(R, inp, pools, rows, path, signed):
    """(problems, facts) for the output at `path`."""
    with Macho(inp["path"]) as pristine, Macho(os.path.join(R, "base")) as base, Macho(path) as out:
        problems, moved = check.base_edits(pristine, base)
        more, signature = check.compare(base, out, pools, ledger.writes(rows), signed)
        problems += more + check.ledger(rows, _sites(R, inp, pristine), base, out)
        facts = {"size": out.size, "rows": len(rows), "imports_moved": moved,
                 "not_checked": signature and {"what": "code signature", "offset": hex(signature[0]),
                                               "size": hex(signature[1])}}
    return problems, facts


def apply(R):
    inp = _input(R)
    pools, rows = _load_plan(R, inp)
    out = os.path.join(R, "claude")
    tmp = out + ".apply"
    try:
        writer.write(os.path.join(R, "base"), tmp, pools)
        with open(tmp, "r+b") as f:
            for off, data in ledger.writes(rows):
                f.seek(off)
                f.write(data)
        problems, facts = _check(R, inp, pools, rows, tmp, signed=False)
        if problems:
            raise StageError("; ".join(problems[:5]))
        os.replace(tmp, out)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    res = {"v": 1, "mode": inp["mode"], "base_sha256": sha256_file(os.path.join(R, "base")),
           "output_sha256": sha256_file(out), "facts": facts}
    _json(os.path.join(R, "apply.json"), res)
    return res


def verify(R):
    inp = _input(R)
    pools, rows = _load_plan(R, inp)
    with open(os.path.join(R, "apply.json")) as f:
        if sha256_file(os.path.join(R, "base")) != json.load(f)["base_sha256"]:
            raise StageError("base changed since apply")
    out = os.path.join(R, "claude")
    problems, facts = _check(R, inp, pools, rows, out, signed=True)
    res = {"v": 1, "sha256": inp["sha256"], "mode": inp["mode"], "signed_sha256": sha256_file(out),
           "ok": not problems, "problems": problems, "facts": facts}
    _json(os.path.join(R, "layout-verify.json"), res)
    if problems:
        raise StageError("; ".join(problems[:5]))
    return res
