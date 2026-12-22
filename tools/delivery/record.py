"""What went into a build and what came out: input.json, stages.jsonl and run.json in the run directory R, and the
manifest published next to the deb. Paths and values only, never a secret.
"""
import hashlib
import json
import os
import subprocess
import sys
import time

from tools.delivery.audit import THEOS_BIN, ident
from tools.delivery.files import sha256, write_json
from tools.isaoracle import MC

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOLCHAIN = {n: os.path.join(THEOS_BIN, n) for n in ("clang", "llvm-nm", "ldid")} | {"llvm-mc": MC}
# Everything that can change the result. Whole directories, so that a new file can't be forgotten here.
BUILD_PATHS = ("tools", "shim", "cu", "deb", "requirements.txt")
POLICY_PATHS = ("tools/delivery", "tools/port.py", "deb", "shim/ents.plist", "cu/ents")


def load(r, name):
    path = os.path.join(r, name)
    if not os.path.exists(path):
        return None
    with open(path) as f:
        return json.load(f)


def digest(paths, extra=()):
    files = []
    for p in paths:
        full = os.path.join(ROOT, p)
        if os.path.isdir(full):
            for d, dirs, names in os.walk(full):
                dirs[:] = [x for x in dirs if x != "__pycache__"]
                files += [os.path.relpath(os.path.join(d, n), ROOT) for n in names]
        else:
            files.append(p)
    h = hashlib.sha256()
    for f in sorted(files):
        h.update(f"{sha256(os.path.join(ROOT, f))}  {f}\n".encode())
    for x in extra:
        h.update(f"{x}\n".encode())
    return h.hexdigest()


def toolchain_hashes():
    return {n: sha256(p) for n, p in sorted(TOOLCHAIN.items())}


def build_key(version, integrity, mode):
    return digest(BUILD_PATHS, [f"version={version}", f"integrity={integrity}", f"mode={mode}"]
                  + [f"{n}={h}" for n, h in toolchain_hashes().items()])


def tool_versions():
    def version_line(name):
        out = subprocess.run([TOOLCHAIN[name], "--version"], capture_output=True, text=True, check=True).stdout
        return next(l.strip() for l in out.splitlines() if "version" in l)

    def git(*args):
        r = subprocess.run(["git", "-C", ROOT, *args], capture_output=True, text=True)
        return r.stdout.strip() if r.returncode == 0 else None

    doc = {"clang": version_line("clang"), "llvm-mc": version_line("llvm-mc"), "python": sys.version.split()[0],
           "source_rev": git("rev-parse", "HEAD"),
           "source_dirty": bool(git("status", "--porcelain", "--untracked-files=no"))}
    doc.update({f"{n}_sha256": h for n, h in toolchain_hashes().items()})
    return doc


def write_input(r, version, mode, pristine, meta):
    idn = ident(pristine)
    if idn["sha256"] != meta["sha256"]:
        raise ValueError("the cached binary's hash differs from its download record")
    write_json(os.path.join(r, "input.json"),
               {"v": 1, "version": version, "sha256": idn["sha256"], "uuid": idn["uuid"], "image_base": idn["image_base"],
                "path": pristine, "mode": mode, "tools": tool_versions(), "policy_sha256": digest(POLICY_PATHS),
                "build_key": build_key(version, meta["integrity"], mode),
                "npm": {k: meta[k] for k in ("name", "tarball", "integrity", "tgz_source")}})


def utc_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def stage(r, name, status, detail=""):
    row = {"v": 1, "t": utc_now(), "stage": name, "status": status}
    if detail:
        row["detail"] = detail
    with open(os.path.join(r, "stages.jsonl"), "a") as f:
        f.write(json.dumps(row, sort_keys=True) + "\n")


def write_run(r, status):
    """(Re)write run.json from the files the steps left in R."""
    inp = load(r, "input.json") or {}
    outputs = [n for n in ("libccshim.dylib", "claude") if os.path.exists(os.path.join(r, n))]
    with open(os.path.join(r, "stages.jsonl")) as f:
        stages = [json.loads(l) for l in f]
    write_json(os.path.join(r, "run.json"),
               {"v": 1, "run_id": os.path.basename(r), "status": status, "mode": inp.get("mode"),
                "version": inp.get("version"), "input_sha256": inp.get("sha256"),
                "policy_sha256": inp.get("policy_sha256"), "tools": inp.get("tools"), "stages": stages,
                "outputs": {n: sha256(os.path.join(r, n)) for n in outputs},
                "audits": {k: (load(r, f"{k}.json") or {}).get("pass") for k in ("imports", "shim", "signed")},
                "class_counts": (load(r, "census.json") or {}).get("totals"),
                "built": status == "built", "device_accepted": False,
                "promotable": status == "built" and inp.get("mode") == "release"})


def write_manifest(r, deb, out):
    run, inp = load(r, "run.json"), load(r, "input.json")
    if not run["promotable"]:
        raise ValueError("only a fully built release run can be published")
    write_json(out, {"v": 1, "version": inp["version"], "deb": os.path.basename(deb), "deb_sha256": sha256(deb),
                     "deb_size": os.path.getsize(deb), "input": {k: inp[k] for k in ("sha256", "uuid", "image_base", "npm")},
                     "policy_sha256": inp["policy_sha256"], "build_key": inp["build_key"], "tools": inp["tools"],
                     "outputs": run["outputs"], "audits": run["audits"], "class_counts": run["class_counts"],
                     "remaining_traps": (load(r, "layout.json") or {}).get("remaining_traps"),
                     "run_id": run["run_id"], "built_at": utc_now(), "built": True, "device_accepted": False})

