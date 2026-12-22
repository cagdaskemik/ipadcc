"""Gates between build steps. Each returns a result dict with `pass` and `errors`, and writes it to out_json.

imports   every dylib and every import of the original binary is in the reviewed policy lists, and every import
          that iOS 16.5 lacks is one the shim exports.
shim      every instruction word in the shim decodes on an Apple A9, it exports what the binary needs, and it
          imports from libSystem only.
signed    the finished executable is an iOS 16 image that loads the shim, with its signature last and exactly the
          entitlements we asked for.

A tool that fails or prints something we don't understand is an error, never an empty result.
"""
import os
import plistlib
import re
import struct
import subprocess
import sys

import yaml

from tools import isaoracle
from tools.delivery.files import sha256, write_json
from tools.macho import cmds

THEOS_BIN = os.environ.get("IPADCC_THEOS_BIN", os.path.expanduser("~/theos/toolchain/linux/iphone/bin"))
SDK = os.environ.get("IPADCC_SDK", os.path.expanduser("~/theos/sdks/iPhoneOS16.5.sdk"))
POLICY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "policy")
SHIM_NAME = "@executable_path/libccshim.dylib"
DYLIB_CMDS = (0xc, 0x80000018, 0x80000023, 0x8000001f)
NM_LINE = re.compile(r"\s*\(undefined\)(?: weak)? external (\S+) \(from ([^)]+)\)")


class AuditError(RuntimeError):
    pass


def header(path):
    with open(path, "rb") as f:
        return f.read(1 << 20)


def ident(path):
    b = header(path)
    uuid = base = None
    for _, off, cmd, cs in cmds(b):
        if cmd == 0x1b:
            u = b[off + 8:off + 24].hex()
            uuid = f"{u[:8]}-{u[8:12]}-{u[12:16]}-{u[16:20]}-{u[20:]}".upper()
        elif cmd == 0x19 and b[off + 8:off + 24].rstrip(b"\0") == b"__TEXT":
            base = struct.unpack_from("<Q", b, off + 24)[0]
    if uuid is None or base is None:
        raise AuditError(f"{path}: no LC_UUID or __TEXT")
    return {"sha256": sha256(path), "uuid": uuid, "image_base": f"{base:#x}", "size": os.path.getsize(path)}


def dylibs(b):
    out = []
    for _, off, cmd, cs in cmds(b):
        if cmd in DYLIB_CMDS:
            so = struct.unpack_from("<I", b, off + 8)[0]
            out.append(b[off + so:off + cs].split(b"\0")[0].decode())
    return out


def policy_list(policy, name):
    with open(os.path.join(policy, name)) as f:
        return [l.strip() for l in f if l.strip() and not l.startswith("#")]


def nm(path, *args):
    return subprocess.run([f"{THEOS_BIN}/llvm-nm", *args, path], capture_output=True, text=True, check=True).stdout


def nm_imports(path):
    """Sorted (library, symbol) pairs the image imports."""
    rows = set()
    for line in nm(path, "-m", "-u").splitlines():
        m = NM_LINE.fullmatch(line)
        if not m:
            raise AuditError(f"llvm-nm printed an import we can't read: {line!r}")
        rows.add((m.group(2), m.group(1)))
    if not rows:
        raise AuditError(f"llvm-nm found no imports in {path}")
    return sorted(rows)


class TbdLoader(yaml.CSafeLoader):
    """SDK stub files are YAML with a private tag per document."""


TbdLoader.add_multi_constructor("!", lambda loader, tag, node: loader.construct_mapping(node, deep=True))


def tbd_exports(path, target="arm64-ios"):
    syms = set()
    with open(path) as f:
        for doc in yaml.load_all(f, Loader=TbdLoader):
            for key in ("exports", "reexports"):
                for blk in doc.get(key, []):
                    if target not in blk["targets"]:
                        continue
                    for k in ("symbols", "weak-symbols", "thread-local-symbols"):
                        syms.update(blk.get(k, []))
                    for c in blk.get("objc-classes", []):
                        syms |= {f"_OBJC_CLASS_$_{c}", f"_OBJC_METACLASS_$_{c}"}
    return syms


def sdk_exports():
    return set().union(*(tbd_exports(os.path.join(SDK, "usr/lib", f)) for f in (
        "libSystem.B.tbd", "libc++.1.tbd", "libc++abi.tbd", "libicucore.A.tbd", "libresolv.9.tbd")))


def imports_gate(binp, out_json, policy=POLICY):
    errs = []
    libs = [l for l in dylibs(header(binp)) if l != SHIM_NAME]
    allowed_libs = policy_list(policy, "dylibs.txt")
    errs += [f"new dylib dependency: {l}" for l in libs if l not in allowed_libs]
    imps = nm_imports(binp)
    reviewed = {tuple(l.split(None, 1)) for l in policy_list(policy, "imports.reviewed")}
    new = [f"{lib} {s}" for lib, s in imps if (lib, s) not in reviewed]
    if new:
        errs.append(f"{len(new)} unreviewed imports (first: {new[:5]})")
    have = sdk_exports()
    missing = sorted(s for _, s in imps if s not in have)
    shim = policy_list(policy, "shim-exports.txt")
    unshimmed = [s for s in missing if s not in shim]
    if unshimmed:
        errs.append(f"imports missing on iOS 16.5 without a reviewed shim: {unshimmed}")
    res = {"v": 1, "binary_sha256": sha256(binp), "dylibs": libs, "imports": len(imps),
           "unreviewed": new, "removed": sorted(f"{lib} {s}" for lib, s in reviewed - set(imps)),
           "missing_on_ios": missing, "retarget": [s for s in missing if s in shim],
           "shim_ordinal": len(libs) + 1, "pass": not errs, "errors": errs}
    write_json(out_json, res)
    return res


def code_words(path):
    """(section, address, words) for every section that holds instructions."""
    with open(path, "rb") as f:
        for seg, sect, addr, size, foff in isaoracle.code_sections(path):
            f.seek(foff)
            data = f.read(size)
            if len(data) != size or not size:
                raise AuditError(f"{path}: {seg},{sect} is empty or truncated")
            yield sect, addr, struct.unpack(f"<{size // 4}I", data)


def shim_gate(dylib, out_json, policy=POLICY):
    errs, sections = [], []
    for name, addr, words in code_words(dylib):
        bad, _ = isaoracle.mc(words, ["-mcpu=apple-a9"])
        sections.append({"sect": name, "addr": f"{addr:#x}", "words": len(words),
                         "a9_rejects": [{"va": f"{addr + 4 * i:#x}", "word": f"{words[i]:#010x}"} for i in bad]})
        if bad:
            errs.append(f"{name}: {len(bad)} words not executable on A9")
    if not sections:
        errs.append("no instruction sections found")
    exp = nm(dylib, "-gUj").split()
    lacking = [s for s in policy_list(policy, "shim-exports.txt") if s not in exp]
    if lacking:
        errs.append(f"shim lacks exports {lacking}")
    imps = nm_imports(dylib)
    foreign = [f"{lib} {s}" for lib, s in imps if lib != "libSystem"]
    if foreign:
        errs.append(f"shim imports outside libSystem: {foreign[:5]}")
    res = {"v": 1, "sha256": sha256(dylib), "sections": sections, "exports": sorted(exp),
           "imports": [s for _, s in imps], "dylibs": dylibs(header(dylib)), "pass": not errs, "errors": errs}
    write_json(out_json, res)
    return res


def signed_gate(binp, ents, out_json):
    b = header(binp)
    errs = []
    lcs = list(cmds(b))
    if lcs[-1][2] != 0x1d:
        errs.append("LC_CODE_SIGNATURE is not the last load command")
    plat = None
    for _, off, cmd, cs in lcs:
        if cmd == 0x32:
            plat = struct.unpack_from("<III", b, off + 8)
    if not plat or plat[0] != 2 or plat[1] != 0x100000:
        errs.append(f"LC_BUILD_VERSION not iOS 16.0: {plat}")
    if SHIM_NAME not in dylibs(b):
        errs.append("shim LC_LOAD_DYLIB missing")
    with open(ents, "rb") as f:
        want = plistlib.load(f)
    r = subprocess.run([f"{THEOS_BIN}/ldid", "-e", binp], capture_output=True, check=True)
    got = plistlib.loads(r.stdout) if r.stdout.strip() else {}
    if got != want:
        errs.append(f"entitlements differ: got {sorted(got)} want {sorted(want)}")
    r = subprocess.run([f"{THEOS_BIN}/ldid", "-h", binp], capture_output=True, text=True)
    cd = dict(l.split("=", 1) for l in r.stdout.splitlines() if "=" in l)
    if r.returncode != 0 or "CDHash" not in cd:
        errs.append("ldid -h could not read the code directory")
    res = {"v": 1, "sha256": sha256(binp), "cdhash": cd.get("CDHash"), "entitlements": sorted(got),
           "ncmds": len(lcs), "pass": not errs, "errors": errs}
    write_json(out_json, res)
    return res


def main(argv):
    if len(argv) != 4 or argv[0] != "shim":
        print("usage: python3 -m tools.delivery.audit shim DYLIB POLICY_DIR OUT_JSON", file=sys.stderr)
        return 64
    res = shim_gate(argv[1], argv[3], argv[2])
    for e in res["errors"]:
        print(f"audit shim: {e}", file=sys.stderr)
    return 0 if res["pass"] else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
