"""Download one exact Claude Code version from npm and check it before anything reads it.

get(version, cache, tgz) resolves @anthropic-ai/claude-code-darwin-arm64@version, checks the tarball's sha512
against the registry's `dist.integrity` (a local tarball must match it too), and extracts only `package/claude`
and package.json, without running any script. The result lands atomically in cache/version/. A cached copy that is
incomplete or damaged is downloaded again; one whose integrity no longer matches the registry is an error. For the
versions in TESTED the registry's integrity must also be the one recorded here.

python3 -m tools.delivery.fetch meta VERSION     print the registry's record for VERSION as JSON

Fail.code: 2 integrity or identity, 3 unsafe archive, 4 network or registry.
"""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

from tools.delivery.files import sha256, write_json

PKG = "@anthropic-ai/claude-code-darwin-arm64"
REGISTRY = os.environ.get("IPADCC_NPM_REGISTRY", "https://registry.npmjs.org")
VERSION = re.compile(r"\d+\.\d+\.\d+")
# The releases that ran on the iPad. The registry has to list the same bytes as it did then.
TESTED = {
    "2.1.353": "sha512-o5vzf9VKgwPGl5M3l9OFogz26AI/xo+bL+jjc4WxizIz2wy/gGIojT3ea1nX3UaGDK9ay5Ul1G0pKhJ781eE1g==",
    "2.1.354": "sha512-ssJKq5FuFMEhszkBsV61YFcT0slAqs6cpok9pzAVDIyW4V1lEFy+nnPfIxhXETD2DwMPHw7SexmAIRKNro++yQ==",
}


class Fail(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


def meta(version):
    if not VERSION.fullmatch(version):
        raise Fail(2, f"not an exact version: {version!r}")
    url = f"{REGISTRY}/{PKG.replace('/', '%2f')}/{version}"
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            doc = json.load(r)
    except (OSError, ValueError) as e:
        raise Fail(4, f"registry lookup failed: {e}")
    if doc.get("name") != PKG or doc.get("version") != version:
        raise Fail(2, f"registry returned {doc.get('name')}@{doc.get('version')}")
    if doc.get("scripts", {}).keys() & {"preinstall", "install", "postinstall"}:
        print("fetch: note: package declares install scripts; they are never run", file=sys.stderr)
    d = doc.get("dist", {})
    integ = d.get("integrity", "")
    if not integ.startswith("sha512-") or not d.get("tarball", "").startswith("https://"):
        raise Fail(2, f"registry dist lacks sha512 integrity or https tarball: {d}")
    return {"name": PKG, "version": version, "tarball": d["tarball"], "integrity": integ,
            "shasum": d.get("shasum"), "unpackedSize": d.get("unpackedSize")}


def sha512_b64(path):
    h = hashlib.sha512()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return "sha512-" + base64.b64encode(h.digest()).decode()


def safe_extract_claude(tgz, outdir):
    """Extract package/claude and package/package.json only. Reject links, devices, traversal, duplicates."""
    want = {"package/claude": "claude", "package/package.json": "package.json"}
    got = {}
    with tarfile.open(tgz, "r:gz") as t:
        for m in t:
            n = m.name
            if n.startswith("/") or ".." in n.split("/"):
                raise Fail(3, f"unsafe path in archive: {n!r}")
            if not (m.isfile() or m.isdir()):
                raise Fail(3, f"non-regular member: {n!r}")
            if n in want:
                if n in got:
                    raise Fail(3, f"duplicate member: {n!r}")
                src = t.extractfile(m)
                dst = os.path.join(outdir, want[n])
                with open(dst, "xb") as f:
                    while True:
                        blk = src.read(1 << 20)
                        if not blk:
                            break
                        f.write(blk)
                if os.path.getsize(dst) != m.size:
                    raise Fail(3, f"short extract: {n}")
                got[n] = m.size
    if "package/claude" not in got:
        raise Fail(3, "archive has no package/claude")
    os.chmod(os.path.join(outdir, "claude"), 0o644)  # never executed on the build machine
    return got


def cached(final, integrity):
    """The download record of a cached version, or None if the copy can't be used."""
    try:
        with open(os.path.join(final, "meta.json")) as f:
            old = json.load(f)
        if old["integrity"] != integrity:
            raise Fail(2, f"{final} was downloaded with another integrity than the registry has now: "
                          f"{old['integrity']} vs {integrity}")
        if sha256(os.path.join(final, "claude")) == old["sha256"]:
            return old
    except (FileNotFoundError, ValueError, KeyError):
        pass
    return None


def get(version, cache, tgz=None):
    m = meta(version)
    if version not in TESTED:
        print(f"fetch: {version} is not a tested version", file=sys.stderr)
    elif m["integrity"] != TESTED[version]:
        raise Fail(2, f"the registry has other bytes for {version} than the tested ones: "
                      f"{m['integrity']} vs {TESTED[version]}")
    final = os.path.join(cache, version)
    old = cached(final, m["integrity"])
    if old:
        return old
    os.makedirs(cache, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix=f".{version}.", dir=cache)
    try:
        if tgz is None:
            tgz_path = os.path.join(tmp, "pkg.tgz")
            try:
                subprocess.run(["curl", "-fsSL", "--proto", "=https", "--max-time", "600", "-o", tgz_path, m["tarball"]], check=True)
            except subprocess.CalledProcessError as e:
                raise Fail(4, f"download failed: {e}")
        else:
            tgz_path = tgz
        actual = sha512_b64(tgz_path)
        if actual != m["integrity"]:
            raise Fail(2, f"tarball integrity mismatch: {actual} != registry {m['integrity']}")
        safe_extract_claude(tgz_path, tmp)
        with open(os.path.join(tmp, "package.json")) as f:
            pj = json.load(f)
        if pj.get("name") != PKG or pj.get("version") != version:
            raise Fail(2, f"package.json identity {pj.get('name')}@{pj.get('version')}")
        if tgz is None:
            os.unlink(tgz_path)
        m["sha256"] = sha256(os.path.join(tmp, "claude"))
        m["size"] = os.path.getsize(os.path.join(tmp, "claude"))
        m["tgz_source"] = "local" if tgz else "registry"
        write_json(os.path.join(tmp, "meta.json"), m)
        if os.path.exists(final):
            print(f"fetch: replacing the damaged copy in {final}", file=sys.stderr)
            shutil.rmtree(final)
        os.rename(tmp, final)
        tmp = None
        return m
    finally:
        if tmp:
            shutil.rmtree(tmp)


def main(argv):
    if len(argv) != 2 or argv[0] != "meta":
        print(__doc__, file=sys.stderr)
        return 64
    try:
        print(json.dumps(meta(argv[1]), indent=1, sort_keys=True))
    except Fail as e:
        print(f"fetch: {e}", file=sys.stderr)
        return e.code
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
