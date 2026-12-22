"""Pack a signed run directory into the .deb, then read the .deb back and compare it with what went in."""
import hashlib
import os
import shutil
import subprocess
import tarfile
import tempfile

from tools.delivery.files import sha256

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LIBEXEC = "var/jb/usr/libexec/claude-code"
SCRIPTS = ("preinst", "postinst", "prerm")
CONTROL = """\
Package: dev.kemik.claude-code
Name: Claude Code (iOS port)
Version: {version}-{rev}
Architecture: iphoneos-arm64
Maintainer: kemik
Author: Anthropic (binary), patched for iOS
Section: Development
Depends: firmware (>= 16.0), ripgrep, git, bash, tmux
Conflicts: dev.kemik.ipadcc-cu
Replaces: dev.kemik.ipadcc-cu
Installed-Size: {size}
Description: Claude Code CLI (darwin-arm64 Bun build) patched to run on rootless iOS A9X (ARMv8.0).
 With a microphone button for /voice, and screen control, which is off until you run "ipadcu on".
"""


PLAIN = ("var/jb/Library/LaunchDaemons/dev.kemik.ipadcc.keeper.plist",)   # not executable


def contents(r):
    """Installed path -> file it comes from. Everything is root:root and, except PLAIN, executable."""
    return {f"{LIBEXEC}/claude": os.path.join(r, "claude"),
            f"{LIBEXEC}/libccshim.dylib": os.path.join(r, "libccshim.dylib"),
            f"{LIBEXEC}/ipaclip": os.path.join(r, "ipaclip"),
            f"{LIBEXEC}/bin/security": os.path.join(r, "security"),
            # Only Claude Code has this folder in its PATH, so these two don't collide with a real SoX.
            f"{LIBEXEC}/bin/rec": os.path.join(r, "cu/rec"),
            f"{LIBEXEC}/bin/sox": os.path.join(r, "cu/rec"),
            f"{LIBEXEC}/bin/ipadcc-keeper": os.path.join(r, "cu/ipadcc-keeper"),
            PLAIN[0]: os.path.join(ROOT, "deb/dev.kemik.ipadcc.keeper.plist"),
            "var/jb/usr/bin/ipadcu": os.path.join(r, "cu/ipadcu"),
            "var/jb/usr/bin/claude": os.path.join(ROOT, "deb/claude.sh")}


def build_deb(r, version, rev, out):
    files = contents(r)
    with tempfile.TemporaryDirectory(prefix="debroot.", dir=r) as d:
        os.chmod(d, 0o755)
        for path, src in files.items():
            dst = os.path.join(d, path)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copyfile(src, dst)
            os.chmod(dst, 0o644 if path in PLAIN else 0o755)
        os.mkdir(os.path.join(d, "DEBIAN"))
        kib = sum((os.path.getsize(src) + 1023) // 1024 for src in files.values())
        with open(os.path.join(d, "DEBIAN/control"), "w") as f:
            f.write(CONTROL.format(version=version, rev=rev, size=kib))
        for name in SCRIPTS:
            shutil.copyfile(os.path.join(ROOT, "deb", name), os.path.join(d, "DEBIAN", name))
            os.chmod(os.path.join(d, "DEBIAN", name), 0o755)
        for base, _, names in os.walk(d):
            os.chmod(base, 0o755)
        subprocess.run(["dpkg-deb", "--root-owner-group", "-Zxz", "-z6", "--build", d, out], check=True,
                       stdout=subprocess.DEVNULL)
    check_deb(out, files)


def read_back(deb, part, plain=()):
    """{path: sha256} of the files in one half of the deb. All have to be root's and executable, except those in `plain`."""
    seen = {}
    with subprocess.Popen(["dpkg-deb", part, deb], stdout=subprocess.PIPE) as p:
        with tarfile.open(fileobj=p.stdout, mode="r|") as tar:
            for m in tar:
                name = m.name.removeprefix("./")
                mode = 0o644 if name in plain else 0o755
                if (m.uid, m.gid, m.mode) != (0, 0, mode) or not (m.isdir() or m.isfile()):
                    raise ValueError(f"{deb}: {m.name} has the wrong owner, mode or type")
                if m.isfile():
                    seen[name] = hashlib.file_digest(tar.extractfile(m), "sha256").hexdigest()
    if p.returncode:
        raise ValueError(f"{deb}: dpkg-deb could not read it back")
    return seen


def check_deb(deb, files):
    seen = read_back(deb, "--fsys-tarfile", plain=PLAIN)
    scripts = read_back(deb, "--ctrl-tarfile", plain=("control", "md5sums"))
    seen |= {f"DEBIAN/{name}": digest for name, digest in scripts.items() if name not in ("control", "md5sums")}
    files = files | {f"DEBIAN/{name}": os.path.join(ROOT, "deb", name) for name in SCRIPTS}
    want = {path: sha256(src) for path, src in files.items()}
    if seen != want:
        raise ValueError(f"{deb}: packed files differ from the signed ones: "
                         f"{sorted(k for k in seen.keys() | want.keys() if seen.get(k) != want.get(k))}")
