"""tools/port.sh VERSION: build the .deb of one exact Claude Code version for the A9X iPad. Installs nothing.

Settings (environment):
  IPADCC_THEOS_BIN, IPADCC_SDK   where Theos' tools and the iPhoneOS 16.5 SDK are
  IPADCC_CACHE         downloaded originals (default ~/.cache/ipadcc/npm)
  IPADCC_TGZ           use this npm tarball instead of downloading; it must match the registry's integrity hash
  IPADCC_REV           deb revision (default: the next free one in dist/)
  IPADCC_MIN_FREE_MB   refuse to start with less free disk than this (default 1600)
  IPADCC_MODE          release (default) is the only mode that publishes to dist/. For development:
                       probe (nothing patched), canary (room for stubs, no patches), pilot (patches only the
                       addresses listed in the file IPADCC_PILOT)
  IPADCC_KEEP_BASE=1   keep the unpatched copy after a probe build

Every step writes its result into work/VERSION/SHA256-OF-THE-ORIGINAL/RUN-ID/, and the first failure ends the build.
Exit: 0 built, 2 a check said no, 64 usage, 69/73 see tools/doctor, 70 called while holding the device lock,
anything else is the failed step's own exit code.
"""
import glob
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time

from tools.delivery import audit, fetch, package, record
from tools.delivery.audit import SDK, SHIM_NAME, THEOS_BIN

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODES = ("release", "probe", "canary", "pilot")
IOS = ["-target", "arm64-apple-ios16.0", "-mcpu=apple-a9"]  # baseline ARMv8.0: no atomics or pointer auth


class Stop(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


def say(msg):
    print(f"port: {msg}", file=sys.stderr, flush=True)


def run(*cmd, capture=False):
    return subprocess.run(cmd, check=True, text=True, stdout=subprocess.PIPE if capture else None).stdout


def python(module, *args):
    run(sys.executable, "-m", module, *args)


def gate(r, name, result):
    if not result["pass"]:
        record.stage(r, name, "blocked")
        raise Stop(2, f"{name} check: " + "; ".join(result["errors"]))


def build_shim(r):
    clang = [f"{THEOS_BIN}/clang", *IOS, "-isysroot", SDK]
    sources = ["shim/ccshim.c"] + sorted(p for d in ("runtime", "numeric") for p in glob.glob(f"shim/{d}/*.[cS]"))
    dylib = f"{r}/libccshim.dylib"
    run(*clang, "-dynamiclib", "-O2", "-Wall", "-Ishim", "-install_name", SHIM_NAME, "-o", dylib, *sources)
    gate(r, "shim", audit.shim_gate(dylib, f"{r}/shim.json"))
    run(f"{THEOS_BIN}/ldid", "-S", dylib)
    record.stage(r, "shim", "ok", f"{len(sources)} sources")


def build_helpers(r):
    """The small programs beside Claude Code: `security` keeps the login, ipaclip reads images from the pasteboard, rec records
    for /voice, ipadcu is the microphone button and screen control."""
    clang = [f"{THEOS_BIN}/clang", *IOS, "-isysroot", SDK, "-Wall", "-Wextra", "-Werror"]
    # Each is its own program because it needs other entitlements.
    run(*clang, "-O2", "-framework", "CoreFoundation", "-framework", "Security", "-o", f"{r}/security",
        "deb/security.c", "deb/keychain.c")
    run(f"{THEOS_BIN}/ldid", "-Sdeb/security.plist", f"{r}/security")
    run(*clang, "-O1", "-fobjc-arc", "-framework", "Foundation", "-framework", "UIKit", "-o", f"{r}/ipaclip",
        "shim/runtime/ipaclip/ipaclip.m")
    run(f"{THEOS_BIN}/ldid", "-Sshim/runtime/ipaclip/ents.plist", f"{r}/ipaclip")
    run("cu/build.sh", f"{r}/cu")
    record.stage(r, "helpers", "ok")


def build_base(r, pristine, imports):
    """The original binary, marked as iOS, loading the shim, with the imports iOS lacks pointed at the shim."""
    base, ordinal, symbols = f"{r}/base", str(imports["shim_ordinal"]), imports["retarget"]
    shutil.copyfile(pristine, base)
    run(sys.executable, "tools/macho.py", "patch-build", base, base, "2", "16.0", "16.5")
    said = run(sys.executable, "tools/macho.py", "add-dylib", base, SHIM_NAME, capture=True).strip()
    if said != f"added LC_LOAD_DYLIB {SHIM_NAME} ordinal={ordinal}":
        raise Stop(2, f"add-dylib said {said!r}, expected ordinal {ordinal}")
    run(sys.executable, "tools/chained.py", "retarget", base, ordinal, *symbols)
    listing = run(sys.executable, "tools/chained.py", "list", base, *symbols, capture=True)
    with open(f"{r}/retarget.txt", "w") as f:
        f.write(listing)
    found = listing.count(f" ord {ordinal} ")
    if found != len(symbols):
        raise Stop(2, f"{found} of {len(symbols)} imports point at the shim")
    record.stage(r, "base", "ok")


def build_executable(r, mode):
    if mode == "probe":
        shutil.copyfile(f"{r}/base", f"{r}/claude")
    else:
        if mode == "pilot":
            shutil.copyfile(os.environ["IPADCC_PILOT"], f"{r}/pilot.json")
        python("tools.census", "build", r)
        python("tools.layout", "plan", r)
        python("tools.layout", "apply", r)
    record.stage(r, "executable", "ok", mode)


def sign(r, mode):
    """Signing comes last. Afterwards the file is only read."""
    claude = f"{r}/claude"
    run(f"{THEOS_BIN}/ldid", "-Sshim/ents.plist", claude)
    os.chmod(claude, 0o755)
    gate(r, "signed", audit.signed_gate(claude, "shim/ents.plist", f"{r}/signed.json"))
    if mode != "probe":
        python("tools.layout", "verify", r)
        python("tools.census", "verify", r, claude)
    record.stage(r, "signed", "ok")


def next_revision(version):
    taken = [re.search(r"-(\d+)_iphoneos-arm64\.deb$", p) for p in glob.glob(f"dist/claude-code-ios_{version}-*.deb")]
    return max((int(m[1]) for m in taken if m), default=0) + 1


def publish(r, deb):
    """The deb goes first and the manifest last: a version is published once its manifest is there."""
    name = os.path.basename(deb)
    record.write_manifest(r, deb, f"{deb}.manifest.json")
    for src in (deb, f"{deb}.manifest.json"):
        tmp = f"dist/.{os.path.basename(src)}.tmp"
        shutil.copyfile(src, tmp)
        os.replace(tmp, f"dist/{os.path.basename(src)}")
    os.unlink(deb)
    record.stage(r, "publish", "ok", f"dist/{name}")


def build(version, mode):
    revision = os.environ.get("IPADCC_REV") or next_revision(version)
    name = f"claude-code-ios_{version}-{revision}_iphoneos-arm64.deb"
    if mode == "release":
        os.makedirs("dist", exist_ok=True)
        if os.path.exists(f"dist/{name}"):
            raise Stop(2, f"dist/{name} already exists")
    cache = os.path.abspath(os.environ.get("IPADCC_CACHE") or os.path.expanduser("~/.cache/ipadcc/npm"))
    meta = fetch.get(version, cache, os.environ.get("IPADCC_TGZ") or None)
    pristine = os.path.join(cache, version, "claude")

    r = os.path.join(ROOT, "work", version, meta["sha256"],
                     time.strftime(f"%Y%m%dT%H%M%SZ-{mode}-{os.getpid()}", time.gmtime()))
    os.makedirs(r)
    os.chmod(r, 0o700)
    code = 1
    try:
        record.write_input(r, version, mode, pristine, meta)
        record.stage(r, "input", "ok", meta["sha256"])
        imports = audit.imports_gate(pristine, f"{r}/imports.json")
        gate(r, "imports", imports)
        record.stage(r, "imports", "ok", f"ordinal {imports['shim_ordinal']}, retarget {len(imports['retarget'])}")
        build_shim(r)
        build_helpers(r)
        build_base(r, pristine, imports)
        build_executable(r, mode)
        sign(r, mode)
        if mode == "probe":
            if os.environ.get("IPADCC_KEEP_BASE") != "1":
                os.unlink(f"{r}/base")
        else:
            package.build_deb(r, version, revision, f"{r}/{name}")
            record.stage(r, "package", "ok", name)
        record.write_run(r, "built")
        if mode == "release":
            publish(r, f"{r}/{name}")
            record.write_run(r, "built")  # again, now with the publish stage
        code = 0
    except BaseException as e:
        code = exit_code(e)
        record.stage(r, "end", "failed", f"exit {code}")
        record.write_run(r, "failed")
        raise
    finally:
        say(f"run dir {r} (exit {code})")
    say(f"built {mode} {version}" + (f": dist/{name}" if mode == "release" else ""))


def exit_code(e):
    if isinstance(e, subprocess.CalledProcessError):
        return e.returncode if e.returncode > 0 else 128 - e.returncode
    if isinstance(e, SystemExit):
        return e.code
    if isinstance(e, KeyboardInterrupt):
        return 130
    return getattr(e, "code", 1)


def main(argv):
    mode = os.environ.get("IPADCC_MODE") or "release"
    if len(argv) != 1 or not re.fullmatch(r"\d+\.\d+\.\d+", argv[0]):
        print(__doc__, file=sys.stderr)
        return 64
    if mode not in MODES or (mode == "pilot" and not os.path.isfile(os.environ.get("IPADCC_PILOT", ""))):
        say(f"bad IPADCC_MODE={mode}, or pilot without the file IPADCC_PILOT")
        return 64
    held = os.environ.get("IPADCC_LOCK_HELD", "")
    if held not in ("", "box"):
        say(f"refusing to build while holding the {held} lock")
        return 70
    if not held:
        os.execv("tools/boxlock.sh", ["tools/boxlock.sh", "tools/port.sh", *argv])

    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda s, _: sys.exit(128 + s))
    try:
        build(argv[0], mode)
    except subprocess.CalledProcessError as e:
        say(f"exit {e.returncode} from: {shlex.join(e.cmd)}")
        return exit_code(e)
    except (Stop, fetch.Fail) as e:
        say(str(e))
        return e.code
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
