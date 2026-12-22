"""Host test for shim/runtime/ipa_dlsym.c. No device.

    python3 -m tests.numeric.test_dlsym [--dylib BUILT.dylib]

1. Build libccshim.dylib with tools/port.sh's step-4 flags (Theos clang,
   arm64-apple-ios16.0, -mcpu=apple-a9, -O2, shim/ccshim.c + shim/runtime +
   shim/numeric), unless --dylib names one (e.g. tests/memory/build.sh output).
2. Static: exactly one __DATA,__interpose tuple binds _dlsym, and its
   replacement is _ipa_dlsym; _ipa_dlsym is not exported; the caller-relative
   exit of _ipa_dlsym is a B (not BL) to the _dlsym stub.
3. Unicorn (real compiled arm64 code; _dlsym/_dlerror/_strcmp stubs emulated):
   - RTLD_NEXT/RTLD_SELF/RTLD_MAIN_ONLY and NULL names reach dlsym with the
     caller's LR untouched and are never substituted;
   - a real non-NULL result is returned unchanged for every handle;
   - NULL from real dlsym is replaced by the stub for
     SecTrustSettingsCopyTrustSettings only (explicit handle and RTLD_DEFAULT),
     dlerror() is cleared once and the hit counter increments;
   - the stub returns errSecItemNotFound (-25300), writes NULL to *settings,
     and tolerates settings == NULL; SP and callee-saved registers preserved.
4. tools.memory.audit and the tools.delivery.audit shim gate pass.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
T = os.environ.get("IPADCC_THEOS_BIN", os.path.expanduser("~/theos/toolchain/linux/iphone/bin"))
SDK = os.environ.get("IPADCC_SDK", os.path.expanduser("~/theos/sdks/iPhoneOS16.5.sdk"))
NAME = "SecTrustSettingsCopyTrustSettings"
ERR = -25300
RTLD_NEXT, RTLD_DEFAULT, RTLD_SELF, RTLD_MAIN_ONLY = (1 << 64) - 1, (1 << 64) - 2, (1 << 64) - 3, (1 << 64) - 5
SENTINEL = 0x7F0000000
STACK, STR = 0x7E0000000, 0x7D0000000
FAILS = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, check=True, **kw).stdout


def build(td):
    srcs = ["shim/ccshim.c"]
    for d in ("shim/runtime", "shim/numeric"):
        for ext in (".c", ".S"):
            srcs += sorted(os.path.join(d, f) for f in os.listdir(os.path.join(ROOT, d)) if f.endswith(ext))
    out = os.path.join(td, "libccshim.dylib")
    subprocess.check_call([os.path.join(T, "clang"), "-target", "arm64-apple-ios16.0", "-isysroot", SDK,
                           "-mcpu=apple-a9", "-dynamiclib", "-O2", "-Wall", "-Ishim", "-install_name",
                           "@executable_path/libccshim.dylib", "-o", out] + srcs, cwd=ROOT)
    return out


class Dylib:
    def __init__(self, path):
        self.path = path
        self.data = open(path, "rb").read()
        self.segs, seg = [], None
        for ln in run([T + "/otool", "-l", path]).splitlines():
            p = ln.split()
            if len(p) == 2 and p[0] == "segname" and seg is None:
                seg = {"name": p[1]}
            elif seg is not None and len(p) == 2 and p[0] in ("vmaddr", "vmsize", "fileoff", "filesize"):
                seg[p[0]] = int(p[1], 0)
                if p[0] == "filesize":
                    self.segs.append(seg)
                    seg = None
        self.sym = {}
        for ln in run([T + "/llvm-nm", "-m", path]).splitlines():
            m = re.match(r"([0-9a-f]+) \((\S+)\) (.*?) (_\S+)$", ln)
            if m:
                self.sym[m.group(4)] = (int(m.group(1), 16), m.group(2), m.group(3))
        self.stub = {}
        for ln in run([T + "/llvm-objdump", "--macho", "--indirect-symbols", path]).splitlines():
            p = ln.split()
            if len(p) >= 3 and p[0].startswith("0x"):
                self.stub.setdefault(p[-1], int(p[0], 16))   # first table is __stubs

    def addr(self, name):
        return self.sym[name][0]


def static_checks(dy):
    bind = run([T + "/llvm-objdump", "--macho", "--bind", dy.path])
    rows = [l.split() for l in bind.splitlines() if "__interpose" in l]
    ds = [r for r in rows if r[-1] == "_dlsym"]
    check(len(ds) == 1, "one __interpose tuple binds _dlsym (%d)" % len(ds))
    if ds:
        slot = int(ds[0][2], 16) - 8                      # tuple = {replacement, replacee}
        seg = next(s for s in dy.segs if s["vmaddr"] <= slot < s["vmaddr"] + s["vmsize"])
        rep = int.from_bytes(dy.data[seg["fileoff"] + slot - seg["vmaddr"]:][:8], "little")
        check(rep == dy.addr("_ipa_dlsym"), "replacement is _ipa_dlsym (%#x vs %#x)" % (rep, dy.addr("_ipa_dlsym")))
    check("non-external" in dy.sym["_ipa_dlsym"][2], "_ipa_dlsym is not exported")
    dis = run([T + "/llvm-objdump", "-d", "--no-show-raw-insn", dy.path])
    body = re.search(r"<_ipa_dlsym>:\n((?:.*\n){1,12})", dis).group(1)
    stub = "%x" % dy.stub["_dlsym"]
    check(re.search(r"\bb\s+0x0*%s\b" % stub, body) is not None and "bl\t" not in body,
          "caller-relative exit is a tail B to the _dlsym stub")


class Emu:
    def __init__(self, dy):
        self.dy = dy
        mu = self.mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        for s in dy.segs:
            if not s["vmsize"] or s["name"] == "__PAGEZERO":
                continue
            base, size = s["vmaddr"] & ~0xFFF, (s["vmsize"] + (s["vmaddr"] & 0xFFF) + 0xFFF) & ~0xFFF
            mu.mem_map(base, size)
            mu.mem_write(s["vmaddr"], dy.data[s["fileoff"]:s["fileoff"] + s["filesize"]])
        for b in (STACK, STR, SENTINEL):
            mu.mem_map(b, 0x10000)
        mu.mem_write(SENTINEL, b"\x00\x00\x20\xd4")       # brk #0 (never executed: emu stops at until)
        self.stubs = {dy.stub[n]: n for n in ("_dlsym", "_dlerror", "_strcmp") if n in dy.stub}
        mu.hook_add(UC_HOOK_CODE, self.hook, begin=min(self.stubs), end=max(self.stubs) + 12)
        self.real = {}

    def cstr(self, a):
        out = b""
        while True:
            c = bytes(self.mu.mem_read(a + len(out), 1))
            if c == b"\0":
                return out.decode()
            out += c

    def hook(self, mu, addr, size, _):
        n = self.stubs.get(addr)
        if n is None:
            return
        x0, x1 = mu.reg_read(UC_ARM64_REG_X0), mu.reg_read(UC_ARM64_REG_X0 + 1)
        lr = mu.reg_read(UC_ARM64_REG_LR)
        if n == "_dlsym":
            name = self.cstr(x1) if x1 else None
            self.calls.append(("dlsym", x0, name, lr))
            r = self.real.get(name, 0)
        elif n == "_dlerror":
            self.calls.append(("dlerror",))
            r = 0
        else:
            a, b = self.cstr(x0), self.cstr(x1)
            r = (a > b) - (a < b)
        mu.reg_write(UC_ARM64_REG_X0, r & ((1 << 64) - 1))
        mu.reg_write(UC_ARM64_REG_PC, lr)

    def call(self, fn, *args):
        mu = self.mu
        self.calls = []
        for i, a in enumerate(args):
            mu.reg_write(UC_ARM64_REG_X0 + i, a & ((1 << 64) - 1))
        saved = {r: 0x1111111111110000 + r for r in range(19, 29)}     # x19..x28 callee-saved
        for r, v in saved.items():
            mu.reg_write(UC_ARM64_REG_X0 + r, v)
        sp = STACK + 0x8000
        mu.reg_write(UC_ARM64_REG_SP, sp)
        mu.reg_write(UC_ARM64_REG_LR, SENTINEL)
        mu.emu_start(fn, SENTINEL, count=10000)
        ok = mu.reg_read(UC_ARM64_REG_SP) == sp and all(mu.reg_read(UC_ARM64_REG_X0 + r) == v for r, v in saved.items())
        return mu.reg_read(UC_ARM64_REG_X0), ok

    def hits(self):
        a = self.dy.addr("_g_dlsym_stub_hits")
        return int.from_bytes(bytes(self.mu.mem_read(a, 8)), "little")


def emu_checks(dy):
    e = Emu(dy)
    ent, stubfn = dy.addr("_ipa_dlsym"), dy.addr("_ipa_stub_SecTrustSettingsCopyTrustSettings")
    names = {}
    off = 0
    for n in (NAME, "SecAccessCreate", NAME + "X", "kSecAttrAccess"):
        e.mu.mem_write(STR + off, n.encode() + b"\0")
        names[n] = STR + off
        off += 64
    H = 0x123450

    for h, hn in ((RTLD_NEXT, "RTLD_NEXT"), (RTLD_SELF, "RTLD_SELF"), (RTLD_MAIN_ONLY, "RTLD_MAIN_ONLY")):
        e.real = {}
        r, ok = e.call(ent, h, names[NAME])
        check(r == 0 and ok and e.calls == [("dlsym", h, NAME, SENTINEL)],
              "%s: tail call with caller LR, NULL not substituted (%#x %s)" % (hn, r, e.calls))
        e.real = {NAME: 0xABC000}
        r, _ = e.call(ent, h, names[NAME])
        check(r == 0xABC000, "%s: real result passed through" % hn)
    e.real = {}
    r, ok = e.call(ent, H, 0)
    check(r == 0 and ok and e.calls == [("dlsym", H, None, SENTINEL)], "NULL name: tail call, no substitution")

    for h, hn in ((H, "explicit handle"), (RTLD_DEFAULT, "RTLD_DEFAULT")):
        e.real = {NAME: 0xABC000}
        r, ok = e.call(ent, h, names[NAME])
        check(r == 0xABC000 and ok and [c[0] for c in e.calls] == ["dlsym"], "%s: real definition wins" % hn)
        e.real = {}
        before = e.hits()
        r, ok = e.call(ent, h, names[NAME])
        check(r == stubfn and ok and [c[0] for c in e.calls] == ["dlsym", "dlerror"] and e.hits() == before + 1,
              "%s: NULL -> stub %#x, dlerror cleared, hits %d->%d" % (hn, r, before, e.hits()))
        for other in ("SecAccessCreate", NAME + "X", "kSecAttrAccess"):
            r, ok = e.call(ent, h, names[other])
            check(r == 0 and ok and [c[0] for c in e.calls] == ["dlsym"], "%s: %s stays NULL" % (hn, other))

    out = STR + 0x1000
    e.mu.mem_write(out, (0xDEADBEEFCAFEF00D).to_bytes(8, "little"))
    r, ok = e.call(stubfn, 0x5000, 2, out)
    val = int.from_bytes(bytes(e.mu.mem_read(out, 8)), "little")
    check((r & 0xFFFFFFFF) == ERR & 0xFFFFFFFF and val == 0 and ok, "stub: returns %d, *settings = 0" % ERR)
    r, ok = e.call(stubfn, 0x5000, 0, 0)
    check((r & 0xFFFFFFFF) == ERR & 0xFFFFFFFF and ok, "stub: settings == NULL tolerated")


def gates(dy, td):
    r = subprocess.run([sys.executable, "-m", "tools.memory.audit", dy.path], cwd=ROOT, capture_output=True, text=True)
    check(r.returncode == 0, "tools.memory.audit: " + (r.stdout.strip().splitlines() or ["?"])[-1][:150])
    gate = os.path.join(td, "shim.json")
    subprocess.run([sys.executable, "-m", "tools.delivery.audit", "shim", dy.path,
                    os.path.join(ROOT, "tools/delivery/policy"), gate], cwd=ROOT, capture_output=True, text=True)
    g = json.load(open(gate)) if os.path.exists(gate) else {"pass": False, "errors": ["no gate output"]}
    check(g["pass"], "shim gate (errors %s)" % g["errors"])


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dylib", help="audit this built libccshim.dylib instead of building one")
    a = ap.parse_args(argv)
    with tempfile.TemporaryDirectory() as td:
        dy = Dylib(os.path.abspath(a.dylib) if a.dylib else build(td))
        print("dylib", dy.path)
        static_checks(dy)
        emu_checks(dy)
        gates(dy, td)
    print("RESULT", "PASS" if not FAILS else "FAIL (%d)" % len(FAILS))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
