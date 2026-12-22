"""The checks between build steps must say no: to a broken tool, to drift, and to a package that isn't what we signed."""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests.delivery.fixture import HAVE_THEOS, program
from tools import isaoracle, macho
from tools.delivery import audit, package, record
from tools.delivery.audit import POLICY, SDK, THEOS_BIN
from tools.delivery.files import sha256

NOP = 0xd503201f


def tiny_macho(path, words):
    """A header, one __TEXT,__text section, nothing else."""
    size = 4 * len(words)
    lc = struct.pack("<II16sQQQQiiII", 0x19, 152, b"__TEXT", 1 << 32, 0x8000, 0, 0x4000 + size, 5, 5, 1, 0)
    lc += struct.pack("<16s16sQQ8I", b"__text", b"__TEXT", (1 << 32) + 0x4000, size, 0x4000, 2, 0, 0, 0x80000400, 0, 0, 0)
    head = struct.pack("<IiiIIIII", 0xfeedfacf, 0x0100000c, 0, 2, 1, len(lc), 0, 0) + lc
    with open(path, "wb") as f:
        f.write(head.ljust(0x4000, b"\0") + struct.pack(f"<{len(words)}I", *words))


class Temp(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.t = tmp.name

    def script(self, name, body):
        with open(f"{self.t}/{name}", "w") as f:
            f.write(f"#!/bin/sh\n{body}\n")
        os.chmod(f"{self.t}/{name}", 0o755)
        return f"{self.t}/{name}"


class BrokenDecoder(Temp):
    """The shim check must not read a failing llvm-mc as "nothing rejected"."""

    def test_every_way_to_fail(self):
        tiny_macho(f"{self.t}/shim", [NOP] * 4)
        for case, body in {"exit status": "exit 1", "crash": "kill -SEGV $$", "no output": "exit 0",
                           "short output": "printf '\\tnop\\n'",
                           "unknown warning": "for i in 1 2 3 4; do printf '\\tnop\\n'; done; echo 'warning: odd' >&2"}.items():
            with self.subTest(case), mock.patch.object(isaoracle, "MC", self.script("llvm-mc", body)):
                with self.assertRaises(isaoracle.OracleError):
                    audit.shim_gate(f"{self.t}/shim", f"{self.t}/shim.json")
                self.assertFalse(os.path.exists(f"{self.t}/shim.json"))

    def test_empty_code_section(self):
        tiny_macho(f"{self.t}/shim", [])
        with self.assertRaises(audit.AuditError):
            audit.shim_gate(f"{self.t}/shim", f"{self.t}/shim.json")


class BrokenSymbolLister(Temp):
    def test_no_or_strange_output(self):
        for body in ("exit 0", "echo 'something else entirely'"):
            self.script("llvm-nm", body)
            with self.subTest(body), mock.patch.object(audit, "THEOS_BIN", self.t):
                with self.assertRaises(audit.AuditError):
                    audit.nm_imports("whatever")


class Record(Temp):
    def test_build_key_needs_every_input(self):
        with self.assertRaises(FileNotFoundError):
            record.digest(("tools/delivery", "tools/renamed-away.py"))

    def test_records_the_decoder_that_is_used(self):
        fake = self.script("other-llvm-mc", "echo LLVM version 0")
        code = "from tools.delivery import record; print(record.toolchain_hashes()['llvm-mc'])"
        env = os.environ | {"IPADCC_LLVM_MC": fake, "IPADCC_THEOS_BIN": self.t}
        for name in ("clang", "llvm-nm", "ldid", "llvm-mc"):
            open(f"{self.t}/{name}", "w").close()
        out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True).stdout
        self.assertEqual(out.strip(), sha256(fake))

    def test_only_a_built_release_gets_a_manifest(self):
        deb = self.script("x.deb", "")
        for mode, status in (("release", "failed"), ("canary", "built"), ("probe", "built")):
            record.write_json(f"{self.t}/input.json", {"mode": mode})
            record.stage(self.t, "end", status)
            record.write_run(self.t, status)
            with self.subTest(mode=mode, status=status), self.assertRaises(ValueError):
                record.write_manifest(self.t, deb, f"{self.t}/manifest.json")


@unittest.skipUnless(shutil.which("dpkg-deb"), "no dpkg-deb")
class Package(Temp):
    def test_reads_back_what_was_signed(self):
        os.mkdir(f"{self.t}/cu")
        for name in ("claude", "libccshim.dylib", "ipaclip", "security", "cu/rec", "cu/ipadcu", "cu/ipadcc-keeper"):
            self.script(name, f"echo {name}")
        deb = f"{self.t}/x.deb"
        package.build_deb(self.t, "9.9.9", 7, deb)
        info = subprocess.run(["dpkg-deb", "-f", deb, "Version", "Architecture"], capture_output=True, text=True).stdout
        self.assertEqual(info, "Version: 9.9.9-7\nArchitecture: iphoneos-arm64\n")
        good = package.contents(self.t)
        claude = f"{package.LIBEXEC}/claude"
        for case, files in {"other bytes": good | {claude: good[f"{package.LIBEXEC}/ipaclip"]},
                            "missing file": good | {"var/jb/usr/bin/more": good[claude]},
                            "extra file": {k: v for k, v in good.items() if k != claude}}.items():
            with self.subTest(case), self.assertRaises(ValueError):
                package.check_deb(deb, files)

    def test_wrong_owner_or_mode(self):
        for case, chmod, args in (("mode", 0o644, ["--root-owner-group"]), ("owner", 0o755, [])):
            root = f"{self.t}/{case}"
            os.makedirs(f"{root}/DEBIAN")
            os.chmod(root, 0o755)
            with open(f"{root}/DEBIAN/control", "w") as f:
                f.write(package.CONTROL.format(version="1", rev=1, size=1))
            with open(f"{root}/file", "w") as f:
                f.write("x")
            os.chmod(f"{root}/file", chmod)
            subprocess.run(["dpkg-deb", *args, "--build", root, f"{root}.deb"], check=True, capture_output=True)
            with self.subTest(case), self.assertRaises(ValueError):
                package.check_deb(f"{root}.deb", {"file": f"{root}/file"})


@unittest.skipUnless(HAVE_THEOS, "needs Theos")
class Drift(Temp):
    def policy(self, name, drop):
        """The reviewed policy without the lines that mention `drop`."""
        shutil.copytree(POLICY, f"{self.t}/policy", dirs_exist_ok=True)
        with open(f"{POLICY}/{name}") as f:
            lines = [l for l in f if drop not in l]
        with open(f"{self.t}/policy/{name}", "w") as f:
            f.writelines(lines)
        return f"{self.t}/policy"

    def test_imports(self):
        program(self.t)
        binary, out = f"{self.t}/claude", f"{self.t}/out.json"
        good = audit.imports_gate(binary, out)
        self.assertEqual((good["errors"], good["shim_ordinal"], len(good["retarget"])), ([], 2, 4))
        for name, drop, error in (("imports.reviewed", "___clear_cache", "unreviewed"),
                                  ("dylibs.txt", "libSystem", "new dylib"),
                                  ("shim-exports.txt", "___clear_cache", "without a reviewed shim")):
            with self.subTest(name):
                res = audit.imports_gate(binary, out, self.policy(name, drop))
                self.assertFalse(res["pass"])
                self.assertIn(error, " ".join(res["errors"]))
                shutil.rmtree(f"{self.t}/policy")

    def dylib(self, source, *flags):
        with open(f"{self.t}/x.c", "w") as f:
            f.write(source)
        subprocess.run([f"{THEOS_BIN}/clang", "-target", "arm64-apple-ios16.0", "-isysroot", SDK, "-dynamiclib", *flags,
                        "-o", f"{self.t}/x.dylib", f"{self.t}/x.c"], check=True)
        return audit.shim_gate(f"{self.t}/x.dylib", f"{self.t}/out.json")["errors"]

    def test_shim(self):
        exports = "".join(f'int f{i}(void) __asm__("{s}"); int f{i}(void) {{ return puts("{i}"); }}\n'
                          for i, s in enumerate(audit.policy_list(POLICY, "shim-exports.txt")))
        source = "#include <stdio.h>\n" + exports
        self.assertEqual(self.dylib(source), [])
        atomic = 'void x(long *p) { __asm__ volatile("ldaddal x0, x1, [%0]" :: "r"(p)); }\n'
        self.assertIn("__text: 1 words not executable on A9", self.dylib(source + atomic, "-march=armv8.1-a"))
        self.assertIn("lacks exports", self.dylib("#include <stdio.h>\nint y(void) { return puts(\"\"); }\n")[0])
        self.assertIn("outside libSystem", self.dylib(source + "void deflate(void); void z(void) { deflate(); }\n", "-lz")[0])

    def test_signature(self):
        """Take away one property at a time from an image that passes."""
        program(self.t)
        path, ents = f"{self.t}/claude", f"{record.ROOT}/shim/ents.plist"

        def errors(platform="2", shim=True, entitlements=ents):
            shutil.copyfile(path, f"{path}.s")
            macho.patch_build(f"{path}.s", f"{path}.s", platform)
            if shim:
                macho.add_dylib(f"{path}.s", audit.SHIM_NAME)
            subprocess.run([f"{THEOS_BIN}/ldid", f"-S{entitlements}", f"{path}.s"], check=True)
            return " ".join(audit.signed_gate(f"{path}.s", ents, f"{self.t}/out.json")["errors"])

        self.assertEqual(errors(), "")
        self.assertIn("not iOS 16.0", errors(platform="1"))
        self.assertIn("shim LC_LOAD_DYLIB missing", errors(shim=False))
        self.assertIn("entitlements differ", errors(entitlements=""))


if __name__ == "__main__":
    unittest.main()
