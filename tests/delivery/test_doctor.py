"""tools/doctor names everything a clean machine lacks. Runs against a fake toolchain, so it needs no Theos."""
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOLS = ("clang", "ld", "llvm-mc", "llvm-nm", "ldid")


class Doctor(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.t = tmp.name
        for d in ("bin", "sdk/usr/lib", "path"):
            os.makedirs(f"{self.t}/{d}")
        for tool in TOOLS:
            self.script(f"bin/{tool}", "exit 0")
        for cmd in ("curl", "dpkg-deb", "flock"):
            self.script(f"path/{cmd}", "exit 0")
        open(f"{self.t}/sdk/usr/lib/libSystem.B.tbd", "w").close()

    def script(self, name, body):
        with open(f"{self.t}/{name}", "w") as f:
            f.write(f"#!/bin/sh\n{body}\n")
        os.chmod(f"{self.t}/{name}", 0o755)

    def doctor(self, *args, **env):
        base = {"PATH": f"{self.t}/path", "HOME": os.environ["HOME"], "IPADCC_THEOS_BIN": f"{self.t}/bin",
                "IPADCC_SDK": f"{self.t}/sdk", "IPADCC_MIN_FREE_MB": "1"}
        r = subprocess.run([sys.executable, f"{ROOT}/tools/doctor", *args], env=base | env, capture_output=True, text=True)
        return r.returncode, r.stdout

    def test_ready(self):
        self.assertEqual(self.doctor("-q"), (0, ""))
        self.assertIn("ok       curl", self.doctor()[1])

    def test_missing_command(self):
        os.unlink(f"{self.t}/path/curl")
        code, out = self.doctor("-q")
        self.assertEqual(code, 69)
        self.assertIn("sudo apt install curl", out)

    def test_theos_tool_absent_or_unable_to_start(self):
        os.unlink(f"{self.t}/bin/ldid")
        self.script("bin/llvm-mc", "echo 'libtinfo.so.6: cannot open shared object file' >&2; exit 127")
        code, out = self.doctor("-q")
        self.assertEqual(code, 69)
        self.assertIn("ldid: No such file", out)
        self.assertIn("llvm-mc does not run: libtinfo", out)

    def test_missing_sdk(self):
        self.assertEqual(self.doctor("-q", IPADCC_SDK=f"{self.t}/none")[0], 69)

    def test_missing_python_module(self):
        # -S and -I are not usable through the shebang, so hide the installed packages instead.
        self.script("path/python3", f'exec {sys.executable} -I -S "$@"')
        r = subprocess.run([f"{self.t}/path/python3", f"{ROOT}/tools/doctor", "-q"], capture_output=True, text=True,
                           env={"PATH": f"{self.t}/path", "IPADCC_THEOS_BIN": f"{self.t}/bin", "IPADCC_SDK": f"{self.t}/sdk"})
        self.assertEqual(r.returncode, 69, r.stderr)
        self.assertIn("python module PyYAML: not installed", r.stdout)

    def test_low_space(self):
        code, out = self.doctor("-q", IPADCC_MIN_FREE_MB="999999999")
        self.assertEqual(code, 73)
        self.assertIn("disk space", out)


if __name__ == "__main__":
    unittest.main()
