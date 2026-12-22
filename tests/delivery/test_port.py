"""tools/port.sh from download to published deb, on a tiny stand-in for Claude Code. Needs Theos, a few seconds per build.

Each test gets its own copy of the repo, HOME (so its own locks) and npm registry; nothing real is touched.
"""
import glob
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

from tools import port
from tests.delivery.fixture import HAVE_THEOS, VERSION, Registry, program, tarball

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class Usage(unittest.TestCase):
    def port(self, *args, **env):
        return subprocess.run([sys.executable, "-m", "tools.port", *args], cwd=ROOT, env=os.environ | env,
                              capture_output=True, text=True).returncode

    def test_refusals(self):
        self.assertEqual(self.port(), 64)
        self.assertEqual(self.port("2.1"), 64)
        self.assertEqual(self.port("2.1.3", IPADCC_MODE="bogus"), 64)
        self.assertEqual(self.port("2.1.3", IPADCC_MODE="pilot"), 64)
        self.assertEqual(self.port("2.1.3", IPADCC_LOCK_HELD="device"), 70)


class Revision(unittest.TestCase):
    def test_next(self):
        here = os.getcwd()
        self.addCleanup(os.chdir, here)
        with tempfile.TemporaryDirectory() as t:
            os.chdir(t)
            os.mkdir("dist")
            self.assertEqual(port.next_revision("2.1.3"), 1)
            for name in ("2.1.3-2", "2.1.3-10", "2.1.30-40", "2.1.3-x"):
                open(f"dist/claude-code-ios_{name}_iphoneos-arm64.deb", "w").close()
            self.assertEqual(port.next_revision("2.1.3"), 11)


@unittest.skipUnless(HAVE_THEOS, "needs Theos")
class Build(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.tgz = f"{tmp.name}/fx.tgz"
        cls.registry = Registry(tarball(cls.tgz, program(tmp.name)))
        cls.addClassCleanup(cls.registry.stop)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = f"{tmp.name}/repo"
        shutil.copytree(ROOT, self.repo, ignore=shutil.ignore_patterns(".git", "work", "dist", "__pycache__"))
        os.mkdir(f"{tmp.name}/home")
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("IPADCC_") or k in ("IPADCC_THEOS_BIN", "IPADCC_SDK")}
        self.env |= {"HOME": f"{tmp.name}/home", "IPADCC_CACHE": f"{tmp.name}/cache", "IPADCC_TGZ": self.tgz,
                     "IPADCC_NPM_REGISTRY": self.registry.url, "IPADCC_MIN_FREE_MB": "100"}

    def command(self, *cmd, cwd="/", **env):
        r = subprocess.run([f"{self.repo}/{cmd[0]}", *cmd[1:]], env=self.env | env, cwd=cwd, capture_output=True, text=True)
        self.log = r.stdout + r.stderr
        return r.returncode

    def port(self, **env):
        return self.command("tools/port.sh", VERSION, **env)

    def dist(self):
        return sorted(os.listdir(f"{self.repo}/dist")) if os.path.isdir(f"{self.repo}/dist") else []

    def run_dir(self):
        r, = glob.glob(f"{self.repo}/work/{VERSION}/*/*")  # exactly one build was started
        return r

    def last_run(self):
        with open(f"{self.run_dir()}/run.json") as f:
            return json.load(f)

    def check_failed_at(self, stage, status="blocked"):
        """Nothing published, and the run directory says where it stopped."""
        self.assertEqual(self.dist(), [])
        run = self.last_run()
        self.assertEqual((run["status"], run["promotable"]), ("failed", False))
        self.assertEqual([(s["stage"], s["status"]) for s in run["stages"]][-2:], [(stage, status), ("end", "failed")])

    def test_release(self):
        self.assertEqual(self.port(), 0, self.log)
        deb = f"claude-code-ios_{VERSION}-1_iphoneos-arm64.deb"
        self.assertEqual(self.dist(), [deb, f"{deb}.manifest.json"])
        with open(f"{self.repo}/dist/{deb}.manifest.json") as f:
            manifest = json.load(f)
        with open(f"{self.repo}/dist/{deb}", "rb") as f:
            self.assertEqual(manifest["deb_sha256"], hashlib.file_digest(f, "sha256").hexdigest())
        run = self.last_run()
        self.assertEqual([s["stage"] for s in run["stages"]],
                         ["input", "imports", "shim", "helpers", "base", "executable", "signed", "package", "publish"])
        self.assertTrue(run["promotable"])
        self.assertEqual(manifest["outputs"], run["outputs"])
        self.assertLessEqual(run["stages"][-3]["t"], manifest["built_at"])
        self.assertGreaterEqual(manifest["class_counts"]["candidates"], 3)
        self.assertEqual(self.port(IPADCC_REV="1"), 2)
        self.assertIn("already exists", self.log)

    def test_probe_publishes_nothing(self):
        self.assertEqual(self.port(IPADCC_MODE="probe"), 0, self.log)
        self.assertEqual(self.dist(), [])
        self.assertFalse(self.last_run()["promotable"])

    def test_unreviewed_import(self):
        path = f"{self.repo}/tools/delivery/policy/imports.reviewed"
        with open(path) as f:
            lines = [l for l in f if "_pthread_jit_write_protect_np" not in l]
        with open(path, "w") as f:
            f.writelines(lines)
        self.assertEqual(self.port(), 2, self.log)
        self.check_failed_at("imports")

    def test_broken_decoder(self):
        path = f"{self.env['HOME']}/llvm-mc"
        with open(path, "w") as f:
            f.write('#!/bin/sh\n[ "$1" = --version ] && echo "LLVM version 0"\n')  # says who it is, then decodes nothing: exit 1
        os.chmod(path, 0o755)
        self.assertEqual(self.port(IPADCC_LLVM_MC=path), 1, self.log)
        self.check_failed_at("imports", "ok")

    def test_failing_compiler(self):
        with open(f"{self.repo}/shim/ccshim.c", "a") as f:
            f.write("#error no\n")
        self.assertNotEqual(self.port(), 0)
        self.check_failed_at("imports", "ok")

    def test_terminated(self):
        """A TERM sent to the entry command reaches the build, which records the failure before it goes."""
        p = subprocess.Popen([f"{self.repo}/tools/port.sh", VERSION], env=self.env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 60
        while not glob.glob(f"{self.repo}/work/{VERSION}/*/*/imports.json"):
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.05)
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(30), 143)
        self.assertEqual(self.last_run()["status"], "failed")
        self.assertEqual(self.dist(), [])

    def test_no_space(self):
        self.assertEqual(self.port(IPADCC_MIN_FREE_MB="999999999"), 73)


if __name__ == "__main__":
    unittest.main()
