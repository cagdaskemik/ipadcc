"""Run tools/devtest.sh and tools/delivery/dev.sh as they are, with ssh, scp and the iOS toolchain replaced.
Run: python3 -m unittest tests.acceptance.test_devtest"""
import json, os, shutil, subprocess, tempfile, unittest

from tests.acceptance import support
from tools.delivery import accept

# The "iPad" is a directory. /var/jb/var/mobile becomes that directory in every path and script sent to it.
SSH = """#!/bin/bash
cd "$FAKE_IPAD" || exit 255
[ -e "$FAKE_IPAD/offline" ] && exit 255
[ "${@: -1}" = true ] && exit 0
export HOME=$FAKE_IPAD CRASHLOGS=$FAKE_IPAD/logs CRASH_WAIT=0 IDLE=0
sed "s|/var/jb/bin/sh|/bin/sh|g; s|/var/jb/var/mobile|$FAKE_IPAD|g" | sh -s
"""
SCP = """#!/bin/bash
from=${@: -2:1} to=${@: -1}
from=${from#*@*:} to=${to#*@*:}
cp "${from/#\\/var\\/jb\\/var\\/mobile/$FAKE_IPAD}" "${to/#\\/var\\/jb\\/var\\/mobile/$FAKE_IPAD}"
"""
CLANG = """#!/bin/bash
while [ "$1" != -o ]; do shift; done
cc -D_GNU_SOURCE -w -I tests/acceptance/darwin -o "$2" "$3" tests/acceptance/darwin/proc.c -lutil
"""


class DevtestTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="devtest-test-")
        cls.addClassCleanup(shutil.rmtree, cls.tmp)
        deb = support.package(cls.tmp)
        cls.repo, cls.ipad = os.path.join(cls.tmp, "repo"), os.path.join(cls.tmp, "ipad")
        dist = os.path.join(cls.repo, "dist")
        os.makedirs(dist)
        cls.deb = shutil.copy(deb, dist)
        shutil.copy(deb + ".manifest.json", dist)
        for name in ("tools/devtest.sh", "tools/devlock.sh", "tools/delivery", "tests/acceptance/darwin"):
            src, dst = os.path.join(support.ROOT, name), os.path.join(cls.repo, name)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            (shutil.copytree if os.path.isdir(src) else shutil.copy)(src, dst)
        # The harness itself is an iOS program: replace its build, keep what devtest.sh does with the result.
        support.write(os.path.join(cls.repo, "tests/semantic/build.sh"),
                      f'#!/bin/sh\ncp {cls.tmp}/bin/semantic {cls.tmp}/bin/*.jsonl "$1"\n', 0o755)
        support.write(os.path.join(cls.repo, "tools/macho.py"), "")
        support.cases(os.path.join(cls.repo, "tests/semantic/cases.txt"),
                      {"selftest": ["selftest.add"], "trap": ["lse.a"], "static": ["lse.a"]})
        for name, text in (("ssh", SSH), ("scp", SCP), ("clang", CLANG), ("ldid", "#!/bin/sh\n")):
            support.write(os.path.join(cls.tmp, "stubs", name), text, 0o755)
        os.makedirs(os.path.join(cls.ipad, "logs"))
        support.write(os.path.join(cls.ipad, "logged-in"), "")
        stubs = os.path.join(cls.tmp, "stubs")
        cls.env = {"HOME": os.path.join(cls.tmp, "home"), "PATH": f"{stubs}:{os.environ['PATH']}", "FAKE_IPAD": cls.ipad,
                   "IPADCC_THEOS_BIN": stubs, "IPADCC_HOST": "ipad", "IPADCC_KEY": "none", "PYTHONDONTWRITEBYTECODE": "1",
                   "FAKE_DEVICE": accept.DEVICE, "FAKE_IOS": accept.IOS, "FAKE_KEYCHAIN": os.path.join(cls.tmp, "keychain")}
        os.mkdir(cls.env["HOME"])
        os.mkdir(cls.env["FAKE_KEYCHAIN"])

    def devtest(self, *args):
        return subprocess.run(["tools/devtest.sh", *args], cwd=self.repo, env=self.env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=90)

    def test_usage(self):
        for args in ((), ("missing.deb",), (self.deb, "other"), (self.deb, "login", "x")):
            self.assertEqual(self.devtest(*args).returncode, 64, args)

    def test_whole_pass(self):
        r = self.devtest(self.deb)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with open(self.deb + ".accepted.json") as f:
            self.assertEqual(json.load(f)["deb_sha256"], accept.sha256(self.deb))
        left = [n for n in os.listdir(self.ipad) if n not in ("logs", "logged-in")]
        self.assertEqual([os.listdir(os.path.join(self.ipad, n)) for n in left], [[], []], left)


if __name__ == "__main__":
    unittest.main()
