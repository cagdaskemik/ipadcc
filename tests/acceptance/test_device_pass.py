"""Rehearse the device pass on Linux: the real collector, sampler, credential helper and validator around a stand-in
Claude. Run: python3 -m unittest tests.acceptance.test_device_pass"""
import hashlib, json, os, shutil, subprocess, tarfile, tempfile, time, unittest
from concurrent.futures import ThreadPoolExecutor

from tests.acceptance import support
from tools.delivery import accept

OLD_FILE = ".claude/.keychain/" + b"mobile\x1fClaude Code-credentials".hex()


class Pass:
    """One run of the collector in its own directory, judged by the real validator."""

    def __init__(self, tmp, deb, login="no", logged_in=True, before=None, **env):
        self.deb, self.d = deb, tempfile.mkdtemp(prefix="run-", dir=tmp)
        self.home = os.path.join(self.d, "owner")
        os.mkdir(self.home)
        os.mkdir(os.path.join(self.d, "crashlogs"))
        self.keychain = os.path.join(self.d, "keychain")
        os.mkdir(self.keychain)
        if logged_in:
            support.write(os.path.join(self.home, "logged-in"), "")
        if before:
            before(self.home)
        with open(os.path.join(support.ROOT, "tools/delivery/ondevice.sh")) as f:
            support.write(os.path.join(self.d, "run.sh"), f"TREE='{tmp}/tree'; BIN='{tmp}/bin'; LOGIN={login}\n" + f.read())
        env = {"PATH": os.environ["PATH"], "HOME": self.home, "USER": "mobile", "FAKE_KEYCHAIN": self.keychain, "CRASHLOGS": os.path.join(self.d, "crashlogs"), "CRASH_WAIT": "0", "SH": "/bin/sh",
               "IDLE": "0", "TUI_CAP": "20", "FAKE_DEVICE": accept.DEVICE, "FAKE_IOS": accept.IOS, **env}
        self.begun = int(time.time())
        self.process = subprocess.Popen(["sh", "./run.sh"], cwd=self.d, env=env, stdin=subprocess.DEVNULL)

    def wait_for(self, name):
        for _ in range(600):
            if os.path.exists(os.path.join(self.d, name)):
                return
            time.sleep(0.05)
        raise AssertionError(f"{name} never appeared")

    def judge(self):
        if self.process.wait(timeout=60):
            raise AssertionError("the collector failed")
        self.evidence = os.path.join(self.d, "evidence")
        os.mkdir(self.evidence)
        with tarfile.open(os.path.join(self.d, "evidence.tar")) as t:
            t.extractall(self.evidence, filter="data")
        support.write(os.path.join(self.evidence, "session.json"),
                      json.dumps({"deb_sha256": accept.sha256(self.deb), "begun": self.begun, "ended": int(time.time())}))
        self.failed = [step for step, why in accept.judge(self.deb, self.evidence) if why]
        return self

    def left_behind(self):
        return [n for n in (os.path.join(self.d, "home"), os.path.join(self.d, "loginhome"), os.path.join(self.home, "claude-login-test"))
                if os.path.exists(n)]


def crash(*where):
    p = Pass(*where, CRASH_WAIT="2")
    p.wait_for("semantic-static.out")
    support.write(os.path.join(p.d, "crashlogs", "claude-1.ips"), "")
    return p.judge()


def fresh_login(where, act, wait="30", **kw):
    """Play the owner: once the collector waits for a login, act on the empty HOME it prepared, then close Claude."""
    p = Pass(*where, login="yes", LOGIN_WAIT=wait, **kw)
    p.wait_for("login.opened")
    time.sleep(0.05)
    if act:
        act(p, os.path.join(p.d, "loginhome"))
        support.write(os.path.join(p.d, "login.closed"), "")
    return p.judge()


def item(p, service):
    support.write(os.path.join(p.keychain, f"mobile\x1fClaude Code-credentials{service}".encode().hex()), "made up")


def sign_in(p, home):
    item(p, "-" + hashlib.sha256(home.encode()).hexdigest()[:8])


def plain_file(p, home):
    support.write(os.path.join(home, ".credentials.json"), "{}", 0o600)


def both(p, home):
    sign_in(p, home)
    plain_file(p, home)


def old_release(where):
    """The owner still has the older release, with the login in a file."""
    p = Pass(*where, before=lambda home: support.write(os.path.join(home, OLD_FILE), "made up", 0o600))
    return p.judge()


class DevicePassTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pass-test-")
        cls.addClassCleanup(shutil.rmtree, cls.tmp)
        where = cls.tmp, support.package(cls.tmp)
        cases, cls.old_cases = os.path.join(cls.tmp, "cases.txt"), accept.CASES
        support.cases(cases, {"selftest": ["selftest.add"], "trap": ["lse.a"], "static": ["lse.a"]})
        accept.CASES = cases
        cls.addClassCleanup(setattr, accept, "CASES", cls.old_cases)
        # The passes mostly wait, so they run side by side.
        pool = ThreadPoolExecutor(8)
        cls.addClassCleanup(pool.shutdown)
        run = lambda **kw: pool.submit(lambda: Pass(*where, **kw).judge())
        cls.good = run()
        cls.silent = run(FAKE="silent", TUI_CAP="3")
        cls.menu = run(FAKE="menu", TUI_CAP="3")
        cls.logged_out = run(logged_in=False)
        cls.no_recorder = run(FAKE="norec")
        cls.leftover = run(FAKE="leftover")
        cls.always_on = run(FAKE="always-on")
        cls.crash = pool.submit(crash, *where)
        cls.signed_in = pool.submit(fresh_login, where, sign_in)
        cls.timeout = pool.submit(fresh_login, where, None, "2")
        cls.misplaced = pool.submit(fresh_login, where, plain_file)
        cls.twice = pool.submit(fresh_login, where, both)
        cls.old_release = pool.submit(old_release, where)

    def check(self, future, *failed):
        p = future.result()
        self.assertEqual(p.failed, list(failed))
        self.assertEqual(p.left_behind(), [])
        return p

    def test_good_pass(self):
        p = self.check(self.good)
        self.assertEqual(os.listdir(p.home), ["logged-in"])
        for name in os.listdir(p.evidence):
            with open(os.path.join(p.evidence, name)) as f:
                self.assertNotIn("private", f.read(), name)

    def test_terminal_without_output(self):
        self.check(self.silent, "tui")

    def test_terminal_stuck_in_a_menu(self):
        p = self.check(self.menu, "tui")
        with open(os.path.join(p.evidence, "tui.sample")) as f:
            self.assertNotIn('"keys"', f.read())

    def test_not_logged_in(self):
        self.check(self.logged_out, "login")

    def test_voice_without_a_recorder(self):
        self.check(self.no_recorder, "recorder")

    def test_voice_settings_left_behind(self):
        self.check(self.leftover, "voice")

    def test_screen_control_that_is_on_by_itself(self):
        self.check(self.always_on, "control")

    def test_crash_report(self):
        self.check(self.crash, "crashes")

    def test_old_release_keeps_its_login(self):
        p = self.check(self.old_release)
        with open(os.path.join(p.home, OLD_FILE)) as f:
            self.assertEqual(f.read(), "made up")
        self.assertEqual(os.listdir(p.keychain), [])

    def test_fresh_login(self):
        p = self.check(self.signed_in)
        self.assertEqual(os.listdir(p.keychain), [])

    def test_fresh_login_timeout(self):
        self.check(self.timeout, "fresh-login")

    def test_fresh_login_in_a_plain_file(self):
        self.check(self.misplaced, "fresh-login")
        self.check(self.twice, "fresh-login")


if __name__ == "__main__":
    unittest.main()
