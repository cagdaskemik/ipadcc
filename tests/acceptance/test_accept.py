"""Forged, empty and old evidence must not be accepted. Run: python3 -m unittest tests.acceptance.test_accept"""
import contextlib, io, json, os, shutil, tempfile, time, unittest
from unittest import mock

from tests.acceptance import support
from tools.delivery import accept


class AcceptTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="accept-test-")
        cls.addClassCleanup(shutil.rmtree, cls.tmp)
        cls.deb = support.package(cls.tmp)
        cls.cases = os.path.join(cls.tmp, "cases.txt")

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="evidence-", dir=self.tmp)
        support.manifest(self.deb)
        support.cases(self.cases)
        support.evidence(self.deb, self.d)
        patch = mock.patch.object(accept, "CASES", self.cases)
        patch.start()
        self.addCleanup(patch.stop)

    def path(self, name):
        return os.path.join(self.d, name)

    def text(self, name):
        with open(self.path(name)) as f:
            return f.read()

    def replace(self, name, old, new):
        text = self.text(name)
        self.assertIn(old, text)
        support.write(self.path(name), text.replace(old, new))

    def json(self, name, **change):
        support.write(self.path(name), json.dumps({**json.loads(self.text(name)), **change}))

    def accept(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = accept.accept(self.deb, self.d)
        return status, out.getvalue()

    def rejected(self, step, reason=""):
        """Not accepted, exactly this step is to blame, and no acceptance record appears."""
        status, out = self.accept()
        failed = [line.split(": ", 1) for line in out.splitlines() if line.startswith("FAIL")]
        self.assertEqual([f[0].split()[1] for f in failed], [step], out)
        self.assertIn(reason, failed[0][1])
        self.assertEqual(status, 1)
        self.assertFalse(os.path.exists(self.deb + ".accepted.json"))

    def test_good_evidence(self):
        status, out = self.accept()
        self.addCleanup(os.remove, self.deb + ".accepted.json")
        self.assertEqual(status, 0, out)
        self.assertTrue(accept.accepted(self.deb))
        with open(self.deb + ".accepted.json") as f:
            doc = json.load(f)
        self.assertEqual(doc["checked"], ["package", "session", "steps", *accept.STEPS])
        self.assertFalse(doc["fresh_login_tested"])
        self.assertTrue(doc["login_seen"])
        with open(self.deb, "ab") as f:
            f.write(b"\0")
        self.addCleanup(lambda: os.truncate(self.deb, os.path.getsize(self.deb) - 1))
        self.assertFalse(accept.accepted(self.deb))

    def test_nothing_at_all(self):
        shutil.rmtree(self.d)
        os.mkdir(self.d)
        self.rejected("session")

    # Only --help ran and passed.
    def test_only_help(self):
        support.write(self.path("steps.txt"), next(x for x in self.text("steps.txt").splitlines(True) if x.startswith("help")))
        status, out = self.accept()
        self.assertEqual((status, out.count("did not run")), (1, len(accept.STEPS) - 1))

    def test_each_step_missing_failed_timed_out_or_empty(self):
        good = self.text("steps.txt")
        for step in accept.STEPS:
            line = next(x for x in good.splitlines(True) if x.startswith(step + " "))
            for new, why in (("", "did not run"), (line.replace(" 0\n", " 1\n"), "exit status 1"), (line.replace(" 0\n", " 124\n"), "124")):
                with self.subTest(step, new=new):
                    support.write(self.path("steps.txt"), good.replace(line, new))
                    self.rejected(step, why)
            support.write(self.path("steps.txt"), good)
            for name in (step + ".out", step + ".sample"):
                if os.path.exists(self.path(name)) and (step, name) not in (("tui", "tui.out"), ("crashes", "crashes.out")):
                    text = self.text(name)
                    with self.subTest(empty=name):
                        support.write(self.path(name), "")
                        self.rejected(step)
                    with self.subTest(gone=name):
                        os.remove(self.path(name))
                        self.rejected(step)
                    support.write(self.path(name), text)

    # The hash in the record must be that of the file.
    def test_deb_changed_after_the_build(self):
        with open(self.deb, "ab") as f:
            f.write(b"\0")
        self.addCleanup(lambda: os.truncate(self.deb, os.path.getsize(self.deb) - 1))
        self.rejected("package")

    def test_evidence_of_another_deb(self):
        self.json("session.json", deb_sha256="0" * 64)
        self.rejected("session", "another deb")

    def test_device_ran_other_files(self):
        self.replace("files.out", accept.deb_files(self.deb)["./var/jb/usr/bin/claude"], "0" * 64)
        self.rejected("files", "usr/bin/claude")
        support.evidence(self.deb, self.d)
        with open(self.path("files.out"), "a") as f:
            f.write("0" * 64 + "  ./var/jb/usr/bin/extra\n")
        self.rejected("files", "extra")

    def test_evidence_older_than_the_build(self):
        support.manifest(self.deb, built_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        self.rejected("session", "not newer than the build")

    def test_manifest_without_build_time(self):
        support.manifest(self.deb, built_at=None)
        self.rejected("session", "built_at")

    def test_step_from_an_earlier_session(self):
        line = self.text("steps.txt").splitlines()[3]
        name, b, e, st = line.split()
        self.replace("steps.txt", line, f"{name} {int(b) - 9000} {int(e) - 9000} {st}")
        self.rejected("steps", "did not run in this session")

    def test_repeated_or_unknown_step(self):
        good = self.text("steps.txt")
        last = good.splitlines()[-1]
        for extra in (last, last.replace("crashes", "turn"), "garbage"):
            support.write(self.path("steps.txt"), good + extra + "\n")
            self.rejected("steps")

    def test_other_device_or_ios(self):
        for old, new in ((accept.DEVICE, "iPad8,1"), (accept.IOS, "17.0"), (accept.DEVICE, "")):
            support.evidence(self.deb, self.d)
            self.replace("version.sample", old, new)
            self.rejected("version", "not iPad6,4")

    def test_wrong_or_slow_version(self):
        self.replace("version.out", "9.9.9", "9.9.8")
        self.rejected("version")
        support.evidence(self.deb, self.d)
        self.replace("version.sample", '"elapsed_ms": 900', '"elapsed_ms": 5001')
        self.rejected("version", "5001 ms")

    # Exit status zero is not enough: every case must have a result.
    def test_semantic_cases(self):
        good = self.text("semantic-trap.out")
        first = good.splitlines(True)[0]
        for text, why in ((good.replace(first, ""), "1 required cases missing"), (good + first, "twice"),
                          (good + first.replace("lse.a", "new"), "1 unknown"), (good.replace('"pass": true', '"pass": false', 1), "failed"),
                          (good.replace('"pass": true', '"pass": "true"', 1), "failed"), (good.replace('"trap"', '"static"', 1), "failed"),
                          (good + "{", "not JSON")):
            with self.subTest(why):
                support.write(self.path("semantic-trap.out"), text)
                self.rejected("semantic-trap", why)

    def test_case_list_must_be_complete(self):
        support.cases(self.cases, {"trap": ["lse.a"], "static": ["lse.a"]})
        status, out = self.accept()
        self.assertEqual((status, out.count("all three modes")), (1, 3))

    # A terminal that prints nothing until the time limit is a failure.
    def test_terminal(self):
        good = self.text("tui.sample")
        for old, new in (('"first_output"', '"other"'), ('"prompt"', '"cap"'), ('"reason": "exit"', '"reason": "cap"'),
                         ('"exit": 0', '"exit": 1'), ('"signal": 0', '"signal": 9'), ('"pty": 1', '"pty": 0'),
                         (good.splitlines(True)[-1], "")):
            with self.subTest(old):
                support.write(self.path("tui.sample"), good.replace(old, new))
                self.rejected("tui")

    def test_login(self):
        self.replace("login.out", "true", "false")
        self.rejected("login", "does not see the login")
        support.evidence(self.deb, self.d)
        self.replace("nologin.out", "false", "true")
        self.rejected("nologin")

    def test_login_that_was_not_moved(self):
        self.replace("login.out", "true", "not-moved-yet")
        self.addCleanup(os.remove, self.deb + ".accepted.json")
        self.assertEqual(self.accept()[0], 0)
        with open(self.deb + ".accepted.json") as f:
            self.assertFalse(json.load(f)["login_seen"])

    def test_fresh_login(self):
        now = int(time.time())
        for text, status, why in (("store=none\n", 1, "exit status 1"), ("store=none\n", 0, "did not store"), ("", 0, "did not store"),
                                  ("store=keychain\nplaintext-fallback\n", 0, "did not store")):
            with self.subTest(text, status=status):
                support.evidence(self.deb, self.d)
                support.write(self.path("fresh-login.out"), text)
                with open(self.path("steps.txt"), "a") as f:
                    f.write(f"fresh-login {now} {now} {status}\n")
                self.rejected("fresh-login", why)

    def test_voice_and_screen_control(self):
        for step, old, new in (("recorder", "rec: SoX v14\n", ""), ("voice", '"model":"m","voice":{"enabled":true', '"voice":{"enabled":true'),
                               ("voice", '"tap"', '"hold"'), ("voice", "meta+k", "space"), ("control", "tools=9 refused\n", "tools=9 works\n"),
                               ("control", "tools=9 works", "tools=0 works")):
            with self.subTest(step, old=old):
                support.evidence(self.deb, self.d)
                self.replace(step + ".out", old, new)
                self.rejected(step)
        support.evidence(self.deb, self.d)
        with open(self.path("voice.out"), "a") as f:
            f.write("ipadcc-setup.json\n")
        self.rejected("voice", "left behind")

    def test_new_crash_report(self):
        support.write(self.path("crashes.out"), "/logs/claude-2026.ips\n")
        self.rejected("crashes", "claude-2026.ips")


if __name__ == "__main__":
    unittest.main()
