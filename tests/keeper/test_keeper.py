"""The keeper of the microphone button (cu/src/keep.c) with real processes that play SpringBoard, claude and the button.

What this can't show: that SpringBoard really draws the button, and that button.m notices when it does not. That needs the iPad.
"""
import os
import pty
import signal
import subprocess
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = f"{HERE}/../../cu/src"
SOON = 5   # seconds: how long the button may be away


class Keeper(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.built = tmp.name
        warn = ["gcc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O1", "-g"]
        subprocess.run([*warn, "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-DEVERY=2.0", "-DANSWER=4.0", "-o", f"{cls.built}/keeperd", f"{HERE}/keeperd.c", f"{SRC}/keep.c"], check=True)
        subprocess.run([*warn, "-Wno-unused-result", "-o", f"{cls.built}/standin", f"{HERE}/standin.c"], check=True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = os.path.realpath(tmp.name)
        self.env = os.environ | {"KEEP_ROOT": self.root}
        for d in ("bin", "do"):
            os.mkdir(f"{self.root}/{d}")
        for name in ("SpringBoard", "claude", "ipadcu"):
            subprocess.run(["cp", f"{self.built}/standin", f"{self.root}/bin/{name}"], check=True)
        self.running, self.most, self.over = [], 0, threading.Event()
        self.addCleanup(self.end)
        self.board, self.keeper = self.run_("SpringBoard"), None
        self.counter = threading.Thread(target=self.count)
        self.counter.start()
        time.sleep(1.1)

    def end(self):
        self.over.set()
        self.counter.join()
        for p in self.running:
            if p.poll() is None:
                p.kill()
            p.wait()
        for pid in self.buttons():
            os.kill(pid, signal.SIGKILL)

    def run_(self, name, terminal=False):
        path = f"{self.root}/bin/{name}"
        if terminal:
            master, slave = pty.openpty()
            self.addCleanup(os.close, master)
            p = subprocess.Popen(["setsid", "--ctty", path], stdin=slave, stdout=slave, stderr=slave, env=self.env)
            os.close(slave)
        else:
            p = subprocess.Popen([path], stdin=subprocess.DEVNULL, env=self.env, start_new_session=True)
        self.running.append(p)
        return p

    def keep(self):
        self.log = open(f"{self.root}/log", "a")
        self.addCleanup(self.log.close)
        self.keeper = subprocess.Popen([f"{self.built}/keeperd"], env=self.env, stdout=self.log, stderr=self.log)
        self.running.append(self.keeper)

    def claude(self):
        """A session, and the notification `ipadcu join` sends two seconds later."""
        p = self.run_("claude", True)
        def join():
            time.sleep(2)
            if self.keeper and self.keeper.poll() is None and p.poll() is None:
                self.keeper.send_signal(signal.SIGUSR1)
        t = threading.Thread(target=join)
        t.start()
        self.addCleanup(t.join)
        return p

    def stop(self, p):
        p.kill()
        p.wait()

    def buttons(self):
        found = []
        for d in filter(str.isdigit, os.listdir("/proc")):
            try:
                with open(f"/proc/{d}/stat") as f:
                    zombie = f.read().rsplit(")", 1)[1].split()[0] == "Z"
                if not zombie and os.readlink(f"/proc/{d}/exe") == f"{self.root}/bin/ipadcu":
                    found.append(int(d))
            except OSError:
                pass
        return found

    def holder(self):
        """The one button that is on the screen: it has the lock."""
        pid = int(self.read("button.lock") or 0)
        return pid if pid in self.buttons() else None

    def count(self):
        while not self.over.wait(0.03):
            self.most = max(self.most, len(self.buttons()))

    def read(self, name):
        try:
            with open(f"{self.root}/{name}") as f:
                return f.read().strip()
        except OSError:
            return ""

    def do(self, what, on=True):
        path = f"{self.root}/do/{what}"
        open(path, "w").close() if on else os.path.exists(path) and os.unlink(path)

    def until(self, what, seconds=SOON):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if got := what():
                return got
            time.sleep(0.03)
        self.fail(f"not within {seconds} s; state {self.read('button.state')!r}, log:\n{self.read('log')}")

    def visible(self, old=None, seconds=SOON):
        return self.until(lambda: (p := self.holder()) and p != old and self.read("button.state") == "visible" and p, seconds)

    def never_two(self):
        self.assertEqual(max(self.most, len(self.buttons())), 1)


class Sessions(Keeper):
    def test_claude_twice_one_button(self):
        self.keep()
        a = self.claude()
        button = self.visible()
        b = self.claude()
        time.sleep(2.5)
        self.stop(a)
        time.sleep(3.5)
        self.assertEqual(self.holder(), button)
        self.stop(b)
        self.until(lambda: not self.buttons() and self.read("button.state") == "none")
        self.never_two()

    def test_claude_started_again(self):
        self.keep()
        first = self.claude()
        self.visible()
        self.stop(first)
        self.claude()
        time.sleep(1)
        self.visible(seconds=SOON + 1)   # two of them are the wait for a real session
        self.never_two()

    def test_keeper_later_than_claude(self):
        self.claude()
        time.sleep(2.2)
        self.keep()
        self.visible()
        self.never_two()

    def test_nothing_for_short_ones_and_scripts(self):
        self.keep()
        self.run_("claude")   # no terminal
        p = self.claude()
        time.sleep(1.2)
        self.stop(p)
        time.sleep(3)
        self.assertEqual(self.read("starts"), "")


class Killed(Keeper):
    def test_button(self):
        self.keep()
        self.claude()
        button = self.visible()
        for sig in (signal.SIGKILL, signal.SIGTERM, signal.SIGSEGV):
            os.kill(button, sig)
            button = self.visible(button)
        self.never_two()

    def test_keeper(self):
        self.keep()
        self.claude()
        button = self.visible()
        self.stop(self.keeper)
        self.until(lambda: not self.buttons(), 2)
        self.keep()
        self.visible(button)
        self.never_two()

    def test_keeper_while_the_button_hangs(self):
        self.keep()
        self.claude()
        button = self.visible()
        self.do("stuck")
        self.stop(self.keeper)
        time.sleep(0.5)
        self.assertEqual(self.buttons(), [button])
        self.do("stuck", False)
        self.keep()
        self.visible(button)


class Board(Keeper):
    def respring(self, away):
        self.stop(self.board)
        time.sleep(away)
        self.board = self.run_("SpringBoard")

    def test_new_springboard(self):
        self.keep()
        self.claude()
        button = self.visible()
        for away in (0, 0.5, 3):
            self.respring(away)
            button = self.visible(button)
        self.never_two()

    def test_too_early_for_it(self):
        """The new SpringBoard loses the first overlay, and the button finds itself missing."""
        self.keep()
        self.claude()
        button = self.visible()
        self.do("early")
        self.respring(0.2)
        self.visible(button)
        self.assertIn("it should be on the screen and is not", self.read("log"))
        self.never_two()

    def test_none(self):
        self.stop(self.board)
        self.keep()
        self.claude()
        self.until(lambda: self.read("button.state") == "waiting SpringBoard is starting")
        self.assertEqual(self.read("starts"), "")


class Trouble(Keeper):
    def test_button_that_hangs(self):
        self.keep()
        self.claude()
        button = self.visible()
        self.do("hang")
        self.until(lambda: button not in self.buttons(), 9)   # asked every 2 s here and 4 s to answer; 20 and 12 on the iPad
        self.do("hang", False)
        self.visible(button)
        self.never_two()

    def test_button_that_always_crashes(self):
        """It is tried less and less often, and a new session or `ipadcu button restart` tries at once."""
        self.do("crash")
        self.keep()
        session = self.claude()
        time.sleep(2 + 8)
        self.assertIn(len(self.read("starts").split()), range(3, 7))
        self.assertTrue(self.read("button.state").startswith("failing"))
        self.assertIsNone(session.poll())
        self.do("crash", False)
        self.keeper.send_signal(signal.SIGUSR1)
        self.visible(seconds=2)

    def test_no_program(self):
        os.rename(f"{self.root}/bin/ipadcu", f"{self.root}/bin/gone")
        self.keep()
        session = self.claude()
        self.until(lambda: self.read("button.state").startswith("failing"))
        self.assertIsNone(self.keeper.poll())
        self.assertIsNone(session.poll())

    def test_turned_off_and_on(self):
        self.do("off")
        self.keep()
        self.claude()
        self.until(lambda: self.read("button.state") == "off")
        time.sleep(3)
        self.assertEqual(len(self.read("starts").split()), 1)
        self.do("off", False)
        self.keeper.send_signal(signal.SIGUSR1)
        self.visible()


class Quiet(Keeper):
    def looks(self, seconds):
        before = int(self.read("looks"))
        time.sleep(seconds)
        return int(self.read("looks")) - before

    def test_sleeps_between_checks(self):
        self.keep()
        self.claude()
        self.visible()
        time.sleep(1)
        self.assertLessEqual(self.looks(6), 14)   # three checks here, each a scan, a question and an answer

    def test_screen_off(self):
        self.keep()
        self.claude()
        button = self.visible()
        self.do("dark")
        self.keeper.send_signal(signal.SIGUSR1)
        time.sleep(1)
        asked = self.read("asked")
        self.assertLessEqual(self.looks(5), 1)
        self.assertEqual(self.read("asked"), asked)
        os.kill(button, signal.SIGKILL)   # it is there again before the screen is on
        self.visible(button)
        self.do("dark", False)
        self.keeper.send_signal(signal.SIGUSR1)
        time.sleep(3)
        self.assertNotEqual(self.read("asked"), asked)
        self.never_two()


if __name__ == "__main__":
    unittest.main()
