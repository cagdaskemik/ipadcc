"""Host tests of deb/security.c with fake_keychain.c in place of the iOS keychain, so deb/keychain.c is not tested here.
Run: python3 -m unittest tests.security.test_security
"""
import os, shutil, subprocess, tempfile, unittest
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SERVICE = "Claude Code-credentials"
SECRET = b'{"made-up":"not a real login"}'


class SecurityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.mkdtemp(prefix="security-test-")
        cls.addClassCleanup(shutil.rmtree, cls.build)
        exe = os.path.join(cls.build, "security")
        subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-D_GNU_SOURCE", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                        "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-o", exe,
                        os.path.join(ROOT, "deb/security.c"), os.path.join(ROOT, "tests/security/fake_keychain.c")], check=True)
        cls.cmd = [exe]

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="home-", dir=self.build)
        self.store = os.path.join(self.home, "keychain")
        os.mkdir(self.store)
        self.files = os.path.join(self.home, ".claude/.keychain")
        self.error = {}

    def run_(self, *args, stdin=b""):
        r = subprocess.run(self.cmd + list(args), input=stdin, env=self.env(), cwd=self.home, capture_output=True, timeout=20)
        self.assertNotEqual(r.returncode, 99, r.stderr)
        return r

    def env(self):
        # 99 keeps a memory error apart from a refusal. A leak in a process that is about to exit does not matter.
        return {"HOME": self.home, "PATH": os.environ["PATH"], "ASAN_OPTIONS": "detect_leaks=0:exitcode=99",
                "UBSAN_OPTIONS": "exitcode=99", "FAKE_KEYCHAIN": self.store, **self.error}

    def add(self, secret=SECRET, account="mobile", service=SERVICE, update=" -U"):
        line = f'add-generic-password{update} -a "{account}" -s "{service}" -X "{secret.hex()}"\n'
        return self.run_("-i", stdin=line.encode())

    def find(self, account="mobile", service=SERVICE):
        return self.run_("find-generic-password", "-a", account, "-w", "-s", service)

    def items(self):
        return sorted(os.listdir(self.store))

    def clear(self):
        for name in self.items():
            os.unlink(os.path.join(self.store, name))

    def old_file(self, secret=SECRET, name=("mobile\x1f" + SERVICE).encode().hex(), age=0):
        """An item as older releases kept it."""
        os.makedirs(self.files, mode=0o700, exist_ok=True)
        path = os.path.join(self.files, name)
        with open(path, "wb") as f:
            f.write(secret)
        os.chmod(path, 0o600)
        when = os.stat(path).st_mtime - age
        os.utime(path, (when, when))
        return path

    def unusable(self, r, why):
        """Refused in the way that keeps Claude Code from writing a plain file, and without the login in the message."""
        self.assertEqual((r.returncode, r.stdout), (36, b""))
        self.assertIn(why, r.stderr)
        self.assertIn(b"User interaction is not allowed", r.stderr)
        self.assertNotIn(SECRET, r.stderr)
        self.assertNotIn(SECRET.hex().encode(), r.stderr)

    def rejects(self, line):
        """Refused with a message, nothing stored, and the message does not repeat the input."""
        r = self.run_("-i", stdin=line)
        self.assertNotIn(r.returncode, (0, 44, 45), line[:80])
        self.assertEqual(self.items(), [])
        self.assertTrue(r.stderr)
        self.assertNotIn(SECRET.hex().encode(), r.stderr + r.stdout)

    def test_roundtrip(self):
        self.assertEqual(self.add().returncode, 0)
        r = self.find()
        self.assertEqual((r.returncode, r.stdout), (0, SECRET + b"\n"))
        self.assertEqual(self.run_("delete-generic-password", "-a", "mobile", "-s", SERVICE).returncode, 0)
        self.assertEqual(self.find().returncode, 44)
        self.assertEqual(self.items(), [])

    def test_nothing_is_written_beside_the_keychain(self):
        self.add()
        self.find()
        self.assertEqual(self.items(), [("mobile\x1f" + SERVICE).encode().hex()])
        self.assertEqual(os.listdir(self.home), ["keychain"])

    def test_files_of_older_releases_are_moved(self):
        """All of them on the first use, whichever item is asked for."""
        other = SERVICE + "-overflow"
        self.old_file()
        self.old_file(b"more", ("mobile\x1f" + other).encode().hex())
        self.old_file(b"half a log", ".new-a1B2c3")
        self.old_file(b"", b"a\x1fempty".hex())
        self.assertEqual(self.find(service=other).stdout, b"more\n")
        self.assertFalse(os.path.exists(self.files))
        self.assertEqual(self.find().stdout, SECRET + b"\n")
        self.assertEqual(len(self.items()), 2)

    def test_old_file_and_each_command(self):
        for command, left in ((self.find, [SECRET]), (lambda: self.add(b"new"), [b"new"]), (lambda: self.add(b"new", update=""), [SECRET]),
                              (lambda: self.run_("delete-generic-password", "-a", "mobile", "-s", SERVICE), [])):
            self.old_file()
            command()
            self.assertFalse(os.path.exists(self.files))
            self.assertEqual([self.find().stdout] if self.items() else [], [x + b"\n" for x in left])
            self.clear()

    def test_the_newer_login_wins(self):
        """After going back to an older release and signing in there, the file is the newer one."""
        for age, want in ((-10, b"file"), (10, b"keychain")):
            self.add(b"keychain")
            self.old_file(b"file", age=age)
            self.assertEqual(self.find().stdout, want + b"\n")
            self.assertFalse(os.path.exists(self.files))

    def test_keychain_that_cannot_be_used(self):
        """Every command says so, nothing goes into a file, and an old file stays."""
        for code, why in ((-34018, b"-34018"), (-25308, b"After a restart"), (-50, b"error -50")):
            self.error = {"FAKE_KEYCHAIN_ERROR": str(code)}
            for old in (False, True):
                path = self.old_file() if old else None
                for r in (self.find(), self.add(), self.add(update=""), self.run_("delete-generic-password", "-a", "mobile", "-s", SERVICE)):
                    self.unusable(r, why)
                self.assertEqual(self.items(), [])
                if old:
                    with open(path, "rb") as f:
                        self.assertEqual(f.read(), SECRET)
                    shutil.rmtree(os.path.join(self.home, ".claude"))
                self.assertEqual(os.listdir(self.home), ["keychain"])

    def test_keychain_that_gives_back_something_else(self):
        self.error = {"FAKE_KEYCHAIN_ERROR": "garble"}
        path = self.old_file()
        self.unusable(self.find(), b"old login file is kept")
        with open(path, "rb") as f:
            self.assertEqual(f.read(), SECRET)

    @unittest.skipIf(os.geteuid() == 0, "root can delete anything")
    def test_old_file_that_cannot_be_deleted_or_read(self):
        path = self.old_file()
        os.chmod(self.files, 0o500)
        self.addCleanup(os.chmod, self.files, 0o700)
        self.unusable(self.find(), b"Cannot delete")
        os.chmod(self.files, 0o700)
        os.chmod(path, 0)
        self.unusable(self.find(), b"Cannot read")
        os.chmod(path, 0o600)
        self.assertEqual(self.find().stdout, SECRET + b"\n")
        os.mkdir(self.files)

    def test_other_things_in_the_old_folder_are_left_alone(self):
        victim = os.path.join(self.home, "victim")
        with open(victim, "w") as f:
            f.write("mine")
        self.old_file()
        for name in ("notes", "zz", b"no separator".hex(), b"\x1fs".hex(), b"a\x1f".hex(), b"a\0\x1fs".hex()):
            self.old_file(b"x", name)
        link = os.path.join(self.files, b"a\x1flink".hex())
        os.symlink(victim, link)
        self.assertEqual(self.find().stdout, SECRET + b"\n")
        self.assertEqual(len(os.listdir(self.files)), 7)
        self.assertEqual(len(self.items()), 1)
        self.assertTrue(os.path.islink(link) and os.path.exists(victim))

    def test_several_at_once(self):
        """One moves the file while the others wait; nobody misses the login, and a new one is not replaced by the old."""
        for _ in range(5):
            self.clear()
            self.old_file()
            with ThreadPoolExecutor(8) as pool:
                found = [pool.submit(self.find) for _ in range(8)]
                self.assertEqual({f.result().stdout for f in found}, {SECRET + b"\n"})
            self.clear()
            self.old_file()
            with ThreadPoolExecutor(8) as pool:
                calls = [pool.submit(self.find) for _ in range(4)] + [pool.submit(self.add, b"new")] + [pool.submit(self.find) for _ in range(3)]
                self.assertEqual({c.result().returncode for c in calls}, {0})
            self.assertEqual(self.find().stdout, b"new\n")

    def test_update_and_duplicate(self):
        self.add(b"one")
        self.assertEqual(self.add(b"two", update="").returncode, 45)
        self.assertEqual(self.find().stdout, b"one\n")
        self.assertEqual(self.add(b"three").returncode, 0)
        self.assertEqual(self.find().stdout, b"three\n")
        self.assertEqual(len(self.items()), 1)

    def test_nothing_in_quotes_is_run(self):
        mark = os.path.join(self.home, "ran")
        for text in (f"$(touch {mark})", f"`touch {mark}`", "$HOME", "; touch ran", "| touch ran", "& touch ran", "*", "'", "~"):
            with self.subTest(text):
                self.assertEqual(self.add(service=text).returncode, 0)
                self.assertFalse(os.path.exists(mark))
                self.assertIn(("mobile\x1f" + text).encode().hex(), self.items())
                self.assertEqual(self.find(service=text).stdout, SECRET + b"\n")

    def test_shell_syntax_outside_quotes_is_refused(self):
        x = SECRET.hex()
        for text in ("$(touch ran)", "`touch ran`", "a;touch ran", "'a'", "a\\ b", 'a"b"', '"a"b', '"a""b"', '"a\\"b"', "a\tb", "a>ran"):
            with self.subTest(text):
                self.rejects(f'add-generic-password -U -a {text} -s "s" -X "{x}"\n'.encode())
                self.assertFalse(os.path.exists(os.path.join(self.home, "ran")))

    def test_spaces_and_unicode(self):
        for name in ("two words", " edges ", "ağız ☃ 日本", "-a"):
            with self.subTest(name):
                secret = f"value of {name}\n".encode() + bytes(range(256))
                self.assertEqual(self.add(secret, account=name, service=name).returncode, 0)
                self.assertEqual(self.find(name, name).stdout, secret + b"\n")

    def test_empty(self):
        x = SECRET.hex()
        for line in (b"", b"\n", b"  \n", b'add-generic-password -U -a "" -s "s" -X "%s"\n' % x.encode(),
                     b'add-generic-password -U -a "a" -s "" -X "%s"\n' % x.encode(),
                     b'add-generic-password -U -a "a" -s "s" -X ""\n', b'add-generic-password -U -a "a" -s "s"\n'):
            with self.subTest(line):
                self.rejects(line)

    def test_bad_hex(self):
        for x in ("abc", "zz", "7b 7d", "\x17\x11", "0x7b"):
            with self.subTest(x):
                self.rejects(f'add-generic-password -U -a "a" -s "s" -X "{x}"\n'.encode())

    def test_very_long(self):
        secret = bytes(range(256)) * 4096
        self.assertEqual(self.add(secret).returncode, 0)
        self.assertEqual(self.find().stdout, secret + b"\n")

    def test_every_truncation_is_refused(self):
        line = f'add-generic-password -U -a "mobile" -s "{SERVICE}" -X "{SECRET.hex()}"\n'.encode()
        for n in range(len(line) - 1):
            self.rejects(line[:n])

    def test_last_line_needs_no_newline(self):
        line = f'add-generic-password -U -a "mobile" -s "{SERVICE}" -X "{SECRET.hex()}"'.encode()
        self.assertEqual(self.run_("-i", stdin=line).returncode, 0)
        self.assertEqual(self.find().stdout, SECRET + b"\n")

    def test_lock_question(self):
        self.assertEqual(self.run_("show-keychain-info").returncode, 0)
        self.assertNotEqual(self.run_("show-keychain-info", "other").returncode, 0)
        self.assertEqual(self.items(), [])

    def test_the_other_items_claude_code_uses(self):
        for service in (SERVICE, SERVICE + "-overflow", "Claude Code-write-check", "Claude Code-doctor-probe"):
            self.assertEqual(self.add(service.encode(), service=service).returncode, 0)
            self.assertEqual(self.find(service=service).stdout, service.encode() + b"\n")
        self.assertEqual(len(self.items()), 4)

    def test_a_refused_update_keeps_the_login(self):
        self.add()
        self.run_("-i", stdin=f'add-generic-password -U -a "mobile" -s "{SERVICE}" -X "7b'.encode())
        self.assertEqual(self.find().stdout, SECRET + b"\n")

    def test_nul_byte(self):
        self.rejects(b'add-generic-password -U -a "a" -s "s" -X "7b"\0junk\n')

    def test_unknown_commands_and_options(self):
        for line in (b"dump-keychain\n", b"help\n", b'add-generic-password -U -a "a" -s "s" -X "7b" -T "x"\n',
                     b'add-generic-password -a "a" -a "b" -s "s" -X "7b"\n', b'add-generic-password -U -a "a" -s "s" -X\n',
                     b'add-generic-password -U -a "a" -s "s" -w "7b"\n', b'add-generic-password -U -a "a" -s "s" -X "7b" extra\n'):
            with self.subTest(line):
                self.rejects(line)
        for args in ((), ("dump-keychain",), ("find-generic-password",), ("find-generic-password", "-a", "a", "-s", "s", "-g"),
                     ("-i", "-p"), ("--help",)):
            with self.subTest(args):
                self.assertNotIn(self.run_(*args).returncode, (0, 44))

    @unittest.skipUnless(shutil.which("strace"), "needs strace")
    def test_secret_is_never_an_argument(self):
        log = os.path.join(self.home, "log")
        line = f'add-generic-password -U -a "a" -s "s" -X "{SECRET.hex()}"\n'.encode()
        subprocess.run(["strace", "-f", "-s", "9999", "-e", "trace=execve,clone,fork,vfork", "-o", log] + self.cmd + ["-i"],
                       input=line, env=self.env(),
                       check=True, capture_output=True, timeout=20)
        with open(log) as f:
            calls = f.read()
        self.assertEqual(calls.count("execve("), 1)


if __name__ == "__main__":
    unittest.main()
