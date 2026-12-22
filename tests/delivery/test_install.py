"""Install, upgrade and remove the package with the real dpkg, in a directory that plays the iPad.

The package comes from tools/delivery/package.py with small stand-ins for the programs. The maintainer scripts and
deb/claude.sh are the real ones, with the paths of the fake root written into them. old-cu/ holds the scripts of
dev.kemik.ipadcc-cu 0.2.0 as they were shipped. Run: python3 -m unittest tests.delivery.test_install
"""
import glob
import json
import os
import pty
import re
import subprocess
import tempfile
import time
import unittest

from tools.delivery import package

ROOT = package.ROOT
HERE = os.path.dirname(os.path.abspath(__file__))
OLD_CU = f"{HERE}/old-cu"
IPAD_PATH = re.compile(r"(?<!\w)/var/(?=(jb|mobile)\b)")   # not the second /var in /var/jb/var/mobile

# `claude mcp`: keeps a copy of its config before a change, at most one a minute, like the real one.
CLAUDE = r'''#!/usr/bin/env python3
import glob, json, os, sys, time
home = os.environ["HOME"]; path = home + "/.claude.json"
doc = json.load(open(path)) if os.path.exists(path) else {}
servers = doc.setdefault("mcpServers", {})
if sys.argv[1:2] != ["mcp"]:
    print("session", os.getpid()); sys.exit()
verb = sys.argv[2]; name = "ipad"
if verb == "get":
    sys.exit(name not in servers)
if (name in servers) == (verb == "add"):
    sys.exit(1)
if verb == "add":
    servers[name] = {"type": "stdio", "command": sys.argv[sys.argv.index("--") + 1], "args": ["mcp"], "env": {}}
else:
    del servers[name]
copies = sorted(glob.glob(home + "/.claude/backups/.claude.json.backup.*")); now = int(time.time() * 1000)
if os.path.exists(path) and (not copies or now - int(copies[-1].rsplit(".", 1)[1]) > 60000):
    os.makedirs(home + "/.claude/backups", exist_ok=True)
    os.link(path, f"{home}/.claude/backups/.claude.json.backup.{now}")
with open(path + ".tmp", "w") as f:
    json.dump(doc, f, indent=2)
os.replace(path + ".tmp", path)
'''
# What cu/src/setup.m does, as far as the scripts can see it. tools/devtest.sh checks the real one on the iPad.
IPADCU = r'''#!/usr/bin/env python3
import json, os, subprocess, sys
bin_ = os.path.dirname(os.path.abspath(sys.argv[0])); home = bin_.removesuffix("/usr/bin") + "/var/mobile"
os.environ["HOME"] = home; c = home + "/.claude/"; verb = sys.argv[1]
def load(name):
    return json.load(open(c + name)) if os.path.exists(c + name) else {}
def save(name, doc):
    if doc: json.dump(doc, open(c + name, "w"))
    elif os.path.exists(c + name): os.unlink(c + name)
def claude(*a):
    return subprocess.run(["sh", bin_ + "/claude", "mcp", *a], stdin=subprocess.DEVNULL).returncode
with open(home + "/calls", "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")
if verb == "on":
    if "CLAUDECODE" in os.environ: sys.exit(1)
    if claude("get", "ipad"): sys.exit(claude("add", "--scope", "user", "ipad", "--", bin_ + "/ipadcu", "mcp"))
elif verb == "off":
    if not claude("get", "ipad"): sys.exit(claude("remove", "--scope", "user", "ipad"))
elif verb == "status":
    print("screen control", "off (turn it on: ipadcu on)" if claude("get", "ipad") else "on (turn it off: ipadcu off)")
elif verb in ("setup", "unsetup"):
    os.makedirs(c, exist_ok=True)
    try: s = load("settings.json")
    except ValueError: print("not plain JSON"); sys.exit(1)
    if verb == "setup":
        save("ipadcc-setup.json", {"was": s.get("voice")})
        save("settings.json", s | {"voice": {"enabled": True, "mode": "hold"}}); save("keybindings.json", {"meta+k": "voice"})
    elif os.path.exists(c + "ipadcc-setup.json"):
        s.pop("voice", None); was = load("ipadcc-setup.json")["was"]
        save("settings.json", s | ({"voice": was} if was else {})); save("keybindings.json", {}); os.unlink(c + "ipadcc-setup.json")
'''
# 0.2.0: only its `voice on|off`, which forgets what was there before.
OLD_IPADCU = r'''#!/usr/bin/env python3
import json, os, sys
if sys.argv[1:2] != ["voice"]: sys.exit(64)
c = os.environ["HOME"] + "/.claude/"; p = c + "settings.json"; os.makedirs(c, exist_ok=True)
s = json.load(open(p)) if os.path.exists(p) else {}
s.pop("voice", None)
if sys.argv[2] == "on": s["voice"] = {"enabled": True, "mode": "hold"}; json.dump({"meta+k": "voice"}, open(c + "keybindings.json", "w"))
elif os.path.exists(c + "keybindings.json"): os.unlink(c + "keybindings.json")
json.dump(s, open(p, "w"))
'''


def write(path, text, mode=0o755):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def read(path):
    with open(path) as f:
        return f.read()


def pack(d, out):
    subprocess.run(["dpkg-deb", "--root-owner-group", "-Znone", "-b", d, out], check=True, stdout=subprocess.DEVNULL)


class Contents(unittest.TestCase):
    """The package as it is shipped."""

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.d, cls.deb = tmp.name, f"{tmp.name}/x.deb"
        run_directory(cls.d)
        package.build_deb(cls.d, "9.9.9", "3", cls.deb)

    def dpkg_deb(self, *args):
        return subprocess.run(["dpkg-deb", *args], check=True, capture_output=True, text=True).stdout

    def test_files(self):
        lines = [l.split() for l in self.dpkg_deb("-c", self.deb).splitlines()]
        self.assertEqual({(l[0], l[1]) for l in lines}, {("drwxr-xr-x", "root/root"), ("-rwxr-xr-x", "root/root"), ("-rw-r--r--", "root/root")})
        self.assertEqual([l[5] for l in lines if l[0] == "-rw-r--r--"], [f"./{SERVICE}"])
        lib = "./var/jb/usr/libexec/claude-code/"
        self.assertEqual(sorted(l[5] for l in lines if l[0][0] == "-"), sorted([
            "./var/jb/usr/bin/claude", "./var/jb/usr/bin/ipadcu", f"{lib}claude", f"{lib}libccshim.dylib", f"{lib}ipaclip",
            f"{lib}bin/security", f"{lib}bin/rec", f"{lib}bin/sox", f"{lib}bin/ipadcc-keeper", f"./{SERVICE}"]))

    def test_control(self):
        self.assertEqual(self.dpkg_deb("-f", self.deb, "Package", "Version", "Conflicts", "Replaces").splitlines(),
                         ["Package: dev.kemik.claude-code", "Version: 9.9.9-3", "Conflicts: dev.kemik.ipadcc-cu", "Replaces: dev.kemik.ipadcc-cu"])
        self.dpkg_deb("-e", self.deb, f"{self.d}/ctrl")
        for name in package.SCRIPTS:
            self.assertTrue(os.access(f"{self.d}/ctrl/{name}", os.X_OK), name)
            self.assertEqual(read(f"{self.d}/ctrl/{name}"), read(f"{ROOT}/deb/{name}"))

    def test_changed_package_is_noticed(self):
        self.dpkg_deb("-R", self.deb, f"{self.d}/tree")
        for path in ("DEBIAN/prerm", "var/jb/usr/libexec/claude-code/bin/rec"):
            before = read(f"{self.d}/tree/{path}")
            write(f"{self.d}/tree/{path}", before + "#")
            pack(f"{self.d}/tree", f"{self.d}/changed.deb")
            with self.assertRaisesRegex(ValueError, path):
                package.check_deb(f"{self.d}/changed.deb", package.contents(self.d))
            write(f"{self.d}/tree/{path}", before)


def run_directory(d):
    """What a build leaves behind for package.py, with stand-ins."""
    for name, text in (("claude", CLAUDE), ("libccshim.dylib", "shim"), ("ipaclip", ""), ("security", ""), ("cu/rec", "rec"), ("cu/ipadcc-keeper", ""), ("cu/ipadcu", IPADCU)):
        write(f"{d}/{name}", text)


class Ipad:
    """One fake root. Every path of the iPad in the scripts becomes a path in here."""

    def __init__(self, d):
        self.d, self.root = d, f"{d}/ipad"
        self.home = f"{self.root}/var/jb/var/mobile"
        self.state = f"{self.root}/var/mobile/Library/ipadcc-cu"
        self.bin, self.lib = f"{self.root}/var/jb/usr/bin", f"{self.root}/var/jb/usr/libexec/claude-code"
        for p in ("info", "updates"):
            os.makedirs(f"{self.root}/var/lib/dpkg/{p}")
        status = ""
        for name in ("firmware", "ripgrep", "git", "bash", "tmux"):   # what the package depends on
            status += f"Package: {name}\nStatus: install ok installed\nMaintainer: x\nArchitecture: all\nVersion: 99\nDescription: x\n\n"
            write(f"{self.root}/var/lib/dpkg/info/{name}.list", "")
        write(f"{self.root}/var/lib/dpkg/status", status)
        write(f"{self.root}/var/lib/dpkg/available", "")
        write(f"{self.home}/.claude/.keychain/login", "made up")
        write(f"{self.bin}/killall", f'#!/bin/sh\necho "killall $*" >> {self.home}/calls\n')
        write(f"{self.bin}/launchctl", f'#!/bin/sh\necho "launchctl $*" >> {self.home}/calls\n')
        for path in LOGIN:
            write(f"{self.root}/{path}", f"the owner's {path}", 0o600)
        write(f"{self.bin}/sudo", '#!/bin/sh\nshift 2\nexec "$@"\n')   # sudo -u mobile COMMAND
        os.makedirs(f"{self.root}/var/jb/bin")
        os.symlink("/bin/sh", f"{self.root}/var/jb/bin/sh")

    def here(self, text):
        return IPAD_PATH.sub(f"{self.root}/var/", text)

    def deb(self, name, version, files, scripts=(), extra=""):
        d = tempfile.mkdtemp(dir=self.d)
        os.chmod(d, 0o755)
        write(f"{d}/DEBIAN/control", f"Package: {name}\nVersion: {version}\nArchitecture: all\nMaintainer: x\n{extra}Description: x\n", 0o644)
        for script in scripts:
            write(f"{d}/DEBIAN/{os.path.basename(script)}", self.here(read(script)))
        for path, text in files.items():
            write(f"{d}/{path}", self.here(text))
        pack(d, f"{d}.deb")
        return f"{d}.deb"

    def ours(self, revision="3"):
        """The package as package.py builds it, moved into this root."""
        r = tempfile.mkdtemp(dir=self.d)
        run_directory(r)
        package.build_deb(r, "9.9.9", revision, f"{r}/x.deb")
        subprocess.run(["dpkg-deb", "-R", f"{r}/x.deb", f"{r}/tree"], check=True)
        control = read(f"{r}/tree/DEBIAN/control").replace("iphoneos-arm64", "all")
        write(f"{r}/tree/DEBIAN/control", control, 0o644)
        for path in [f"DEBIAN/{s}" for s in package.SCRIPTS] + ["var/jb/usr/bin/claude"]:
            write(f"{r}/tree/{path}", self.here(read(f"{r}/tree/{path}")))
        pack(f"{r}/tree", f"{r}/moved.deb")
        return f"{r}/moved.deb"

    def old_claude(self):
        return self.deb("dev.kemik.claude-code", "9.9.9-2", {"var/jb/usr/bin/claude": read(f"{ROOT}/deb/claude.sh"),
                                                             "var/jb/usr/libexec/claude-code/claude": CLAUDE})

    def old_cu(self):
        files = {"ipadcu": OLD_IPADCU, "rec": "", "sox": "", "ipadcu-setup": read(f"{OLD_CU}/ipadcu-setup").replace('"$(id -u)"', "501")}
        return self.deb("dev.kemik.ipadcc-cu", "0.2.0", {f"var/jb/usr/bin/{n}": t for n, t in files.items()}, [f"{OLD_CU}/prerm"], "Conflicts: sox\n")

    def dpkg(self, *args):
        r = subprocess.run(["dpkg", f"--root={self.root}", "--force-not-root", "--force-script-chrootless", "--force-bad-path",
                            f"--log={self.d}/dpkg.log", *args], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           env={k: v for k, v in os.environ.items() if k not in ("CLAUDECODE", "CLAUDE_CONFIG_DIR")} | {"HOME": "/nonexistent"})
        if r.returncode:
            raise AssertionError(r.stdout + r.stderr)
        return r.stdout + r.stderr

    def install(self, *debs):
        return self.dpkg("-i", *debs)

    def command(self, *args):
        """A command the owner types as mobile."""
        subprocess.run(args, check=True, stdout=subprocess.DEVNULL, env={"HOME": self.home, "PATH": f"{self.bin}:{os.environ['PATH']}"})

    def installed(self):
        out = subprocess.run(["dpkg-query", f"--admindir={self.root}/var/lib/dpkg", "-W", "-f", "${Package} ${db:Status-Status}\\n"],
                             check=True, capture_output=True, text=True).stdout
        return sorted(l for l in out.splitlines() if "kemik" in l or "sox" in l)

    def doc(self, name):
        return json.loads(read(f"{self.home}/{name}")) if os.path.exists(f"{self.home}/{name}") else None

    def screen_control(self):
        server = (self.doc(".claude.json") or {}).get("mcpServers", {}).get("ipad")
        return server and server["command"] == f"{self.bin}/ipadcu"

    def voice(self):
        return ((self.doc(".claude/settings.json") or {}).get("voice"), self.doc(".claude/keybindings.json"))


SERVICE = "var/jb/Library/LaunchDaemons/dev.kemik.ipadcc.keeper.plist"
# What a login over SSH needs. The gold border must not be able to lock anybody out.
LOGIN = ("var/jb/etc/ssh/sshd_config", "var/jb/etc/ssh/ssh_host_ed25519_key", "var/jb/usr/sbin/sshd", "var/jb/etc/zshenv", "var/jb/etc/profile",
         "var/jb/Library/LaunchDaemons/com.openssh.sshd.plist",
         *(f"var/jb/var/{user}/{name}" for user in ("root", "mobile") for name in (".ssh/authorized_keys", ".zshenv", ".zprofile", ".profile")))
ON = ({"enabled": True, "mode": "hold"}, {"meta+k": "voice"})
NEW = "dev.kemik.claude-code installed"
SETTINGS = {"model": "m", "permissions": {"allow": ["Bash(ls)"]}}
CONFIG = {"theme": "dark", "mcpServers": {"mine": {"command": "/x"}}}


class OnFakeRoot(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ipad = Ipad(tmp.name)
        write(f"{self.ipad.home}/.claude/settings.json", json.dumps(SETTINGS))
        write(f"{self.ipad.home}/.claude.json", json.dumps(CONFIG, indent=2))

    def untouched(self):
        """What is the owner's own is as before: settings, other MCP servers, login."""
        settings, config = self.ipad.doc(".claude/settings.json"), self.ipad.doc(".claude.json")
        settings.pop("voice", None)
        config["mcpServers"].pop("ipad", None)
        self.assertEqual((settings, config), (SETTINGS, CONFIG))
        self.assertEqual(read(f"{self.ipad.home}/.claude/.keychain/login"), "made up")

    def two_packages(self):
        self.ipad.install(self.ipad.old_claude(), self.ipad.old_cu())
        self.ipad.command("ipadcu-setup", "on")
        self.assertTrue(self.ipad.screen_control())
        self.assertEqual(self.ipad.voice(), ON)

    def copies(self):
        return glob.glob(f"{self.ipad.home}/.claude/backups/.claude.json.backup.*")

    def copied(self, seconds):
        """Claude Code's newest copy of its config is this old and shows screen control on."""
        for old in self.copies():
            os.unlink(old)
        write(f"{self.ipad.home}/.claude/backups/.claude.json.backup.{int(time.time() * 1000) - seconds * 1000}", read(f"{self.ipad.home}/.claude.json"))

    def one_package(self):
        self.assertEqual(self.ipad.installed(), [NEW])
        for name in ("rec", "sox", "ipadcu-setup"):
            self.assertFalse(os.path.exists(f"{self.ipad.bin}/{name}"), name)
        self.assertTrue(os.path.exists(f"{self.ipad.lib}/bin/rec"))
        self.assertFalse(os.path.exists(f"{self.ipad.lib}/screen-control-was-on"))
        self.assertEqual(self.ipad.voice(), ON)
        self.untouched()


class Login(OnFakeRoot):
    """A login over SSH works as before, whatever happens to the border."""

    def files(self):
        def one(path):
            s = os.stat(path)
            return read(path), s.st_mode, s.st_ino, s.st_mtime_ns
        return {path: one(f"{self.ipad.root}/{path}") for path in LOGIN}

    def test_nothing_of_it_is_touched(self):
        before = self.files()
        for revision in ("3", "4"):
            self.ipad.install(self.ipad.ours(revision))
            self.assertEqual(self.files(), before)
        self.ipad.dpkg("-r", "dev.kemik.claude-code")
        self.assertEqual(self.files(), before)

    def test_package_knows_nothing_of_it(self):
        for path in (*(f"deb/{s}" for s in package.SCRIPTS), "deb/dev.kemik.ipadcc.keeper.plist"):
            self.assertNotRegex(read(f"{ROOT}/{path}"), r"ssh|passwd|zshenv|zprofile|\.profile", path)
        with tempfile.TemporaryDirectory() as d:
            for path in package.contents(d):
                self.assertNotRegex(path, r"ssh|/etc/|authorized", path)

    def test_watcher_that_cannot_start(self):
        """The package installs, upgrades and goes all the same."""
        before = self.files()
        write(f"{self.ipad.bin}/launchctl", "#!/bin/sh\nexit 5\n")
        self.assertIn("could not be started", self.ipad.install(self.ipad.ours()))
        os.unlink(f"{self.ipad.bin}/launchctl")
        self.assertIn("could not be started", self.ipad.install(self.ipad.ours("4")))
        self.assertEqual(self.ipad.installed(), [NEW])
        self.ipad.dpkg("-r", "dev.kemik.claude-code")
        self.assertEqual(self.ipad.installed(), [])
        self.assertEqual(self.files(), before)

    def test_watcher_is_started_and_ended(self):
        self.ipad.install(self.ipad.ours())
        job = read(f"{self.ipad.root}/{SERVICE}")
        for part in ("<string>dev.kemik.ipadcc.keeper</string>", "<key>HOME</key><string>/var/jb/var/mobile</string>", "<string>mobile</string>"):
            self.assertIn(part, job)
        self.assertIn("/" + "var/jb/usr/libexec/claude-code/bin/ipadcc-keeper</string>", job)
        job = f"{self.ipad.root}/{SERVICE}"
        self.assertTrue(os.path.exists(job))
        self.assertIn(f"launchctl bootstrap system {job}\n", read(f"{self.ipad.home}/calls"))
        write(f"{self.ipad.home}/calls", "")
        self.ipad.dpkg("-r", "dev.kemik.claude-code")
        self.assertIn("launchctl bootout system/dev.kemik.ipadcc.keeper\n", read(f"{self.ipad.home}/calls"))
        self.assertFalse(os.path.exists(job))


class Install(OnFakeRoot):
    def test_first_install(self):
        said = self.ipad.install(self.ipad.ours())
        self.one_package()
        self.assertFalse(self.ipad.screen_control())
        self.assertIn("screen control off (turn it on: ipadcu on)", said)

    def test_first_install_without_any_settings(self):
        for name in (".claude/settings.json", ".claude.json"):
            os.unlink(f"{self.ipad.home}/{name}")
        self.ipad.install(self.ipad.ours())
        self.assertEqual(self.ipad.voice(), ON)
        self.assertFalse(self.ipad.screen_control())

    def test_settings_that_cannot_be_edited(self):
        write(f"{self.ipad.home}/.claude/settings.json", "// mine\n{}")
        self.assertIn("could not be set up", self.ipad.install(self.ipad.ours()))
        self.assertEqual(self.ipad.installed(), [NEW])
        self.assertEqual(read(f"{self.ipad.home}/.claude/settings.json"), "// mine\n{}")


class Upgrade(OnFakeRoot):
    def test_from_claude_code_alone(self):
        self.ipad.install(self.ipad.old_claude())
        self.ipad.install(self.ipad.ours())
        self.one_package()
        self.assertFalse(self.ipad.screen_control())

    def test_from_the_two_packages(self):
        self.two_packages()
        self.copied(3600)
        self.ipad.install(self.ipad.ours())
        self.assertEqual(len(self.copies()), 2)
        self.assertTrue(self.ipad.screen_control())
        self.one_package()

    def test_from_the_two_packages_with_a_copy_seconds_old(self):
        """Claude Code makes no second copy within a minute, so the newest one is from before the removal."""
        self.two_packages()
        self.copied(9)
        self.ipad.install(self.ipad.ours())
        self.assertEqual(len(self.copies()), 1)
        self.assertTrue(self.ipad.screen_control())

    def test_from_the_two_packages_turned_off(self):
        """Off stays off, although an old copy still shows it on."""
        self.two_packages()
        self.copied(3600)
        doc = self.ipad.doc(".claude.json")
        del doc["mcpServers"]["ipad"]
        write(f"{self.ipad.home}/.claude.json", json.dumps(doc, indent=2))
        self.ipad.install(self.ipad.ours())
        self.assertFalse(self.ipad.screen_control())
        self.one_package()

    def test_next_upgrade_keeps_the_choices(self):
        self.ipad.install(self.ipad.ours())
        self.ipad.command("ipadcu", "on")
        settings = SETTINGS | {"voice": {"enabled": False, "mode": "tap"}}
        write(f"{self.ipad.home}/.claude/settings.json", json.dumps(settings))
        self.ipad.install(self.ipad.ours("4"))
        self.assertTrue(self.ipad.screen_control())
        self.assertEqual(self.ipad.doc(".claude/settings.json"), settings)
        self.ipad.command("ipadcu", "off")
        self.ipad.install(self.ipad.ours("5"))
        self.assertFalse(self.ipad.screen_control())


class Afterwards(OnFakeRoot):
    def test_remove(self):
        voice = {"enabled": False, "mode": "tap"}   # was there before us
        write(f"{self.ipad.home}/.claude/settings.json", json.dumps(SETTINGS | {"voice": voice}))
        self.ipad.install(self.ipad.ours())
        self.ipad.command("ipadcu", "on")
        for name in ("actions.log", "button.plist", "control.lock", "server.conf", "server.text", "server.state", "server.lock", "server.log"):
            write(f"{self.ipad.state}/{name}", "")
        self.assertIn("/logout", self.ipad.dpkg("-r", "dev.kemik.claude-code"))
        self.assertEqual(self.ipad.installed(), [])
        self.assertEqual(self.ipad.voice(), (voice, None))
        self.assertFalse(self.ipad.screen_control())
        self.untouched()
        for path in (self.ipad.state, self.ipad.lib, f"{self.ipad.bin}/ipadcu", f"{self.ipad.home}/.claude/ipadcc-setup.json"):
            self.assertFalse(os.path.exists(path), path)
        self.assertIn("killall -TERM ipadcu\n", read(f"{self.ipad.home}/calls"))

    def test_back_to_the_two_old_packages(self):
        """Screen control on before, on after the upgrade, and the old packages work again as they did."""
        self.two_packages()
        self.copied(3600)
        self.ipad.install(self.ipad.ours("4"))
        self.assertTrue(self.ipad.screen_control())
        for name in ("button.state", "button.env", "button.lock", "server.lock", "server.log"):
            write(f"{self.ipad.state}/{name}", "")
        self.ipad.dpkg("-r", "dev.kemik.claude-code")
        self.assertEqual(self.ipad.installed(), [])
        for path in (self.ipad.state, f"{self.ipad.root}/{SERVICE}", f"{self.ipad.lib}/bin"):
            self.assertFalse(os.path.exists(path), path)
        self.two_packages()
        self.assertEqual(self.ipad.installed(), [NEW, "dev.kemik.ipadcc-cu installed"])
        self.untouched()

    def test_claude_starts_without_the_rest(self):
        """The button's program is missing, broken or hangs: claude starts as fast as ever."""
        self.ipad.install(self.ipad.ours())
        for broken in (None, "#!/bin/sh\nexit 1\n", "#!/bin/sh\nexec sleep 20\n", "not a program"):
            os.path.exists(f"{self.ipad.bin}/ipadcu") and os.unlink(f"{self.ipad.bin}/ipadcu")
            if broken:
                write(f"{self.ipad.bin}/ipadcu", broken)
            master, slave = pty.openpty()
            began = time.monotonic()
            p = subprocess.Popen(["sh", f"{self.ipad.bin}/claude"], stdin=slave, stdout=slave, stderr=slave, env={"HOME": self.ipad.home, "PATH": os.environ["PATH"]})
            os.close(slave)
            self.assertEqual(os.read(master, 1000).decode().split(), ["session", str(p.pid)])
            self.assertEqual(p.wait(10), 0)
            self.assertLess(time.monotonic() - began, 5, broken)
            os.close(master)

    def test_real_sox_beside_it(self):
        sox = self.ipad.deb("sox", "14", {"var/jb/usr/bin/sox": "real", "var/jb/usr/bin/rec": "real"})
        self.ipad.install(self.ipad.ours())
        self.ipad.install(sox)
        self.assertEqual(self.ipad.installed(), [NEW, "sox installed"])
        self.assertEqual(read(f"{self.ipad.bin}/sox"), "real")

    def session(self, command, terminal):
        """Start claude, in a terminal or not; returns its pid and what it asked ipadcu for."""
        calls = f"{self.ipad.home}/calls"
        write(calls, "")
        env = {"HOME": self.ipad.home, "PATH": os.environ["PATH"]}
        if terminal:
            master, slave = pty.openpty()
            p = subprocess.Popen(["sh", command], stdin=slave, stdout=slave, stderr=slave, env=env)
            os.close(slave)
            said = os.read(master, 1000).decode()
        else:
            p = subprocess.Popen(["sh", command], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, env=env, text=True)
            said = p.communicate()[0]
        p.wait(10)
        self.assertEqual(said.split(), ["session", str(p.pid)])
        for _ in range(100 if terminal else 10):
            if read(calls):
                break
            time.sleep(0.05)
        if terminal:
            os.close(master)
        return p.pid, read(calls)

    def test_button_follows_the_session(self):
        self.ipad.install(self.ipad.ours())
        pid, calls = self.session(f"{self.ipad.bin}/claude", True)
        self.assertEqual(calls, f"join {pid}\n")
        self.assertEqual(self.session(f"{self.ipad.bin}/claude", False)[1], "")

    def test_unpacked_copy_shows_no_button(self):
        self.ipad.install(self.ipad.ours())
        copy = f"{self.ipad.d}/tree/var/jb/usr"
        write(f"{copy}/bin/claude", read(f"{self.ipad.bin}/claude"))
        write(f"{copy}/libexec/claude-code/claude", CLAUDE)
        self.assertEqual(self.session(f"{copy}/bin/claude", True)[1], "")


if __name__ == "__main__":
    unittest.main()
