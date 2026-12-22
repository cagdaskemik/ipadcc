"""Decide whether device evidence proves that one deb works on the iPad. Nothing else in the repo decides this.

python3 -m tools.delivery.accept DEB EVIDENCE    check, and write DEB.accepted.json if everything holds
python3 -m tools.delivery.accept status DEB      is DEB.accepted.json there and still about these bytes?

EVIDENCE is the directory tools/devtest.sh fills: session.json from the build machine, the rest from
tools/delivery/ondevice.sh. Missing, empty, old, timed out or unknown evidence is a failure.
Exit: 0 accepted, 1 not accepted, 64 usage.
"""
import calendar, hashlib, json, os, sys, tarfile, subprocess, time

DEVICE, IOS = "iPad6,4", "16.7.16"
STEPS = ("files", "version", "help", "keychain", "recorder", "voice", "control", "nologin", "login", "tui",
         "semantic-selftest", "semantic-trap", "semantic-static", "crashes")
OPTIONAL = ("fresh-login",)
# The installed release still keeps the login in files. The pass leaves them there and so can't show that it is seen.
NOT_MOVED = "loggedIn=not-moved-yet\n"
VERSION_MS = 5000
CLOCK_SKEW = 120  # seconds the two clocks may disagree
CASES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../tests/semantic/cases.txt")


class Reject(Exception):
    pass


def need(ok, why):
    if not ok:
        raise Reject(why)


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError) as e:
        raise Reject(f"cannot read {os.path.basename(path)}: {type(e).__name__}") from e


def parse(text, what):
    try:
        doc = json.loads(text)
    except ValueError as e:
        raise Reject(f"{what} is not JSON") from e
    need(isinstance(doc, dict), f"{what} is not an object")
    return doc


def rows(path):
    lines = read(path).splitlines()
    need(lines, f"{os.path.basename(path)} is empty")
    return [parse(line, os.path.basename(path)) for line in lines]


def number(doc, key, what):
    v = doc.get(key)
    need(type(v) in (int, float), f"{what} has no {key}")
    return v


def deb_files(deb):
    """{path: sha256} of the regular files in the package, read from the package itself."""
    out = {}
    with subprocess.Popen(["dpkg-deb", "--fsys-tarfile", deb], stdout=subprocess.PIPE) as p:
        try:
            with tarfile.open(fileobj=p.stdout, mode="r|") as t:
                for m in t:
                    if m.isfile():
                        out[m.name] = hashlib.file_digest(t.extractfile(m), "sha256").hexdigest()
        except tarfile.TarError as e:
            raise Reject("the deb cannot be unpacked") from e
        p.stdout.read()
    need(p.returncode == 0 and out, "the deb cannot be unpacked")
    return out


def required_cases():
    want = {}
    for line in read(CASES).splitlines():
        mode, _, case = line.partition(" ")
        need(mode in ("selftest", "trap", "static") and case, f"bad line in cases.txt: {line!r}")
        need(case not in want.setdefault(mode, set()), f"cases.txt lists {line!r} twice")
        want[mode].add(case)
    need(len(want) == 3, "cases.txt does not cover all three modes")
    return want


def sample(d, step):
    """The start and end rows of one sampled launch that ran on the right device and exited by itself with 0."""
    rs = rows(os.path.join(d, step + ".sample"))
    first, last = rs[0], rs[-1]
    need(first.get("type") == "start" and last.get("type") == "end", "launch record is incomplete")
    got = (first.get("device"), first.get("os"))
    need(got == (DEVICE, IOS), f"ran on {got[0]} iOS {got[1]}, not {DEVICE} iOS {IOS}")
    need((last.get("reason"), last.get("exit"), last.get("signal")) == ("exit", 0, 0),
         f"ended by {last.get('reason')}, exit {last.get('exit')}, signal {last.get('signal')}")
    return rs


class Evidence:
    def __init__(self, d, deb, manifest):
        self.d, self.deb, self.manifest = d, deb, manifest

    def out(self, step):
        return read(os.path.join(self.d, step + ".out"))

    def files(self):
        got = {}
        for line in self.out("files").splitlines():
            digest, _, path = line.partition("  ")
            need(path not in got, f"{path} is listed twice")
            got[path] = digest
        want = deb_files(self.deb)
        diff = sorted(k for k in want.keys() | got.keys() if want.get(k) != got.get(k))
        need(not diff, f"files on the device differ from the deb: {', '.join(diff[:5])}")

    def version(self):
        need(self.out("version") == f"{self.manifest['version']} (Claude Code)\n", "wrong or missing version line")
        ms = number(sample(self.d, "version")[-1], "elapsed_ms", "launch record")
        need(ms <= VERSION_MS, f"took {ms} ms, limit {VERSION_MS}")

    def help(self):
        sample(self.d, "help")
        need("Usage: claude" in self.out("help"), "no usage text")

    def keychain(self):
        need(self.out("keychain") == "roundtrip moved\n",
             "the credential helper did not store, return and delete an item, or did not move an old file")

    def recorder(self):
        lines = self.out("recorder").splitlines()
        need(len(lines) == 2 and all(l.startswith("rec: SoX ") for l in lines), "Claude Code would not find the recorder for /voice")

    def voice(self):
        lines = self.out("voice").splitlines()
        need(len(lines) == 3, "the voice settings were not all written, or something was left behind")
        on, keys, after = (parse(l, "a settings file") for l in lines)
        want = {"model": "m", "voice": {"enabled": True, "mode": "hold"}, "voiceEnabled": True}
        need(on == want, "the voice settings are not on, or others changed")
        need(keys.get("bindings") == [{"context": "Chat", "bindings": {"meta+k": "voice:pushToTalk"}}], "the button's key is not set")
        need(after == {"model": "m", "voice": {"enabled": False, "mode": "tap"}}, "the settings did not go back to what they were")

    def control(self):
        need(self.out("control") == "tools=9 refused\ntools=9 works\ntools=9 refused\n",
             "screen control is not off at first, on after `ipadcu on` and off after `ipadcu off`")

    def nologin(self):
        need(self.out("nologin") == "loggedIn=false\n", "an empty HOME counts as logged in, so the login step proves nothing")

    def login(self):
        need(self.out("login") in ("loggedIn=true\n", NOT_MOVED), "this build does not see the login that is on the device")

    def tui(self):
        rs = sample(self.d, "tui")
        need(rs[0].get("pty") == 1, "did not run in a terminal")
        phases = [r.get("name") for r in rs if r.get("type") == "phase"]
        need(phases == ["first_output", "prompt", "resize", "keys"], f"terminal phases were {phases}")

    def semantic(self, mode):
        want = required_cases()[mode]
        rs = rows(os.path.join(self.d, f"semantic-{mode}.out"))
        path = "static" if mode == "static" else "trap"
        ids = [r.get("id") for r in rs]
        need(len(ids) == len(set(ids)), "a case is reported twice")
        need(set(ids) == want, f"{len(want - set(ids))} required cases missing, {len(set(ids) - want)} unknown")
        bad = [r["id"] for r in rs if r.get("pass") is not True or r.get("path") != path]
        need(not bad, f"{len(bad)} cases failed: {', '.join(bad[:5])}")

    def crashes(self):
        found = self.out("crashes").split()
        need(not found, f"new crash reports: {', '.join(os.path.basename(f) for f in found)}")

    def fresh_login(self):
        need(self.out("fresh-login") == "store=keychain\n", "the sign-in did not store a new login in the keychain only")

    def check(self, step):
        if step.startswith("semantic-"):
            self.semantic(step.removeprefix("semantic-"))
        else:
            getattr(self, step.replace("-", "_"))()


def built_at(manifest):
    try:
        return calendar.timegm(time.strptime(manifest["built_at"], "%Y-%m-%dT%H:%M:%SZ"))
    except (KeyError, TypeError, ValueError) as e:
        raise Reject("the manifest has no valid built_at") from e


def session_times(d, deb_sha, manifest):
    s = parse(read(os.path.join(d, "session.json")), "session.json")
    begun, ended = number(s, "begun", "session.json"), number(s, "ended", "session.json")
    need(s.get("deb_sha256") == deb_sha, "the evidence is about another deb")
    need(built_at(manifest) < begun <= ended <= time.time(), "the evidence is not newer than the build")
    return begun, ended


def step_times(d, begun, ended):
    """{step: status}; each step once, in order, inside the session."""
    out, last = {}, begun - CLOCK_SKEW
    for line in read(os.path.join(d, "steps.txt")).splitlines():
        f = line.split()
        need(len(f) == 4 and all(x.isascii() and x.isdigit() for x in f[1:]), f"bad line in steps.txt: {line!r}")
        name, b, e, status = f[0], *map(int, f[1:])
        need(name in STEPS + OPTIONAL and name not in out, f"unknown or repeated step {name}")
        need(last <= b <= e <= ended + CLOCK_SKEW, f"step {name} did not run in this session")
        out[name], last = status, e
    return out


def judge(deb, d):
    """[(step, problem or None)] for everything that has to hold."""
    result = []

    def attempt(name, fn):
        try:
            value = fn()
            result.append((name, None))
            return value
        except Reject as e:
            result.append((name, str(e)))

    def package():
        m = parse(read(deb + ".manifest.json"), "manifest")
        need(isinstance(m.get("version"), str), "the manifest has no version")
        digest = sha256(deb)
        need(m.get("deb_sha256") == digest, "the deb is not the one in its manifest")
        return m, digest

    pkg = attempt("package", package)
    if not pkg:
        return result
    manifest, digest = pkg
    times = attempt("session", lambda: session_times(d, digest, manifest))
    if not times:
        return result
    status = attempt("steps", lambda: step_times(d, *times))
    if status is None:
        return result
    ev = Evidence(d, deb, manifest)
    for step in STEPS + tuple(s for s in OPTIONAL if s in status):
        def one():
            need(step in status, "did not run")
            need(status[step] == 0, f"exit status {status[step]}")
            ev.check(step)
        attempt(step, one)
    return result


def accept(deb, d):
    result = judge(deb, d)
    for name, problem in result:
        print(f"{'FAIL' if problem else 'ok':4} {name}{': ' + problem if problem else ''}")
    if any(problem for _, problem in result):
        print("not accepted")
        return 1
    names = [name for name, _ in result]
    doc = {"v": 2, "deb": os.path.basename(deb), "deb_sha256": sha256(deb), "device": DEVICE, "ios": IOS,
           "checked": names, "fresh_login_tested": "fresh-login" in names,
           "login_seen": read(os.path.join(d, "login.out")) != NOT_MOVED,
           "t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    tmp = deb + ".accepted.json.tmp"
    with open(tmp, "w") as f:
        f.write(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    os.replace(tmp, deb + ".accepted.json")
    print(f"accepted {os.path.basename(deb)}")
    return 0


def accepted(deb):
    try:
        doc = parse(read(deb + ".accepted.json"), "acceptance record")
        return doc.get("v") == 2 and doc.get("deb_sha256") == sha256(deb)
    except (Reject, OSError):
        return False


def main(a):
    if len(a) == 2 and a[0] == "status":
        ok = accepted(a[1])
        print("accepted" if ok else "not accepted")
        return 0 if ok else 1
    if len(a) == 2 and os.path.isfile(a[0]):
        return accept(*a)
    print(__doc__, file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
