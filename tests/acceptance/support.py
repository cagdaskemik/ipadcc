"""A small stand-in package and the real sampler built for Linux, so the device pass can be rehearsed without an iPad."""
import hashlib, json, os, subprocess, time

from tools.delivery import accept

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
VERSION = "9.9.9"
CASES = {"selftest": ["selftest.add"], "trap": ["lse.a", "sha3.b"], "static": ["lse.a"]}

# Draws the input prompt, then waits for /exit, like Claude Code does. FAKE picks a way to misbehave.
CLAUDE = r'''#!/bin/sh
case "$1 $2" in
  "--version ") echo "9.9.9 (Claude Code)"; exit 0 ;;
  "--help ") echo "Usage: claude [options]"; exit 0 ;;
  "auth logout") rm -f "${CLAUDE_CONFIG_DIR:-$HOME}/logged-in"; exit 0 ;;
  "auth status") if [ -e "${CLAUDE_CONFIG_DIR:-$HOME}/logged-in" ]; then echo '{ "loggedIn": true, "email": "private" }'; else echo '{ "loggedIn": false }'; exit 1; fi; exit 0 ;;
esac
stty raw -echo
[ "${FAKE:-}" = silent ] && sleep 100
[ "${FAKE:-}" = menu ] && { printf '\342\235\257 1. Yes, I trust this folder'; sleep 100; }
printf '\342\235\257\302\240'
want='/exit'
got=$(dd bs=1 count=7 2>/dev/null | tr -d '\033')
[ "$got" = "$want" ]
'''
# The switch and the MCP server without a screen. FAKE=always-on is a build whose screen control ignores the switch.
IPADCU = r'''#!/bin/sh
c=$HOME/.claude
case $1 in
  on) : > "$HOME/ipad-on" ;;
  off) rm "$HOME/ipad-on" ;;
  setup) cp "$c/settings.json" "$c/was"
    echo '{"model": "m", "voice": {"enabled": true, "mode": "hold"}, "voiceEnabled": true}' > "$c/settings.json"
    echo '{"bindings": [{"context": "Chat", "bindings": {"meta+k": "voice:pushToTalk"}}]}' > "$c/keybindings.json" ;;
  unsetup) mv "$c/was" "$c/settings.json"; [ "${FAKE:-}" = leftover ] || rm "$c/keybindings.json" ;;
  mcp) cat > /dev/null
    for i in 1 2 3 4 5 6 7 8 9; do printf '{"inputSchema":{}}'; done; echo
    if [ -e "$HOME/ipad-on" ] || [ "${FAKE:-}" = always-on ]; then echo '{"text":"private app","isError":false}'; else echo '{"text":"Screen control is off.","isError":true}'; fi ;;
esac
'''
REC = '#!/bin/sh\n[ "${FAKE:-}" = norec ] && exit 1\necho "rec: SoX v14"\n'
HARNESS = '#!/bin/sh\nmode=$2\nwhile read -r id; do printf \'{"v":1,"id":"%s","path":"%s","pass":true,"diff":[]}\\n\' "$id" "$mode"; done < "$1"\n'


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def sampler(out):
    d = os.path.join(ROOT, "tests/acceptance/darwin")
    subprocess.run([os.environ.get("CC", "cc"), "-D_GNU_SOURCE", "-O1", "-w", "-I", d, "-o", out,
                    os.path.join(ROOT, "tools/delivery/sampler.c"), os.path.join(d, "proc.c"), "-lutil"], check=True)


def package(d):
    """Build DIR/tree, DIR/bin and DIR/claude.deb with its manifest; returns the deb path."""
    tree, bin_ = os.path.join(d, "tree"), os.path.join(d, "bin")
    write(os.path.join(tree, "var/jb/usr/bin/claude"), CLAUDE, 0o755)
    write(os.path.join(tree, "var/jb/usr/libexec/claude-code/libccshim.dylib"), "shim")
    write(os.path.join(tree, "var/jb/usr/bin/ipadcu"), IPADCU, 0o755)
    for name in ("rec", "sox"):
        write(os.path.join(tree, "var/jb/usr/libexec/claude-code/bin", name), REC, 0o755)
    helper = os.path.join(tree, "var/jb/usr/libexec/claude-code/bin/security")
    subprocess.run([os.environ.get("CC", "cc"), "-D_GNU_SOURCE", "-o", helper, os.path.join(ROOT, "deb/security.c"),
                    os.path.join(ROOT, "tests/security/fake_keychain.c")], check=True)
    deb = os.path.join(d, "claude.deb")
    root = os.path.join(d, "root")
    subprocess.run(["cp", "-r", tree, root], check=True)
    write(os.path.join(root, "DEBIAN/control"), "Package: x\nVersion: 1\nArchitecture: all\nMaintainer: x\nDescription: x\n")
    subprocess.run(["dpkg-deb", "--root-owner-group", "-Znone", "-b", root, deb], check=True, stdout=subprocess.DEVNULL)
    write(os.path.join(bin_, "semantic"), HARNESS, 0o755)
    write(os.path.join(bin_, "semantic-trap"), HARNESS, 0o755)
    write(os.path.join(bin_, "selftest.jsonl"), "selftest.add\n")
    write(os.path.join(bin_, "vectors.jsonl"), "lse.a\n")
    sampler(os.path.join(bin_, "ipadcc-sample"))
    manifest(deb)
    return deb


def manifest(deb, **change):
    with open(deb, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    doc = {"v": 1, "version": VERSION, "deb_sha256": digest,
           "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 3600)), **change}
    write(deb + ".manifest.json", json.dumps(doc))


def cases(path, table=CASES):
    write(path, "".join(f"{mode} {c}\n" for mode in table for c in table[mode]))


def evidence(deb, d):
    """Hand-written evidence of a pass that went well."""
    now = int(time.time()) - 60
    out = {s: "" for s in accept.STEPS}
    out["files"] = "".join(f"{h}  {p}\n" for p, h in accept.deb_files(deb).items())
    out["version"] = f"{VERSION} (Claude Code)\n"
    out["help"] = "Usage: claude\n"
    out["keychain"], out["nologin"], out["login"] = "roundtrip moved\n", "loggedIn=false\n", "loggedIn=true\n"
    out["recorder"] = "rec: SoX v14\n" * 2
    out["voice"] = ('{"model":"m","voice":{"enabled":true,"mode":"hold"},"voiceEnabled":true}\n'
                    '{"bindings":[{"context":"Chat","bindings":{"meta+k":"voice:pushToTalk"}}]}\n'
                    '{"model":"m","voice":{"enabled":false,"mode":"tap"}}\n')
    out["control"] = "tools=9 refused\ntools=9 works\ntools=9 refused\n"
    for mode, ids in CASES.items():
        path = "static" if mode == "static" else "trap"
        out["semantic-" + mode] = "".join(json.dumps({"v": 1, "id": i, "path": path, "pass": True, "diff": []}) + "\n" for i in ids)
    for step, text in out.items():
        write(os.path.join(d, step + ".out"), text)
    for step in ("version", "help", "tui"):
        rows = [{"type": "start", "device": accept.DEVICE, "os": accept.IOS, "pty": int(step == "tui")}]
        if step == "tui":
            rows += [{"type": "phase", "name": n} for n in ("first_output", "prompt", "resize", "keys")]
        rows.append({"type": "end", "reason": "exit", "exit": 0, "signal": 0, "elapsed_ms": 900})
        write(os.path.join(d, step + ".sample"), "".join(json.dumps(r) + "\n" for r in rows))
    write(os.path.join(d, "steps.txt"), "".join(f"{s} {now + i} {now + i + 1} 0\n" for i, s in enumerate(accept.STEPS)))
    write(os.path.join(d, "session.json"), json.dumps({"deb_sha256": accept.sha256(deb), "begun": now - 5, "ended": now + 30}))
