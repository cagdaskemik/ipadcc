"""Audit a built libccshim.dylib: nothing in it may trap on ARMv8.0 or be unsafe in a signal handler.

  python3 -m tools.memory.audit /abs/libccshim.dylib [--json out.json]

Checks
  1. every word in executable sections classifies as ARMv8.0 (no LSE, RCpc,
     PAC, FJCVTZS, FP16, CRC, DOT, SHA3/512 or FRINTTS words);
  2. the four ccshim exports and the handler entry points are exported;
  3. the call graph reachable from the SIGILL handler (_ipa_sigill) only calls
     the allowed async-signal-safe imports, which the constructor pre-warms;
  4. no exclusive pair (LDXR/LDAXR ... STXR/STLXR) contains a call, a stack
     access or another memory store.
Exit status 1 on any violation.
"""
import json
import os
import re
import subprocess
import sys

from tools.memory.classify import classify

THEOS_BIN = os.environ.get("IPADCC_THEOS_BIN", os.path.expanduser("~/theos/toolchain/linux/iphone/bin"))
OBJDUMP = os.environ.get("IPADCC_OBJDUMP", os.path.join(THEOS_BIN, "llvm-objdump"))
NM = os.environ.get("IPADCC_NM", os.path.join(THEOS_BIN, "llvm-nm"))

REQUIRED_EXPORTS = {"___clear_cache", "_pthread_jit_write_protect_np", "_pthread_jit_write_protect_supported_np",
                    "_posix_spawn_file_actions_addfchdir", "_ipa_memory"}
# ipa_numeric must be defined: exported = shim/numeric linked, hidden = the weak fallback.
# Imports the handler may reach. All are thin syscall/commpage wrappers without
# userspace locks; the constructor calls each once before installing.
HANDLER_IMPORTS = {"_mach_absolute_time", "_pthread_sigmask", "_sigaction", "_getpid", "_kill",
                   "_memcpy", "_memset", "_bzero", "___stack_chk_fail"}
HANDLER_ROOT = "_ipa_sigill"

LINE = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} ){3}[0-9a-f]{2})\s+(\S+)\s*(.*)$")
LABEL = re.compile(r"^(_[A-Za-z0-9_$.]+):$")


def disassemble(path):
    out = subprocess.run([OBJDUMP, "--macho", "-d", path],
                         capture_output=True, text=True, check=True).stdout
    funcs = {}
    order = []
    cur = None
    for line in out.splitlines():
        m = LABEL.match(line)
        if m:
            cur = m.group(1)
            funcs.setdefault(cur, [])
            order.append(cur)
            continue
        m = LINE.match(line)
        if m and cur:
            addr = int(m.group(1), 16)
            b = bytes(int(x, 16) for x in m.group(2).split())
            word = int.from_bytes(b, "little")
            funcs[cur].append((addr, word, m.group(3), m.group(4)))
    return funcs


def target_of(mn, ops, addr2func):
    stub = re.search(r"symbol stub for: (\S+)", ops)
    if stub:
        return stub.group(1), True
    m = re.match(r"(_[A-Za-z0-9_$.]+)", ops)
    if m:
        return m.group(1), False
    m = re.match(r"0x([0-9a-f]+)", ops)
    if m:
        a = int(m.group(1), 16)
        f = addr2func(a)
        return f, False
    return None, False


def audit(path):
    funcs = disassemble(path)
    ranges = sorted((ins[0][0], ins[-1][0] + 4, name) for name, ins in funcs.items() if ins)

    def addr2func(a):
        for lo, hi, name in ranges:
            if lo <= a < hi:
                return name
        return None

    problems = []
    # 1. opcode scan
    nwords = 0
    for name, ins in funcs.items():
        for addr, word, mn, ops in ins:
            nwords += 1
            fam = classify(word)
            if fam != "unknown":
                problems.append("unsupported opcode %s at 0x%x in %s: %08x %s %s" % (fam, addr, name, word, mn, ops))
    if nwords < 100:
        problems.append("disassembly parse failed (%d words)" % nwords)
    # 2. exports
    exports = set(subprocess.run([NM, "-gU", path], capture_output=True, text=True, check=True)
                  .stdout.split()[2::3])
    for e in sorted(REQUIRED_EXPORTS - exports):
        problems.append("missing export %s" % e)
    if "_ipa_numeric" in exports:
        numeric = "linked"
    elif "_ipa_numeric" in funcs:
        numeric = "fallback"
    else:
        numeric = "missing"
        problems.append("ipa_numeric not defined")
    # 3. call graph from the handler
    edges = {}
    indirect = {}
    for name, ins in funcs.items():
        for addr, word, mn, ops in ins:
            if mn in ("bl", "b") or mn.startswith("b."):
                t, is_stub = target_of(mn, ops, addr2func)
                if t and t != name and (mn == "bl" or is_stub or t in funcs):
                    if mn.startswith("b.") and not is_stub and t == name:
                        continue
                    edges.setdefault(name, set()).add(t)
            elif mn in ("blr", "br"):
                indirect.setdefault(name, []).append((addr, mn, ops))
    reach, stack = set(), [HANDLER_ROOT]
    while stack:
        f = stack.pop()
        if f in reach:
            continue
        reach.add(f)
        for t in edges.get(f, ()):
            if t in funcs:
                stack.append(t)
            else:
                reach.add(t)
    if HANDLER_ROOT not in funcs:
        problems.append("handler %s not found" % HANDLER_ROOT)
    handler_imports = sorted(t for t in reach if t not in funcs)
    for t in handler_imports:
        if t not in HANDLER_IMPORTS:
            problems.append("handler reaches import %s" % t)
    handler_indirect = {f: indirect[f] for f in sorted(reach) if f in indirect}
    # 4. exclusive pairs: nothing but register ALU ops and conditional exits
    excl = 0
    for name, ins in funcs.items():
        open_at = None
        for addr, word, mn, ops in ins:
            if mn in ("ldxr", "ldaxr", "ldxrb", "ldaxrb", "ldxrh", "ldaxrh"):
                if open_at is not None:
                    problems.append("nested exclusive load at 0x%x in %s" % (addr, name))
                open_at = addr
                continue
            if open_at is None:
                continue
            if mn in ("stxr", "stlxr", "stxrb", "stlxrb", "stxrh", "stlxrh"):
                excl += 1
                open_at = None
            elif mn == "clrex":
                open_at = None
            elif mn in ("bl", "blr", "br", "ret", "svc") or mn.startswith(("ld", "st", "prfm")):
                problems.append("exclusive pair at 0x%x in %s contains %s %s" % (open_at, name, mn, ops))
                open_at = None
    return {
        "dylib": path,
        "words": nwords,
        "functions": len(funcs),
        "exports": sorted(exports),
        "handler_reach": sorted(t for t in reach if t in funcs),
        "handler_imports": handler_imports,
        "handler_indirect": {k: [("0x%x" % a, m, o) for a, m, o in v] for k, v in handler_indirect.items()},
        "exclusive_pairs": excl,
        "numeric": numeric,
        "problems": problems,
        "pass": not problems,
    }


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    rep = audit(os.path.abspath(argv[1]))
    if "--json" in argv:
        out = argv[argv.index("--json") + 1]
        tmp = out + ".tmp"
        with open(tmp, "w") as f:
            json.dump(rep, f, indent=1, sort_keys=True)
        os.replace(tmp, out)
    for p in rep["problems"]:
        print("PROBLEM", p)
    print("%s: %d words, %d functions, %d exclusive pairs, numeric %s, handler reaches %d functions, imports %s, "
          "indirect %s" % (
        "PASS" if rep["pass"] else "FAIL", rep["words"], rep["functions"], rep["exclusive_pairs"], rep["numeric"],
        len(rep["handler_reach"]), ",".join(rep["handler_imports"]),
        {k: len(v) for k, v in rep["handler_indirect"].items()}))
    return 0 if rep["pass"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
