#!/usr/bin/env python3
"""Run the host tests, several at a time: tests/run.py [-j JOBS] [NAME...]. No iPad and no Claude Code needed.

This is what CI runs. Tests whose tools are missing are skipped, by name: some need Theos, some only llvm-mc, which
IPADCC_THEOS_BIN=/usr/lib/llvm-18/bin takes from Ubuntu's llvm-18 package.
Needs gcc and the modules in requirements.txt. Output of a failing test is printed in full.
"""
import argparse
import concurrent.futures
import glob
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
PY = [sys.executable, "-m"]
UNIT = [*PY, "unittest"]
BUILD = "tests.delivery.test_port.Build"

# name -> command. Long suites are split where their parts don't depend on each other.
PLAIN = {
    "layout": [*UNIT, "tests.layout.test_islands", "tests.layout.test_ledger"],
    "memory": ["tests/memory/run_host.sh"],
    "memory-emulated": [*PY, "tests.memory.xcheck_static", "--seeds", "2", "--sample", "1500"],
    "numeric-known-answers": [*PY, "tests.numeric.kat"],
    **{f"numeric-{family}": [*PY, "tests.numeric.run_diff", family] for family in ("fjcvtzs", "frint", "fp16", "int")},
    "numeric-link": [*PY, "tests.numeric.test_runtime_link", "--no-shim"],
    "semantic": ["tests/semantic/run_host.sh"],
    "runtime": ["tests/runtime/run_host.sh"],
    "server": ["tests/server/run_host.sh"],
    **{f"keeper-{part.lower()}": [*UNIT, f"tests.keeper.test_keeper.{part}"] for part in ("Sessions", "Killed", "Board", "Trouble", "Quiet")},
    "security": [*UNIT, "tests.security.test_security"],
    "acceptance": [*UNIT, "tests.acceptance.test_accept", "tests.acceptance.test_device_pass", "tests.acceptance.test_devtest"],
    "locks": ["tests/delivery/test_locks.sh"],
    "package-contents": [*UNIT, "tests.delivery.test_install.Contents"],
    **{f"package-{part.lower()}": [*UNIT, f"tests.delivery.test_install.{part}"] for part in ("Login", "Install", "Upgrade", "Afterwards")},
    "delivery": [*UNIT, "tests.delivery.test_doctor", "tests.delivery.test_fetch", "tests.delivery.test_gates",
                 "tests.delivery.test_port.Usage", "tests.delivery.test_port.Revision"],
}
LLVM = {
    "census": [*UNIT, "tools.census.test_census"],
    "numeric-decoder": [*PY, "tests.numeric.decode_sweep"],
    "numeric-stubs": [*PY, "tests.numeric.test_emit", "--quick"],
}
THEOS = {
    "layout-writer": [*UNIT, "tests.layout.test_stages", "tests.layout.test_writer"],
    "numeric-dlsym": [*PY, "tests.numeric.test_dlsym"],
    "numeric-ios": [*PY, "tests.numeric.audit_ios"],
    "numeric-link-shim": [*PY, "tests.numeric.test_runtime_link"],
    "port-release": [*UNIT, f"{BUILD}.test_release"],
    "port-probe": [*UNIT, f"{BUILD}.test_probe_publishes_nothing", f"{BUILD}.test_no_space"],
    "port-failures": [*UNIT, *(f"{BUILD}.test_{t}" for t in ("unreviewed_import", "broken_decoder", "failing_compiler", "terminated"))],
}
ALL = PLAIN | LLVM | THEOS


def forgotten():
    """Test files that nothing above runs, so that a new one can't be left out quietly."""
    text = ""
    for command in ALL.values():
        text += " " + " ".join(command)
        if command[0].endswith("run_host.sh"):
            with open(command[0]) as f:
                text += f.read()
    files = glob.glob("tests/*/test_*.py") + glob.glob("tests/*/test_*.sh") + glob.glob("tests/*/run_host.sh")
    return [f for f in sorted(files) if f not in text and f.removesuffix(".py").replace("/", ".") not in text]


def run(name, command):
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="ipadcc-test.") as t:
        env = os.environ | {"TMPDIR": t, "PYTHON": sys.executable, "PYTHONDONTWRITEBYTECODE": "1",
                            "IPADCC_UNICORN_PY": "/none",  # the part of tests/memory that "memory-emulated" runs
                            "PATH": f"{os.path.dirname(sys.executable)}:{os.environ['PATH']}"}
        r = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    skipped = re.search(r"\(skipped=(\d+)\)", r.stdout)
    note = f"  ({skipped[1]} skipped)" if skipped else ""
    print(f"{'FAIL' if r.returncode else 'ok  '} {name:<22} {time.monotonic() - start:4.0f} s{note}", flush=True)
    return name, r.returncode, r.stdout


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-j", type=int, default=os.cpu_count(), dest="jobs")
    ap.add_argument("names", nargs="*", metavar="NAME", help=", ".join(ALL))
    args = ap.parse_args()
    os.umask(0o022)  # dpkg-deb refuses the test packages under a stricter one
    os.chdir(ROOT)
    lacking = [m for m in ("yaml", "numpy", "unicorn") if not importlib.util.find_spec(m)]
    if lacking:
        sys.exit(f"missing python modules {lacking}: python3 -m pip install -r requirements.txt")
    if forgotten():
        sys.exit(f"add these to tests/run.py: {forgotten()}")
    unknown = set(args.names) - ALL.keys()
    if unknown:
        sys.exit(f"no such test: {sorted(unknown)}")
    from tests.delivery.fixture import HAVE_THEOS
    from tools.isaoracle import MC
    missing = ({} if shutil.which(MC) else dict.fromkeys(LLVM, "llvm-mc")) | ({} if HAVE_THEOS else dict.fromkeys(THEOS, "Theos"))
    chosen = {n: c for n, c in ALL.items() if not args.names or n in args.names}
    skipped = [n for n in chosen if n in missing]
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        results = list(pool.map(lambda n: run(n, chosen[n]), (n for n in chosen if n not in skipped)))
    failed = [r for r in results if r[1]]
    for name, code, output in failed:
        print(f"\n===== {name} (exit {code})\n{output}")
    for name in skipped:
        print(f"skip {name}: needs {missing[name]}")
    print(f"{len(results) - len(failed)} passed, {len(failed)} failed, {len(skipped)} skipped")
    return 1 if failed or not results else 0


if __name__ == "__main__":
    sys.exit(main())
