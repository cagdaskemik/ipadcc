"""Host tests for tools/memory/layout.py and tools/memory/report.py.
Run: python3 -m tests.memory.test_report"""
import json
import os
import subprocess
import sys
import tempfile

from tools.memory import layout as L
from tools.memory import report as R

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FAILS = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print("FAIL", msg)


def build(td, name):
    exe = os.path.join(td, name)
    subprocess.check_call(["gcc", "-std=c11", "-O1", "-I", os.path.join(ROOT, "shim/runtime"), "-o", exe,
                           os.path.join(ROOT, "tests/memory/%s.c" % name)])
    return exe


def test_layout(td):
    dump = json.loads(subprocess.check_output([build(td, "layout_dump")]))
    for k, off in L.OFF.items():
        check(dump.get("ipa_stats." + k, [None])[0] == off, "offset %s %s vs %s" % (k, off, dump.get("ipa_stats." + k)))
    check(dump["sizeof.ipa_stats"][1] == L.TOTAL_SIZE, "total size")
    check(dump["sizeof.ipa_stats_hist"][1] == L.HIST_SIZE, "hist size")
    check(dump["ipa_stats_hist.counts"][0] == L.HIST_HEAD.size, "hist counts offset")


def test_report(td):
    path = os.path.join(td, "stats.bin")
    subprocess.check_call([build(td, "stats_synth"), path])
    st = R.Stats(R.load(path))
    rows = R.rows(st)
    by = {(r["source"], r["family"]): r for r in rows}
    check(len(rows) == 4, "4 nonzero cells, got %d" % len(rows))
    pac = by[("text", "pac")]
    check(pac["count"] == 3 and pac["unique"] == 1 and pac["top"][0] == {"offset": "0x4818", "word": "0xdac143fe",
          "count": 3}, "pac row %r" % pac)
    check(pac["elapsed_ms"] == 1500, "elapsed %r" % pac["elapsed_ms"])
    lse = by[("text", "lse")]
    check(lse["unique"] == 2 and lse["lost"] == 1 and [t["offset"] for t in lse["top"]] == ["0x48dc", "0x4900"],
          "lse row %r" % lse)
    jit = by[("jit", "unknown")]
    check(jit["first_unknown"] == {"mapping": "m17g3", "offset": "0x40", "word": "0x00000000"}, "first unknown %r" % jit)
    for r in rows:
        check(set(r) == {"v", "elapsed_ms", "source", "family", "count", "unique", "top", "lost", "first_unknown"},
              "row fields %r" % sorted(r))
    check(len(R.rows(st, include_zero=True)) == L.NSRC * L.NFAM, "all cells")
    s = R.summary(st)
    check(s["status"] == "exited" and s["complete"] and s["mode"] == "probe" and s["pid"] == 4242, "summary header")
    check(s["rejects"]["handled"] == 10 and s["site_table"]["lost"] == 1, "summary counters")
    check(any(m["id"] == "m17g3" and m["source"] == "jit" for m in s["maps"]), "summary maps")
    h = R.history(st)
    check(len(h) == 2 and h[1]["count"] == 4 and h[1]["phys_footprint"] == 2000000, "history %r" % h)
    ev = R.events(st)
    check(len(ev) == 1 and ev[0]["kind"] == "handler_installed", "events")
    sm = R.samples(st)
    check(sm[0]["first"] == [{"offset": "0x8", "word": "0x1e7e0001"}] and sm[0]["mapping"] == "m17g3", "samples %r" % sm)
    out = subprocess.run([sys.executable, "-m", "tools.memory.report", path], cwd=ROOT, capture_output=True,
                         text=True, check=True).stdout.splitlines()
    check(len(out) == 4 and all(json.loads(x)["v"] == 1 for x in out), "cli jsonl")
    bad = os.path.join(td, "bad.bin")
    with open(bad, "wb") as f:
        f.write(b"\0" * L.TOTAL_SIZE)
    p = subprocess.run([sys.executable, "-m", "tools.memory.report", bad], cwd=ROOT, capture_output=True, text=True)
    check(p.returncode == 1 and "bad magic" in p.stderr, "bad magic rejected")


def main():
    with tempfile.TemporaryDirectory() as td:
        test_layout(td)
        test_report(td)
    print("%s: report/layout tests, %d failures" % ("FAIL" if FAILS else "PASS", len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
