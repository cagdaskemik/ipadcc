#!/usr/bin/env python3
"""Exact ISA oracle: which instruction words in the code sections can an Apple A9 (ARMv8.0+crypto) NOT decode?

Every word of each code section (section flags & 0x80000400) goes to `llvm-mc --disassemble -mcpu=apple-a9`
(LLVM 11 from theos). Words it rejects are re-decoded with all v8.6 features on to get the mnemonic. Words rejected
by both are 'UNDECODABLE' (double rejects, retained as rows).

Strict mode (always on): llvm-mc must exit 0, stderr may contain only the expected per-word diagnostics (any other
message, e.g. an unrecognized -mattr feature, fails), accepted-instruction count must equal words minus rejects, and
the second pass runs with -show-encoding so each decoded row is aligned to its exact word.

usage: isaoracle.py <macho> <out.tsv>   → TSV: addr segment section class mnemonic operands word ; summary on stdout
       python3 -m tools.isaoracle <macho> <out.tsv>
"""
import sys, struct, subprocess, re, collections, os
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from isaclass import cls  # noqa: E402

THEOS_BIN = os.environ.get("IPADCC_THEOS_BIN", os.path.expanduser("~/theos/toolchain/linux/iphone/bin"))
MC = os.environ.get("IPADCC_LLVM_MC", os.path.join(THEOS_BIN, "llvm-mc"))
FULL = ("+v8.6a,+lse,+rcpc,+rcpc-immo,+jsconv,+complxnum,+crc,+crypto,+aes,+sha2,+sha3,+sm4,+dotprod,+fullfp16,"
        "+fp16fml,+bf16,+i8mm,+fptoint,+rdm,+sb,+ssbs,+predres,+ccdp,+altnzcv,+specrestrict,+mte")
CHUNK = 1 << 20
WARN = re.compile(r"^<stdin>:(\d+):1: warning: invalid instruction encoding$")
ENC = re.compile(r";\s*encoding:\s*\[(0x[0-9a-f]{2}),(0x[0-9a-f]{2}),(0x[0-9a-f]{2}),(0x[0-9a-f]{2})\]\s*$")


class OracleError(RuntimeError):
    pass


def code_sections(path):
    with open(path, "rb") as f:
        b = f.read(1 << 20)
    magic, cpu, _, _, ncmds, sz = struct.unpack_from("<IiiIII", b, 0)
    if magic != 0xfeedfacf or cpu != 0x0100000c:
        raise OracleError(f"{path}: not thin arm64 Mach-O")
    out, off = [], 32
    for _ in range(ncmds):
        cmd, cs = struct.unpack_from("<II", b, off)
        if cmd == 0x19:
            seg = b[off + 8:off + 24].rstrip(b"\0").decode()
            ns = struct.unpack_from("<I", b, off + 64)[0]
            for s in range(ns):
                so = off + 72 + s * 80
                sn = b[so:so + 16].rstrip(b"\0").decode()
                addr, size, foff = struct.unpack_from("<QQI", b, so + 32)
                flags = struct.unpack_from("<I", b, so + 64)[0]
                if flags & 0x80000400:
                    if size % 4 or addr % 4:
                        raise OracleError(f"{seg},{sn}: code section not word-sized")
                    out.append((seg, sn, addr, size, foff))
        off += cs
    return out


def mc(words, extra):
    """Run llvm-mc on words; return (rejected indices, decoded lines). Raise OracleError on anything unexpected."""
    inp = "".join("0x%02x 0x%02x 0x%02x 0x%02x\n" % tuple(struct.pack("<I", w)) for w in words)
    p = subprocess.run([MC, "--disassemble", "-triple=arm64-apple-ios"] + extra, input=inp,
                       capture_output=True, text=True)
    if p.returncode != 0:
        raise OracleError(f"llvm-mc {extra} exit {p.returncode}: {p.stderr[:300]}")
    err = p.stderr.splitlines()
    inlines = inp.splitlines()
    if len(err) % 3:
        raise OracleError(f"llvm-mc {extra}: unexpected stderr: {err[:3]}")
    bad = []
    for k in range(0, len(err), 3):
        m = WARN.match(err[k])
        if not m or err[k + 2] != "^":
            raise OracleError(f"llvm-mc {extra}: unexpected stderr line: {err[k]!r}")
        ln = int(m.group(1))
        if not 1 <= ln <= len(words) or err[k + 1] != inlines[ln - 1]:
            raise OracleError(f"llvm-mc {extra}: diagnostic line {ln} out of range/mismatch")
        bad.append(ln - 1)
    if bad != sorted(set(bad)):
        raise OracleError(f"llvm-mc {extra}: duplicate/unordered diagnostics")
    lines = [l for l in p.stdout.splitlines() if l.startswith("\t") and not l.strip().startswith(".")]
    if len(lines) != len(words) - len(bad):
        raise OracleError(f"llvm-mc {extra}: {len(lines)} decoded lines for {len(words)} words, {len(bad)} rejects")
    return bad, lines


def job(args):
    path, foff, n, base = args
    with open(path, "rb") as f:
        f.seek(foff)
        data = f.read(4 * n)
    if len(data) != 4 * n:
        raise OracleError(f"short read at {foff:#x}")
    words = struct.unpack("<%dI" % n, data)
    bad, _ = mc(words, ["-mcpu=apple-a9"])
    if not bad:
        return []
    bw = [words[i] for i in bad]
    bad2, lines = mc(bw, ["-mattr=" + FULL, "-show-encoding"])
    bad2 = set(bad2)
    res, li = [], 0
    for k, i in enumerate(bad):
        if k in bad2:
            res.append((base + 4 * i, "UNDECODABLE", "-", "", bw[k]))
            continue
        l = lines[li]; li += 1
        m = ENC.search(l)
        if not m:
            raise OracleError(f"no encoding on line {l!r}")
        ew = int.from_bytes(bytes(int(x, 16) for x in m.groups()), "little")
        if ew != bw[k]:
            raise OracleError(f"row misalignment at {base + 4 * i:#x}: {ew:#010x} != {bw[k]:#010x}")
        text = l[:m.start()].strip()
        parts = text.split(None, 1)
        mnem = parts[0]
        ops = parts[1].split("//")[0].strip() if len(parts) > 1 else ""
        res.append((base + 4 * i, cls(mnem, ops) or "OTHER", mnem, ops, bw[k]))
    if li != len(lines):
        raise OracleError("unconsumed decoded lines")
    return res


def scan(path, outp, workers=None, log=print):
    """Write raw TSV to outp (temp + rename). Return Counter of (seg, class)."""
    jobs, meta = [], []
    secs = code_sections(path)
    for seg, sn, addr, size, foff in secs:
        nw = size // 4
        for c in range(0, nw, CHUNK):
            n = min(CHUNK, nw - c)
            jobs.append((path, foff + 4 * c, n, addr + 4 * c)); meta.append((seg, sn))
    log("code sections:", [(s, n, hex(a), hex(z)) for s, n, a, z, f in secs])
    cnt = collections.Counter(); mn = collections.Counter()
    tmp = outp + ".tmp"
    with ProcessPoolExecutor(workers or max(1, (os.cpu_count() or 2) - 1)) as ex, open(tmp, "w") as o:
        for (seg, sn), res in zip(meta, ex.map(job, jobs)):
            for a, c, m, ops, w in res:
                o.write(f"{a:#x}\t{seg}\t{sn}\t{c}\t{m}\t{ops}\t{w:#010x}\n"); cnt[(seg, c)] += 1; mn[(c, m)] += 1
    os.replace(tmp, outp)
    return cnt, mn


def scan_ranges(path, ranges, workers=None):
    """Strict oracle over arbitrary [(va, fileoff, size)] word ranges (e.g. sectionless RX bytes, new pools).
    Returns sorted list of (va, class, mnemonic, operands, word)."""
    jobs = []
    for va, foff, size in ranges:
        if va % 4 or foff % 4 or size % 4:
            raise OracleError(f"unaligned range {va:#x}")
        nw = size // 4
        for c in range(0, nw, CHUNK):
            jobs.append((path, foff + 4 * c, min(CHUNK, nw - c), va + 4 * c))
    out = []
    with ProcessPoolExecutor(workers or max(1, (os.cpu_count() or 2) - 1)) as ex:
        for res in ex.map(job, jobs):
            out += res
    return sorted(out)


def summary(cnt, mn):
    segs = sorted({s for s, _ in cnt}); classes = sorted({c for _, c in cnt})
    print("\nper segment x class:")
    print(f"{'class':24s}" + "".join(f"{s:>12s}" for s in segs) + f"{'TOTAL':>10s}")
    for c in classes:
        print(f"{c:24s}" + "".join(f"{cnt[(s, c)]:12d}" for s in segs) + f"{sum(cnt[(s, c)] for s in segs):10d}")
    print("\ntop mnemonics:")
    for (c, m), n in mn.most_common(70):
        print(f"  {c:22s} {m:14s} {n}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    try:
        summary(*scan(sys.argv[1], sys.argv[2], log=lambda *a: print(*a, flush=True)))
    except OracleError as e:
        sys.exit(f"isaoracle: FAIL: {e}")
