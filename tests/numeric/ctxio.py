"""Context marshalling and executors for the numeric tests.

HostRunner  - persistent tests/numeric/hostrun process (C handler, native).
UcRunner    - Unicorn/QEMU reference: executes the real instruction on a
              'max' CPU, or a word sequence (emitted stub) on an ARMv8.0
              cortex-a57 model so any non-baseline instruction faults.
llvm_mc     - assemble/disassemble with the Theos LLVM 11 toolchain.
"""
import json
import os
import random
import struct
import subprocess
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
THEOS_BIN = os.environ.get("IPADCC_THEOS_BIN", os.path.expanduser("~/theos/toolchain/linux/iphone/bin"))
LLVM_MC = os.path.join(THEOS_BIN, "llvm-mc")
ALL_FEATURES = "+v8.5a,+fullfp16,+sha3,+sm4,+dotprod,+crc,+jsconv,+fptoint,+crypto,+rcpc,+lse"
M64 = (1 << 64) - 1


def new_state(seed=None):
    """Deterministic canary state, every register seeded."""
    rnd = random.Random(seed)
    return {
        "x": [0xC0DE000000000000 | (i << 40) | rnd.getrandbits(32) for i in range(31)],
        "sp": 0x7FF0_0000_1000,
        "pc": 0x1_0000_4000,
        "q": [rnd.getrandbits(128) for _ in range(32)],
        "nzcv": 0,
        "fpcr": 0,
        "fpsr": 0,
    }


def copy_state(s):
    return {"x": list(s["x"]), "sp": s["sp"], "pc": s["pc"], "q": list(s["q"]),
            "nzcv": s["nzcv"], "fpcr": s["fpcr"], "fpsr": s["fpsr"]}


def diff_state(a, b):
    out = []
    for i in range(31):
        if a["x"][i] != b["x"][i]:
            out.append("x%d %#x != %#x" % (i, a["x"][i], b["x"][i]))
    for i in range(32):
        if a["q"][i] != b["q"][i]:
            out.append("q%d %#034x != %#034x" % (i, a["q"][i], b["q"][i]))
    for k in ("sp", "pc", "nzcv", "fpcr", "fpsr"):
        if a[k] != b[k]:
            out.append("%s %#x != %#x" % (k, a[k], b[k]))
    return out


# ------------------------------------------------------------------ host --
class HostRunner:
    def __init__(self):
        # Own copy each time: a shared one may be half written by another test, or left over from older code.
        self.dir = tempfile.TemporaryDirectory(prefix="ipadcc-numeric.")
        exe = os.path.join(self.dir.name, "hostrun")
        subprocess.check_call([os.path.join(ROOT, "tests/numeric/build_host.sh"), exe], stdout=subprocess.DEVNULL)
        lay = json.loads(subprocess.check_output([exe, "--layout"]))
        assert lay == {"size": 792, "x": 0, "sp": 248, "pc": 256, "q": 264,
                       "nzcv": 776, "fpcr": 780, "fpsr": 784}, lay
        self.size = lay["size"]
        self.p = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def pack(self, s):
        b = struct.pack("<31QQQ", *s["x"], s["sp"], s["pc"])
        b += b"".join(v.to_bytes(16, "little") for v in s["q"])
        b += struct.pack("<III", s["nzcv"], s["fpcr"], s["fpsr"])
        return b + b"\0" * (self.size - len(b))

    def unpack(self, b):
        v = struct.unpack_from("<31QQQ", b, 0)
        q = [int.from_bytes(b[264 + 16 * i:280 + 16 * i], "little") for i in range(32)]
        nzcv, fpcr, fpsr = struct.unpack_from("<III", b, 776)
        return {"x": list(v[:31]), "sp": v[31], "pc": v[32], "q": q, "nzcv": nzcv, "fpcr": fpcr, "fpsr": fpsr}

    def run(self, word, s):
        self.p.stdin.write(struct.pack("<I", word) + self.pack(s))
        self.p.stdin.flush()
        rc = struct.unpack("<i", self.p.stdout.read(4))[0]
        return rc, self.unpack(self.p.stdout.read(self.size))

    def run_many(self, items):
        """items: list of (word, state). Pipelined in chunks."""
        out = []
        for i in range(0, len(items), 64):  # replies must fit the pipe buffer
            chunk = items[i:i + 64]
            self.p.stdin.write(b"".join(struct.pack("<I", w) + self.pack(s) for w, s in chunk))
            self.p.stdin.flush()
            for _ in chunk:
                rc = struct.unpack("<i", self.p.stdout.read(4))[0]
                out.append((rc, self.unpack(self.p.stdout.read(self.size))))
        return out

    def close(self):
        self.p.stdin.close()
        self.p.wait()


# --------------------------------------------------------------- unicorn --
try:
    import unicorn
    from unicorn import arm64_const as A
    HAVE_UC = True
except ImportError:  # pragma: no cover
    HAVE_UC = False


class UcRunner:
    CODE = 0x10000
    STACK_TOP = 0x800000
    STACK_SIZE = 0x100000

    def __init__(self, cpu="max"):
        if not HAVE_UC:
            raise RuntimeError("unicorn not installed (pip install -r requirements.txt)")
        model = {"max": A.UC_CPU_ARM64_MAX, "a57": A.UC_CPU_ARM64_A57, "a53": A.UC_CPU_ARM64_A53}[cpu]
        self.mu = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM, cpu=model)
        self.mu.mem_map(self.CODE, 0x100000)
        self.mu.mem_map(self.STACK_TOP - self.STACK_SIZE, self.STACK_SIZE)
        self.mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, 3 << 20)
        self.xregs = [getattr(A, "UC_ARM64_REG_X%d" % i) for i in range(29)] + [A.UC_ARM64_REG_X29, A.UC_ARM64_REG_X30]
        self.qregs = [getattr(A, "UC_ARM64_REG_Q%d" % i) for i in range(32)]

    def load(self, s, sp=None):
        mu = self.mu
        for i, r in enumerate(self.xregs):
            mu.reg_write(r, s["x"][i])
        for i, r in enumerate(self.qregs):
            mu.reg_write(r, s["q"][i])
        mu.reg_write(A.UC_ARM64_REG_SP, sp if sp is not None else s["sp"])
        mu.reg_write(A.UC_ARM64_REG_NZCV, s["nzcv"])
        mu.reg_write(A.UC_ARM64_REG_FPCR, s["fpcr"])
        mu.reg_write(A.UC_ARM64_REG_FPSR, s["fpsr"])

    def save(self, s):
        mu = self.mu
        r = copy_state(s)
        r["x"] = [mu.reg_read(x) & M64 for x in self.xregs]
        r["q"] = [mu.reg_read(x) for x in self.qregs]
        r["nzcv"] = mu.reg_read(A.UC_ARM64_REG_NZCV) & 0xF0000000
        r["fpcr"] = mu.reg_read(A.UC_ARM64_REG_FPCR)
        r["fpsr"] = mu.reg_read(A.UC_ARM64_REG_FPSR)
        return r

    def run_words(self, words, s, entry_index=0, stop_index=None, sp=None, count=100000):
        """Execute words placed at CODE; start at entry_index, stop at stop_index
        (default: one past the last word). Returns (state, sp_after)."""
        mu = self.mu
        blob = b"".join(struct.pack("<I", w) for w in words)
        if blob != getattr(self, "_last_blob", None):
            mu.mem_write(self.CODE, blob)
            mu.ctl_remove_cache(self.CODE, self.CODE + len(blob))  # drop stale translated blocks
            self._last_blob = blob
        self.load(s, sp)
        stop = self.CODE + 4 * (len(words) if stop_index is None else stop_index)
        mu.emu_start(self.CODE + 4 * entry_index, stop, count=count)
        if mu.reg_read(A.UC_ARM64_REG_PC) != stop:
            raise RuntimeError("did not reach stop: pc=%#x" % mu.reg_read(A.UC_ARM64_REG_PC))
        return self.save(s), mu.reg_read(A.UC_ARM64_REG_SP)

    def run_insn(self, word, s):
        st, _ = self.run_words([word], s)
        return st

    def mem_read(self, addr, n):
        return bytes(self.mu.mem_read(addr, n))

    def mem_write(self, addr, b):
        self.mu.mem_write(addr, b)


# -------------------------------------------------------------- llvm-mc --
def llvm_mc_asm(lines, mattr=ALL_FEATURES, mcpu=None):
    """Assemble lines -> list of words (one per line, in order)."""
    args = [LLVM_MC, "-triple", "arm64-apple-ios", "-show-encoding"]
    args += ["-mcpu=" + mcpu] if mcpu else ["-mattr=" + mattr]
    p = subprocess.run(args, input="\n".join(lines) + "\n", capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(p.stderr)
    words = []
    for ln in p.stdout.splitlines():
        if "encoding: [" in ln:
            bs = ln.split("encoding: [")[1].split("]")[0].split(",")
            words.append(int.from_bytes(bytes(int(b, 16) for b in bs), "little"))
    if len(words) != len([l for l in lines if l.strip() and not l.strip().startswith((";", "//"))]):
        raise RuntimeError("encoding count mismatch")
    return words


def llvm_mc_dis(words, mattr=ALL_FEATURES, mcpu=None):
    """Disassemble words -> list of 'mnemonic operands' strings or None (invalid)."""
    args = [LLVM_MC, "-triple", "arm64-apple-ios", "--disassemble"]
    args += ["-mcpu=" + mcpu] if mcpu else ["-mattr=" + mattr]
    src = "\n".join(" ".join("0x%02x" % b for b in struct.pack("<I", w)) for w in words) + "\n"
    p = subprocess.run(args, input=src, capture_output=True, text=True)
    bad = set()
    for ln in p.stderr.splitlines():
        # "<stdin>:LINE:COL: warning: invalid instruction encoding"
        if "invalid instruction encoding" in ln:
            try:
                bad.add(int(ln.split(":")[1]) - 1)
            except (IndexError, ValueError):
                pass
    good = [ln.strip() for ln in p.stdout.splitlines() if ln.startswith("\t") and not ln.strip().startswith(".")]
    out, gi = [], 0
    for i in range(len(words)):
        if i in bad:
            out.append(None)
        else:
            out.append(" ".join(good[gi].split()) if gi < len(good) else None)
            gi += 1
    if gi != len(good):
        raise RuntimeError("disassembly alignment mismatch")
    return out
