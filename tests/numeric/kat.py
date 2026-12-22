"""Known-answer tests: complete algorithms built only from the emulated
instructions, checked against published check values / hashlib.

    python3 -m tests.numeric.kat [--no-qemu]

  * CRC-32 / CRC-32C of "123456789" (check values 0xCBF43926 / 0xE3069283)
    through CRC32{B,H,W,X} / CRC32C{B,H,W,X} with ~0 pre/post conditioning.
  * SHA-512("abc"), SHA-512("") and a 3-block message through SHA512H/H2/
    SU0/SU1 using a two-rounds-per-pair schedule derived from the lane
    equations (state pairs [g,h],[e,f],[c,d],[a,b]).
  * SHA3-256 / SHA3-512 through Keccak-f[1600] built from EOR3/RAX1/XAR/BCAX.
  * UDOT/SDOT indexed lane-order check against an explicit byte formula.
Runs against the C handler (host) and, unless --no-qemu, QEMU 'max'.
"""
import argparse
import hashlib
import struct
import sys

from tests.numeric.ctxio import HAVE_UC, HostRunner, UcRunner, new_state

M64 = (1 << 64) - 1


class Exec:
    def __init__(self, backend):
        self.backend = backend
        self.st = new_state(99)

    def op(self, word, q=None, x=None):
        st = self.st
        for k, v in (q or {}).items():
            st["q"][k] = v
        for k, v in (x or {}).items():
            st["x"][k] = v
        if isinstance(self.backend, HostRunner):
            rc, out = self.backend.run(word, st)
            assert rc == 1, hex(word)
        else:
            out = self.backend.run_insn(word, st)
        self.st = out
        return out


# ----------------------------------------------------------------- CRC ----
def crc_kat(ex):
    msg = b"123456789"
    res = {}
    for c, name in ((0, "crc32"), (1, "crc32c")):
        for width in (1, 2, 4, 8):
            sz = {1: 0, 2: 1, 4: 2, 8: 3}[width]
            word = ((sz == 3) << 31) | 0x1AC04000 | (c << 12) | (sz << 10) | (2 << 16) | (1 << 5) | 1
            crc = 0xFFFFFFFF
            i = 0
            while i < len(msg):
                wd = width if i + width <= len(msg) else 1
                if wd != width:
                    w1 = 0x1AC04000 | (c << 12) | (2 << 16) | (1 << 5) | 1
                    out = ex.op(w1, x={1: crc | 0xDEAD00000000, 2: msg[i] | 0xFF00})
                else:
                    v = int.from_bytes(msg[i:i + wd], "little")
                    out = ex.op(word, x={1: crc | 0xDEAD00000000, 2: v | ((0xAB << (8 * wd)) if wd < 8 else 0)})
                crc = out["x"][1]
                assert crc >> 32 == 0, "W result must zero-extend"
                i += wd
            res[(name, width)] = crc ^ 0xFFFFFFFF
    exp = {"crc32": 0xCBF43926, "crc32c": 0xE3069283}
    return [("%s/w%d" % k, v == exp[k[0]], "%#010x" % v) for k, v in res.items()]


# -------------------------------------------------------------- SHA-512 ---
K512 = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538,
    0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242, 0x12835b0145706fbe,
    0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2, 0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235,
    0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5, 0x983e5152ee66dfab,
    0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725,
    0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df, 0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218,
    0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8, 0x19a4c116b8d2d0c8, 0x1e376c085141ab53,
    0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b, 0xca273eceea26619c,
    0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6,
    0x113f9804bef90dae, 0x1b710b35131c471b, 0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817]
H512 = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179]
W_H, W_H2, W_SU1 = 0xCE608000, 0xCE608400, 0xCE608800
W_SU0 = 0xCEC08000


def V(lo, hi):
    return (lo & M64) | ((hi & M64) << 64)


def sha512_block(ex, state, block):
    """One compression using only the SHA512 instructions for the round and
    schedule arithmetic (plain adds stand in for ADD.2D)."""
    W = list(struct.unpack(">16Q", block))
    # schedule: pairs W[t], W[t+1] for t = 16..78 step 2
    for t in range(16, 80, 2):
        # SU0: Vd=[W[t-16],W[t-15]], Vn=[W[t-14],*] -> [W[t-16]+s0(W[t-15]), W[t-15]+s0(W[t-14])]
        out = ex.op(W_SU0 | (1 << 5) | 0, q={0: V(W[t - 16], W[t - 15]), 1: V(W[t - 14], 0x5555)})
        su0 = out["q"][0]
        # SU1: Vd=su0, Vn=[W[t-2],W[t-1]], Vm=[W[t-7],W[t-6]]
        out = ex.op(W_SU1 | (2 << 16) | (1 << 5) | 0, q={0: su0, 1: V(W[t - 2], W[t - 1]), 2: V(W[t - 7], W[t - 6])})
        W += [out["q"][0] & M64, out["q"][0] >> 64]
    a, b, c, d, e, f, g, h = state
    for t in range(0, 80, 2):
        kw0, kw1 = (K512[t] + W[t]) & M64, (K512[t + 1] + W[t + 1]) & M64
        # SHA512H Vd=[g+kw1, h+kw0], Vn=[f,g], Vm=[d,e] -> [T1(t+1), T1(t)]
        out = ex.op(W_H | (2 << 16) | (1 << 5) | 0, q={0: V(g + kw1, h + kw0), 1: V(f, g), 2: V(d, e)})
        T = out["q"][0]
        t1_1, t1_0 = T & M64, T >> 64
        e1 = (d + t1_0) & M64
        e2 = (c + t1_1) & M64
        # SHA512H2 Vd=T, Vn=[c,*], Vm=[a,b] -> [a(t+2), a(t+1)]
        out = ex.op(W_H2 | (2 << 16) | (1 << 5) | 0, q={0: T, 1: V(c, 0xAAAA), 2: V(a, b)})
        a2, a1 = out["q"][0] & M64, out["q"][0] >> 64
        a, b, c, d, e, f, g, h = a2, a1, a, b, e2, e1, e, f
    return [(x + y) & M64 for x, y in zip(state, (a, b, c, d, e, f, g, h))]


def sha512_digest(ex, msg):
    ml = len(msg) * 8
    msg += b"\x80" + b"\0" * ((112 - (len(msg) + 1) % 128) % 128) + ml.to_bytes(16, "big")
    st = list(H512)
    for i in range(0, len(msg), 128):
        st = sha512_block(ex, st, msg[i:i + 128])
    return b"".join(x.to_bytes(8, "big") for x in st)


# --------------------------------------------------------------- Keccak ---
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
      0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
      0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
      0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]


def keccak_f(ex, A):
    """A[x][y] lanes; each lane in the low half of a Q register, junk high."""
    lo = lambda v: v & M64
    for rnd in range(24):
        C = []
        for x in range(5):
            t = ex.op(0xCE000000 | (2 << 16) | (3 << 10) | (1 << 5) | 0,
                      q={1: V(A[x][0], 0x11), 2: V(A[x][1], 0x22), 3: V(A[x][2], 0x33)})["q"][0]
            t = ex.op(0xCE000000 | (2 << 16) | (3 << 10) | (1 << 5) | 0,
                      q={1: t, 2: V(A[x][3], 0x44), 3: V(A[x][4], 0x55)})["q"][0]
            C.append(lo(t))
        D = [lo(ex.op(0xCE608C00 | (2 << 16) | (1 << 5) | 0, q={1: V(C[(x - 1) % 5], 7), 2: V(C[(x + 1) % 5], 9)})["q"][0])
             for x in range(5)]
        B = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                imm = (64 - ROT[x][y]) % 64
                B[y][(2 * x + 3 * y) % 5] = lo(ex.op(0xCE800000 | (2 << 16) | (imm << 10) | (1 << 5) | 0,
                                                    q={1: V(A[x][y], 3), 2: V(D[x], 5)})["q"][0])
        for x in range(5):
            for y in range(5):
                A[x][y] = lo(ex.op(0xCE200000 | (2 << 16) | (3 << 10) | (1 << 5) | 0,
                                   q={1: V(B[x][y], 1), 2: V(B[(x + 2) % 5][y], 2), 3: V(B[(x + 1) % 5][y], 3)})["q"][0])
        A[0][0] ^= RC[rnd]
    return A


def sha3(ex, msg, bits):
    rate = 200 - 2 * (bits // 8)
    msg = bytearray(msg) + b"\x06"
    msg += b"\0" * ((-len(msg)) % rate)
    msg[-1] |= 0x80
    A = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        blk = msg[off:off + rate]
        for i in range(rate // 8):
            x, y = i % 5, i // 5
            A[x][y] ^= int.from_bytes(blk[8 * i:8 * i + 8], "little")
        A = keccak_f(ex, A)
    out = b""
    for i in range(bits // 64):
        out += A[i % 5][i // 5].to_bytes(8, "little")
    return out


# -------------------------------------------------------------- DOT order --
def dot_order(ex):
    res = []
    vn = bytes(range(1, 17))
    vm = bytes((0x80 + 7 * i) & 0xFF for i in range(16))
    acc = [0x10000000, 0x20000000, 0xFFFFFFF0, 0x40000000]
    for u in (0, 1):
        for idx in range(4):
            for q in (0, 1):
                word = 0x0F80E000 | (q << 30) | (u << 29) | ((idx >> 1) << 11) | ((idx & 1) << 21) | (2 << 16) | (1 << 5)
                st = ex.op(word, q={0: sum(a << (32 * i) for i, a in enumerate(acc)) | 0,
                                    1: int.from_bytes(vn, "little"), 2: int.from_bytes(vm, "little")})
                sx = (lambda b: b) if u else (lambda b: b - 256 if b > 127 else b)
                exp = [(acc[e] + sum(sx(vn[4 * e + k]) * sx(vm[4 * idx + k]) for k in range(4))) & 0xFFFFFFFF
                       for e in range(4 if q else 2)]
                exp_v = sum(v << (32 * i) for i, v in enumerate(exp))
                res.append(("dot.u%d.idx%d.q%d" % (u, idx, q), st["q"][0] == exp_v, hex(st["q"][0])))
    return res


def run(ex, name):
    rows = crc_kat(ex) + dot_order(ex)
    for msg in (b"abc", b"", b"q" * 200):
        got = sha512_digest(ex, msg)
        rows.append(("sha512(%r...)" % msg[:8], got == hashlib.sha512(msg).digest(), got.hex()[:32]))
    for bits in (256, 512):
        got = sha3(ex, b"abc", bits)
        ref = hashlib.new("sha3_%d" % bits, b"abc").digest()
        rows.append(("sha3_%d(abc)" % bits, got == ref, got.hex()[:32]))
    bad = 0
    for r, ok, val in rows:
        bad += not ok
        print("%-8s %-22s %s %s" % (name, r, "ok" if ok else "FAIL", val))
    return bad


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-qemu", action="store_true")
    args = ap.parse_args(argv)
    bad = run(Exec(HostRunner()), "handler")
    if not args.no_qemu:
        if not HAVE_UC:
            print("FAIL: unicorn unavailable (or pass --no-qemu)")
            return 1
        bad += run(Exec(UcRunner("max")), "qemu")
    print("RESULT", "PASS" if bad == 0 else "FAIL (%d)" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
