"""The writer on a binary from the real linker, signed by the real ldid. Skipped without Theos.

Same geometry as the real input: a gap after __TEXT, one before __DATA, far code, __LINKEDIT last. Pools go
in all three places. An input the writer can't handle must be refused before anything is written.
"""
import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
import unittest

from tools.layout import check, writer
from tools.layout.image import LayoutError, Macho

TC = os.environ.get("IPADCC_THEOS_BIN", os.path.expanduser("~/theos/toolchain/linux/iphone/bin"))
SDK = os.environ.get("IPADCC_SDK", os.path.expanduser("~/theos/sdks/iPhoneOS16.5.sdk"))
SRC = r'''
#include <stdio.h>
#include <stdlib.h>
static const char *msgs[] = {"alpha", "beta", "gamma"};
int (*fp)(const char *) = puts;
void *tbl[] = {(void *)&msgs, (void *)printf, (void *)malloc};
__attribute__((section("__TEXT2,__text"), noinline)) int far_fn(int x) { return x * 3 + 1; }
int main(int argc, char **argv) {
    printf("fx %d %s\n", far_fn(argc), msgs[argc % 3]);
    fp("ok");
    return 0;
}
'''
POOLS = [("__IPA_N0", 0x100008000, 0x4000), ("__IPA_N1", 0x1000f8000, 0x8000),
         ("__IPA_L0", 0x10011c000, 0x4000), ("__IPA_H0", 0x100128000, 0x8000)]


def build(d):
    c = os.path.join(d, "fx.c")
    with open(c, "w") as f:
        f.write(SRC)
    out = os.path.join(d, "fx")
    subprocess.run([f"{TC}/clang", "-target", "arm64-apple-ios16.0", "-isysroot", SDK, "-O1", "-o", out, c,
                    "-Wl,-fixup_chains", "-Wl,-segprot,__TEXT2,rx,rx", "-Wl,-segaddr,__DATA_CONST,0x100100000",
                    "-Wl,-segaddr,__DATA,0x100120000", "-Wl,-segaddr,__TEXT2,0x100124000",
                    "-Wl,-segaddr,__LINKEDIT,0x100128000"], check=True, capture_output=True)
    return out


def sha(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


@unittest.skipUnless(os.path.exists(f"{TC}/clang") and os.path.isdir(SDK), "theos toolchain")
class Writer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix="l4w")
        cls.fx = build(cls.d)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d)

    def p(self, name):
        return os.path.join(self.d, name)

    def mutate(self, name, fn):
        dst = self.p(name)
        shutil.copyfile(self.fx, dst)
        with open(dst, "rb") as f:
            b = bytearray(f.read())
        fn(b)
        with open(dst, "wb") as f:
            f.write(b)
        return dst

    def cmd_off(self, b, cmd):
        off = 32
        for _ in range(struct.unpack_from("<I", b, 16)[0]):
            c, cs = struct.unpack_from("<II", b, off)
            if c == cmd:
                return off
            off += cs
        raise KeyError(cmd)

    def compare(self, out, **kw):
        with Macho(self.fx) as a, Macho(out) as b:
            return check.compare(a, b, POOLS, **kw)

    # ------------------------------------------------------------- positive
    def test_insert_check_sign_deterministic(self):
        o1, o2 = self.p("o1"), self.p("o2")
        writer.write(self.fx, o1, POOLS)
        writer.write(self.fx, o2, list(reversed(POOLS)))
        self.assertEqual(sha(o1), sha(o2))
        self.assertEqual(self.compare(o1), ([], None))
        ldid = f"{TC}/ldid"
        if os.path.exists(ldid):
            s = self.p("o1s")
            shutil.copyfile(o1, s)
            subprocess.run([ldid, "-S", s], check=True)
            problems, signature = self.compare(s, signed=True)
            self.assertEqual(problems, [])
            self.assertEqual(sum(signature), os.path.getsize(s))

    def test_no_pools_changes_nothing(self):
        o = self.p("o0")
        writer.write(self.fx, o, [])
        self.assertEqual(sha(o), sha(self.fx))

    # ------------------------------------------------------------- rejects
    def test_pool_rejects(self):
        bad = [
            [("__IPA_X", 0x100004000, 0x4000)],                  # overlaps __TEXT
            [("__IPA_X", 0x100008000, 0x2000)],                  # size not page multiple
            [("__IPA_X", 0x100009000, 0x4000)],                  # misaligned
            [("__TEXT2", 0x100008000, 0x4000)],                  # duplicate name
            [("__IPA_A", 0x100008000, 0x8000), ("__IPA_B", 0x10000c000, 0x4000)],  # overlap each other
            [("IPA", 0x100008000, 0x4000)],                      # bad name
            [("__IPA_X", 0x1000fc000, 0x8000)],                  # spills into __DATA_CONST
        ]
        for i, pools in enumerate(bad):
            with self.subTest(i=i), self.assertRaises(LayoutError):
                writer.write(self.fx, self.p(f"rej{i}"), pools)
            self.assertFalse(os.path.exists(self.p(f"rej{i}")))

    def test_header_slack_not_zero(self):
        def f(b):
            end = 32 + struct.unpack_from("<I", b, 20)[0]
            b[end + 8] = 0x41
        with self.assertRaises(LayoutError):
            writer.write(self.mutate("slack", f), self.p("o"), POOLS)

    def test_unknown_command(self):
        def f(b):
            struct.pack_into("<I", b, self.cmd_off(b, 0x2a), 0x77)  # LC_SOURCE_VERSION -> unknown
        with self.assertRaises(LayoutError):
            Macho(self.mutate("unk", f))

    def test_dyld_info_rejected(self):
        def f(b):
            struct.pack_into("<I", b, self.cmd_off(b, 0x2a), 0x80000022)
        with self.assertRaises(LayoutError):
            Macho(self.mutate("dinfo", f))

    def test_encrypted_rejected(self):
        def f(b):
            struct.pack_into("<I", b, self.cmd_off(b, 0x2c) + 16, 1)
        with self.assertRaises(LayoutError):
            Macho(self.mutate("enc", f))

    def test_trailing_bytes(self):
        with self.assertRaises(LayoutError):
            Macho(self.mutate("trail", lambda b: b.extend(b"\0" * 16)))

    def test_unexplained_linkedit_bytes(self):
        def f(b):
            o = self.cmd_off(b, 0x80000034)
            ds = struct.unpack_from("<I", b, o + 12)[0]
            struct.pack_into("<I", b, o + 12, ds - 8)  # shrink fixups size: its tail becomes unexplained
        with self.assertRaises((LayoutError, ValueError)):
            writer.write(self.mutate("lebytes", f), self.p("o"), POOLS)

    def test_unsupported_pointer_format(self):
        def f(b):
            o = self.cmd_off(b, 0x80000034)
            do = struct.unpack_from("<I", b, o + 8)[0]
            so = struct.unpack_from("<I", b, do + 4)[0]
            n = struct.unpack_from("<I", b, do + so)[0]
            for i in range(n):
                si = struct.unpack_from("<I", b, do + so + 4 + 4 * i)[0]
                if si:
                    struct.pack_into("<H", b, do + so + si + 6, 9)  # DYLD_CHAINED_PTR_64_KERNEL_CACHE
                    break
        with self.assertRaises(ValueError):
            writer.write(self.mutate("pfmt", f), self.p("o"), POOLS)


if __name__ == "__main__":
    unittest.main()
