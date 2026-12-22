import random
import struct
import unittest

from tools import a64
from tools.layout.check import branch
from tools.layout.islands import Allocator, PlacementError

P = 0x4000
NOP, RET = a64.NOP, a64.RET


def stub(n=4, helper=None):
    words = [NOP] * n
    fx = [[n - 1, "B", "resume"]]
    h = {}
    if helper:
        name, hw = helper
        h[name] = hw
        fx.insert(0, [0, "BL", name])
    return {"action": "stub", "words": words, "fixups": fx, "helpers": h, "rule": "t"}


HW = [NOP, NOP, RET]
HN = "t.helper"


class A64(unittest.TestCase):
    def test_limits(self):
        self.assertEqual(branch(a64.branch("B", 0x1000, 0x1000 + a64.B_MAX), 0x1000), ("B", 0x1000 + a64.B_MAX))
        self.assertEqual(branch(a64.branch("BL", 0x8001000, 0x1000), 0x8001000), ("BL", 0x1000))
        with self.assertRaises(a64.ReachError):
            a64.branch("B", 0x1000, 0x1000 + a64.B_MAX + 4)
        with self.assertRaises(a64.ReachError):
            a64.branch("B", 0x8001004, 0x1000)
        with self.assertRaises(a64.ReachError):
            a64.branch("B", 0x1002, 0x2000)


class Boundary(unittest.TestCase):
    def test_exact_forward_limit(self):
        lo = 0x10000000
        site = lo - a64.B_MAX  # site->stub at exactly +B_MAX; 2-word stub keeps tail edge at -B_MAX
        al = Allocator([(lo, lo + P)])
        al.reserve(site, stub(2))
        out = al.finish()
        self.assertEqual(out[site]["stub"], lo)
        w = struct.unpack("<I", dict(out[site]["writes"])[site])[0]
        self.assertEqual(branch(w, site), ("B", lo))

    def test_tail_edge_binds_for_longer_stub(self):
        lo = 0x10000000
        al = Allocator([(lo, lo + P)])
        al.reserve(lo - a64.B_MAX, stub(4))  # forward fits, tail B to site+4 is -0x8000004
        with self.assertRaises(PlacementError):
            al.finish()

    def test_one_word_past_forward_limit(self):
        lo = 0x10000000
        al = Allocator([(lo, lo + P)])
        al.reserve(lo - a64.B_MAX - 4, stub(2))
        with self.assertRaises(PlacementError) as e:
            al.finish()
        self.assertEqual(e.exception.uncovered[0]["reason"], "blind")

    def test_return_edge_checked_at_actual_pc(self):
        # pool below site: stub at hi-size; the forward edge fits but the tail B must also fit
        hi = 0x10000000
        size = 16
        site = hi - size + (-a64.B_MIN)  # forward edge exactly -0x8000000
        al = Allocator([(hi - P, hi)])
        al.reserve(site, stub(4))
        out = al.finish()
        tail = out[site]["stub"] + size - 4
        self.assertIn((tail, site + 4, "B"), out[site]["edges"])
        al = Allocator([(hi - P, hi)])
        al.reserve(site + 4, stub(4))
        with self.assertRaises(PlacementError):
            al.finish()

    def test_helper_bl_at_actual_pc_and_shared_once(self):
        al = Allocator([(0x10000000, 0x10000000 + P)])
        for s in (0x9000000, 0x9000010):
            al.reserve(s, stub(6, (HN, HW)))
        out = al.finish()
        hva = out[0x9000000]["helpers"][HN]
        self.assertEqual(out[0x9000010]["helpers"][HN], hva)
        owners = [va for va, pl in out.items() if any(a == hva for a, _ in pl["writes"])]
        self.assertEqual(owners, [0x9000000])
        st = out[0x9000010]["stub"]
        w0 = struct.unpack_from("<I", dict(out[0x9000010]["writes"])[st])[0]
        self.assertEqual(branch(w0, st), ("BL", hva))


class Corruption(unittest.TestCase):
    def test_misaligned_inputs(self):
        with self.assertRaises(ValueError):
            Allocator([(0x10001000, 0x10004000)])
        al = Allocator([(0x10000000, 0x10004000)])
        with self.assertRaises(ValueError):
            al.reserve(0x8000002, stub())

    def test_overlap_unsorted_duplicate(self):
        with self.assertRaises(ValueError):
            Allocator([(0x10000000, 0x10008000), (0x10004000, 0x1000c000)])
        al = Allocator([(0x10000000, 0x10004000)])
        al.reserve(0x8000000, stub())
        with self.assertRaises(ValueError):
            al.reserve(0x8000000, stub())
        with self.assertRaises(ValueError):
            al.reserve(0x10000000, stub())

    def test_bad_descriptions(self):
        al = Allocator([(0x10000000, 0x10004000)])
        bad = [
            {"action": "trap", "rule": "x"},
            {**stub(), "fixups": [[0, "B", "resume"]]},             # final word not B resume
            {**stub(), "fixups": [[3, "BL", "resume"]]},            # BL resume
            {**stub(), "fixups": [[3, "B", "resume"], [9, "B", "resume"]]},
            {**stub(), "fixups": [[3, "B", "resume"], [1, "BL", "nope"]]},
            stub(4, ("h", [NOP, NOP])),                             # helper without RET
            {**stub(), "words": [NOP, 1 << 32, NOP, NOP]},
        ]
        for i, d in enumerate(bad):
            with self.subTest(i=i), self.assertRaises(ValueError):
                al.reserve(0x8000000 + 4 * i, d)
        al.reserve(0x9000000, stub(4, ("h", HW)))
        with self.assertRaises(ValueError):
            al.reserve(0x9000010, stub(4, ("h", [NOP, RET])))       # same helper name, different bytes

    def test_capacity(self):
        al = Allocator([(0x10000000, 0x10004000)])
        for i in range(0x4000 // 64 + 1):
            al.reserve(0x9000000 + 4 * i, stub(16))
        with self.assertRaises(PlacementError) as e:
            al.finish()
        self.assertIn("capacity", e.exception.reason)


class Determinism(unittest.TestCase):
    def test_queue_order_independent(self):
        pools = [(0x10000000, 0x10100000), (0x20000000, 0x20100000)]
        sites = sorted(random.Random(7).sample(range(0x0c000000 // 4, 0x22000000 // 4), 400))
        sites = [s * 4 for s in sites if not any(lo <= s * 4 < hi for lo, hi in pools)]
        res = []
        for seed in (1, 2):
            al = Allocator(pools)
            order = sites[:]
            random.Random(seed).shuffle(order)
            for s in order:
                al.reserve(s, stub(5 + s % 3, (HN, HW)))
            res.append(al.finish())
        self.assertEqual(res[0], res[1])

    def test_slide_invariance(self):
        """Uniform slide of sites and pools shifts every placement by the slide and leaves words identical."""
        def run(slide):
            al = Allocator([(0x10000000 + slide, 0x10004000 + slide)])
            for s in (0x9000000, 0x9000100, 0x17000000):
                al.reserve(s + slide, stub(6, (HN, HW)))
            return al.finish()
        a, b = run(0), run(0x4000 * 37)
        for va in a:
            self.assertEqual(a[va]["stub"] + 0x4000 * 37, b[va + 0x4000 * 37]["stub"])
            self.assertEqual([w for _, w in a[va]["writes"]], [w for _, w in b[va + 0x4000 * 37]["writes"]])


if __name__ == "__main__":
    unittest.main()
