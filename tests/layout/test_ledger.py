"""A site no pool can reach: emulated in a release, an error in a pilot."""
import unittest
from unittest import mock

from tools.a64 import NOP
from tools.layout import ledger
from tools.layout.islands import PlacementError

POOL = (0x10000000, 0x10100000)
NEAR, FAR = 0x10200000, 0x30000000


def place(vas, fallback):
    sites = [{"va": hex(v), "family": "lse"} for v in vas]
    decided = {hex(v): {"action": "stub", "words": [NOP, 0], "fixups": [[1, "B", "resume"]], "helpers": {},
                        "rule": "test"} for v in vas}
    placed, _, fallen = ledger._place([POOL], sites, decided, fallback)
    return placed, decided, fallen


class Fallback(unittest.TestCase):
    def test_out_of_reach_is_emulated(self):
        placed, decided, fallen = place([NEAR, FAR], True)
        self.assertEqual(list(placed), [NEAR])
        self.assertEqual(decided[hex(FAR)], {"action": "trap", "rule": "fallback:blind"})
        self.assertEqual(fallen, {"lse": 1})

    def test_out_of_reach_is_fatal_without_fallback(self):
        with self.assertRaises(PlacementError) as e:
            place([NEAR, FAR], False)
        self.assertEqual([u["va"] for u in e.exception.uncovered], [FAR])

    def test_no_space_is_fatal_even_with_fallback(self):
        with mock.patch(__name__ + ".POOL", (0x10000000, 0x10004000)), self.assertRaises(PlacementError):
            place(range(NEAR, NEAR + 4 * 2100, 4), True)


if __name__ == "__main__":
    unittest.main()
