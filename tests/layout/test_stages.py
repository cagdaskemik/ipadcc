"""plan, apply and verify on the fixture; then one defect at a time, each of which must be refused."""
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from tests.layout import fixture as fx
from tools.layout import stages
from tools.layout.image import Macho


class Case(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.d)
        cls.good = fx.build(os.path.join(cls.d, "good"))

    def copy(self):
        R = os.path.join(self.d, self.id().rsplit(".", 1)[1])
        shutil.rmtree(R, ignore_errors=True)
        return shutil.copytree(self.good, R)

    def patch(self, path, fn):
        with open(path, "rb") as f:
            b = bytearray(f.read())
        fn(b)
        with open(path, "wb") as f:
            f.write(b)

    def refused(self, R, step=stages.verify):
        with self.assertRaises(ValueError if step is Macho else (stages.StageError, ValueError)) as e:
            step(R)
        return str(e.exception)


class RoundTrip(Case):
    def test_verify_passes_and_names_what_it_skips(self):
        res = stages.verify(self.good)
        self.assertTrue(res["ok"])
        with open(os.path.join(self.good, "claude"), "rb") as f:
            b = f.read()
        off, size = struct.unpack_from("<II", b, fx.command(b, 0x1d) + 8)
        self.assertEqual(res["facts"]["not_checked"], {"what": "code signature", "offset": hex(off), "size": hex(size)})

    def test_every_action_is_in_the_fixture(self):
        self.assertEqual({r["action"] for r in fx.rows(self.good)}, {"stub", "inline", "data"})
        self.assertTrue(any(b["role"] == "helper" for r in fx.rows(self.good) for b in r["blocks"]))

    def test_plan_is_deterministic(self):
        R = self.copy()
        before = fx.rows(R)
        stages.plan(R)
        self.assertEqual(fx.rows(R), before)

    def test_moved_import(self):
        R = self.copy()
        subprocess.run([sys.executable, "tools/chained.py", "retarget", os.path.join(R, "base"), "2", "_malloc"],
                       check=True, capture_output=True)
        self.assertEqual(stages.apply(R)["facts"]["imports_moved"], ["_malloc"])

    def test_pilot_patches_only_what_it_lists(self):
        R = os.path.join(self.d, "pilot")
        fx.run_dir(R, "pilot")
        with open(os.path.join(R, "sites.jsonl")) as f:
            first = json.loads(f.readline())
        with open(os.path.join(R, "pilot.json"), "w") as f:
            json.dump({"sha256": first["sha256"], "allow_va": [first["va"]]}, f)
        stages.plan(R)
        stages.apply(R)
        self.assertEqual([r["va"] for r in fx.rows(R) if r["action"] in ("stub", "inline")], [first["va"]])

    def test_pilot_needs_its_list(self):
        R = os.path.join(self.d, "nopilot")
        fx.run_dir(R, "pilot")
        with self.assertRaises(OSError):
            stages.plan(R)


class SignedFile(Case):
    """One changed byte in the signed file."""

    def flip(self, at, bit=1):
        R = self.copy()

        def fn(b):
            b[at(b) if callable(at) else at] ^= bit
        self.patch(os.path.join(R, "claude"), fn)
        return self.refused(R)

    def block(self, role):
        return next(int(b["out_off"], 16) for r in fx.rows(self.good) for b in r["blocks"] if b["role"] == role)

    def seg(self, name):
        with Macho(os.path.join(self.good, "claude")) as m:
            return m.seg(name)["fileoff"]

    def test_stub(self):
        self.flip(self.block("stub") + 5)

    def test_helper(self):
        self.flip(self.block("helper") + 5)

    def test_untouched_function(self):
        self.assertIn("__TEXT", self.flip(0x2000 + 4 * 1000))

    def test_bun_data(self):
        self.assertIn("__BUN", self.flip(self.seg("__BUN") + 0x1234))

    def test_unused_pool_space(self):
        with open(os.path.join(self.good, "layout.json")) as f:
            layout = json.load(f)
        use = next(u for u in layout["allocator_usage"] if u["bottom_used"] or u["top_used"])
        self.assertLess(use["bottom_used"] + use["top_used"], fx.P // 2)
        self.flip(self.seg(layout["pools"][0]["name"]) + fx.P // 2)

    def test_header_padding(self):
        self.flip(0x1ff0)

    def test_cpu_subtype(self):
        self.flip(8)

    def test_header_reserved(self):
        self.flip(28)

    def test_uuid(self):
        self.flip(lambda b: fx.command(b, 0x1b) + 10)

    def test_minimum_os(self):
        self.flip(lambda b: fx.command(b, 0x32) + 14)

    def test_section_alignment(self):
        self.assertIn("load command", self.flip(lambda b: fx.command(b, 0x19, "__BUN") + 72 + 52))

    def test_section_reserved(self):
        self.flip(lambda b: fx.command(b, 0x19, "__TEXT.1") + 72 + 68)

    def test_dysymtab(self):
        self.flip(lambda b: fx.command(b, 0xb) + 12)

    def test_symbol_count(self):
        self.flip(lambda b: fx.command(b, 2) + 12)

    def test_symbol_string(self):
        self.flip(lambda b: struct.unpack_from("<I", b, fx.command(b, 2) + 16)[0] + 2)

    def test_fixups_page_size(self):
        self.flip(lambda b: b.index(struct.pack("<IHH", 24, fx.P, 2)) + 5)

    def test_fixups_reserved_word(self):
        self.flip(lambda b: struct.unpack_from("<I", b, fx.command(b, 0x80000034) + 8)[0] + 28)

    def test_linkedit_vmsize(self):
        self.flip(lambda b: fx.command(b, 0x19, "__LINKEDIT") + 34)

    def test_bytes_after_the_signature(self):
        R = self.copy()
        self.patch(os.path.join(R, "claude"), lambda b: b.extend(b"\0" * 16))
        self.refused(R)


class Ledger(Case):
    """The ledger is wrong and the file agrees with it, so comparing the two finds nothing."""

    def stub(self, rs, helper=False):
        return next(r for r in rs if r["action"] == "stub" and helper == (len(r["refs"]) > 1))

    def rewrite(self, R, rs, block, word_index, word):
        """Change one word of a stub in the ledger and in the file."""
        data = bytearray.fromhex(block["bytes"])
        at = word_index % (len(data) // 4) * 4
        struct.pack_into("<I", data, at, word)
        block["bytes"] = data.hex()
        fx.write_rows(R, rs)
        self.patch(os.path.join(R, "claude"),
                   lambda b: struct.pack_into("<I", b, int(block["out_off"], 16) + at, word))

    def test_wrong_return_address(self):
        R = self.copy()
        rs = fx.rows(R)
        r = self.stub(rs)
        block = r["blocks"][0]
        last = struct.unpack("<I", bytes.fromhex(block["bytes"])[-4:])[0]
        self.rewrite(R, rs, block, -1, last + 1)
        old = r["edges"][-1]
        r["edges"][-1] = {**old, "to": hex(int(old["to"], 16) + 4)}      # the recorded edge agrees as well
        fx.write_rows(R, rs)
        self.assertIn("return", self.refused(R))

    def test_call_into_the_middle_of_a_helper(self):
        R = self.copy()
        rs = fx.rows(R)
        r = self.stub(rs, helper=True)
        block = next(b for b in r["blocks"] if b["role"] == "stub")
        edge = next(e for e in r["edges"] if e["op"] == "BL")
        k = (int(edge["from"], 16) - int(block["va"], 16)) // 4
        self.rewrite(R, rs, block, k, struct.unpack_from("<I", bytes.fromhex(block["bytes"]), 4 * k)[0] + 1)
        edge["to"] = hex(int(edge["to"], 16) + 4)
        fx.write_rows(R, rs)
        self.refused(R)

    def test_missing_row(self):
        R = self.copy()
        fx.write_rows(R, fx.rows(R)[1:])
        self.refused(R)

    def test_missing_row_with_matching_count(self):
        R = self.copy()
        rs = fx.rows(R)
        gone = next(r for r in rs if r["action"] == "data")
        rs.remove(gone)
        fx.write_rows(R, rs)
        with open(os.path.join(R, "layout.json")) as f:
            layout = json.load(f)
        layout["sites"] -= 1
        with open(os.path.join(R, "layout.json"), "w") as f:
            json.dump(layout, f)
        self.assertIn(gone["va"], self.refused(R))

    def test_data_site_patched(self):
        R = self.copy()
        rs = fx.rows(R)
        r = next(r for r in rs if r["action"] == "data")
        r.update(action="inline", new=f"{fx.NOP:#010x}")
        fx.write_rows(R, rs)
        self.patch(os.path.join(R, "claude"), lambda b: struct.pack_into("<I", b, int(r["out_off"], 16), fx.NOP))
        self.assertIn("not code", self.refused(R))


class Base(Case):
    """base must be pristine plus the build version, one dylib and imports moved to it."""

    def tamper(self, fn):
        R = self.copy()
        os.unlink(os.path.join(R, "claude"))
        self.patch(os.path.join(R, "base"), fn)
        why = self.refused(R, stages.apply)
        self.assertFalse(os.path.exists(os.path.join(R, "claude")))
        self.assertFalse(os.path.exists(os.path.join(R, "claude.apply")))
        return why

    def flip(self, at):
        def fn(b):
            b[at(b) if callable(at) else at] ^= 1
        return self.tamper(fn)

    def test_code(self):
        self.flip(0x2000)

    def test_header_page(self):
        self.flip(0x1000)

    def test_section_alignment(self):
        self.flip(lambda b: fx.command(b, 0x19, "__BUN") + 72 + 52)

    def test_symbol_string(self):
        self.flip(lambda b: struct.unpack_from("<I", b, fx.command(b, 2) + 16)[0] + 2)

    def test_import_moved_elsewhere(self):
        def fn(b):
            blob = struct.unpack_from("<I", b, fx.command(b, 0x80000034) + 8)[0]
            b[blob + struct.unpack_from("<I", b, blob + 8)[0]] = 3
        self.assertIn("_puts", self.tamper(fn))


class Input(Case):
    def test_other_pristine(self):
        R = self.copy()
        with open(os.path.join(R, "input.json")) as f:
            inp = json.load(f)
        with open(os.path.join(R, "input.json"), "w") as f:
            json.dump({**inp, "sha256": "1" * 64}, f)
        self.refused(R, stages.plan)

    def test_site_word_not_in_the_file(self):
        R = self.copy()
        with open(os.path.join(R, "sites.jsonl")) as f:
            sites = [json.loads(line) for line in f]
        sites[0]["word"] = "0xdac143ff"
        with open(os.path.join(R, "sites.jsonl"), "w") as f:
            f.writelines(json.dumps(s) + "\n" for s in sites)
        self.assertIn(sites[0]["va"], self.refused(R, stages.plan))


if __name__ == "__main__":
    unittest.main()
