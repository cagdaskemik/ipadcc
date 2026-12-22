"""Census unit tests on synthetic Mach-O images. python3 -m unittest tools.census.test_census

Covers malformed raw input, version/identity drift, missing chunks (short reads), unsupported tool flags,
mixed code/data (ASCII island after RET), decoder/llvm cross-check and an end-to-end build with a fresh scan.
"""
import json, os, struct, tempfile, unittest

from tools import isaoracle
from tools.census import build as B, decode as D, flow as F, inline_data as I, raw as RAW, verify as V
from tools.census.image import Image

RET, NOP = 0xd65f03c0, 0xd503201f
XPACI30, LDAPR = 0xdac143fe, 0xb8bfc109
ASCII_CRY = 0x59524320  # " CRY": decodes as ldapurh, must not become 'code'


def uleb(n):
    out = bytearray()
    while True:
        out.append((n & 0x7f) | (0x80 if n > 0x7f else 0)); n >>= 7
        if not n:
            return bytes(out)


def macho(words, text_addr=0x100004000, fstarts=(), const=b"", seg="__TEXT"):
    """Minimal thin arm64 MH_EXECUTE. Section __text of segment `seg` holds `words`, `const` follows one page later.
    fstarts are word indices written to LC_FUNCTION_STARTS. File offset = address - 0x100000000."""
    base = 0x100000000
    text = struct.pack("<%dI" % len(words), *words)
    sects = [(b"__text", text_addr, text, 0x80000400)] + ([(b"__const", text_addr + 0x1000, const, 0)] if const else [])
    end = sects[-1][1] + len(sects[-1][2]) - base
    fs, prev = b"", base
    for i in fstarts:
        fs += uleb(text_addr + 4 * i - prev); prev = text_addr + 4 * i
    fs += b"\0"

    def segment(name, size, sects):
        return struct.pack("<II16sQQQQiiII", 0x19, 72 + 80 * len(sects), name.encode(), base, size, 0, size, 5, 5,
                           len(sects), 0) + b"".join(
            struct.pack("<16s16sQQIIIIIIII", n, name.encode(), va, len(d), va - base, 2, 0, 0, fl, 0, 0, 0)
            for n, va, d, fl in sects)

    cmds = [segment(seg, end, sects), struct.pack("<II16s", 0x1b, 24, bytes(range(16))),
            struct.pack("<IIII", 0x26, 16, end, len(fs))]
    if seg != "__TEXT":
        cmds.append(segment("__TEXT", 0, []))
    body = bytearray(end)
    hdr = struct.pack("<IiiIIIII", 0xfeedfacf, 0x0100000c, 0, 2, len(cmds), len(b"".join(cmds)), 0, 0) + b"".join(cmds)
    body[:len(hdr)] = hdr
    for _, va, d, _ in sects:
        body[va - base:va - base + len(d)] = d
    return bytes(body) + fs


class Tmp(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.t = self.d.name

    def tearDown(self):
        self.d.cleanup()

    def write(self, name, data, mode="wb"):
        p = os.path.join(self.t, name)
        with open(p, mode) as f:
            f.write(data)
        return p


class RawTests(Tmp):
    def test_malformed_rows_rejected(self):
        good = "0x100004000\t__TEXT\t__text\tPAC_xpac\txpaci\tx30\t0xdac143fe\n"
        for bad in (good.replace("\tx30", ""),                       # 6 fields
                    good[:-1],                                       # truncated final line
                    good.replace("0xdac143fe", "0xzzzzzzzz"),        # non-hex
                    good.replace("PAC_xpac", "BOGUS"),               # unknown class
                    "0x100004000\t__TEXT\t__text\tUNDECODABLE\tfoo\t\t0x00000001\n",  # double reject with mnemonic
                    good.replace("0xdac143fe", "0xdac143f")):        # word not 8 digits
            p = self.write("r.tsv", bad, "w")
            with self.assertRaises(RAW.RawError, msg=bad):
                RAW.read(p)

    def test_reconcile_detects_drift(self):
        img_p = self.write("m", macho([NOP, XPACI30, RET]))
        img = Image(img_p)
        rows = [(0x100004004, "__TEXT", "__text", "PAC_xpac", "xpaci", "x30", XPACI30)]
        self.assertEqual(RAW.reconcile(img, rows)[0], [])
        bad = [(0x100004004, "__TEXT", "__text", "PAC_xpac", "xpaci", "x30", 0xdac143fd)]  # word drift
        self.assertTrue(any("pristine" in d for d in RAW.reconcile(img, bad)[0]))
        bad = [(0x100004004, "__TEXT.1", "__text", "PAC_xpac", "xpaci", "x30", XPACI30)]  # section drift
        self.assertTrue(any("section" in d for d in RAW.reconcile(img, bad)[0]))
        bad = [(0x100008000, "__TEXT", "__text", "PAC_xpac", "xpaci", "x30", XPACI30)]  # outside code
        self.assertTrue(any("not in a code section" in d for d in RAW.reconcile(img, bad)[0]))
        bad = rows + rows  # duplicate / not ascending
        self.assertTrue(any("ascending" in d for d in RAW.reconcile(img, bad)[0]))
        img.close()


needs_mc = unittest.skipUnless(os.access(isaoracle.MC, os.X_OK), f"no llvm-mc at {isaoracle.MC}")


@needs_mc
class OracleTests(Tmp):
    def test_unsupported_flag_rejected(self):
        with self.assertRaises(isaoracle.OracleError):
            isaoracle.mc([NOP], ["-mattr=+definitely-not-a-feature"])

    def test_counts_and_alignment(self):
        bad, lines = isaoracle.mc([NOP, XPACI30, 0x000211a5, LDAPR], ["-mcpu=apple-a9"])
        self.assertEqual(bad, [1, 2, 3]); self.assertEqual(len(lines), 1)

    def test_missing_chunk(self):
        p = self.write("m", macho([NOP, RET]))
        with self.assertRaises(isaoracle.OracleError):
            isaoracle.job((p, 0x4000, 1024, 0x100004000))  # short read past EOF


class DecodeTests(unittest.TestCase):
    def test_known(self):
        self.assertEqual(D.decode(XPACI30)["mnemonic"], "xpaci")
        d = D.decode(LDAPR); self.assertEqual((d["family"], d["fields"]["rt"], d["fields"]["rn"]), ("rcpc", 9, 8))
        self.assertIsNone(D.decode(NOP)); self.assertIsNone(D.decode(RET))
        d = D.decode(0xf8e383e4)  # swpal x3, x4, [sp]
        self.assertEqual((d["mnemonic"], d["fields"]["rn"], d["fields"]["order"]), ("swpal", 31, "al"))
        self.assertEqual(D.decode(0x1e7e0060)["fields"], {"rd": 0, "rn": 3, "width": 32})

    def test_crosscheck_flags_mismatch(self):
        d = D.decode(LDAPR)
        self.assertEqual(D.crosscheck(d, "ldapr", "w9, [x8]"), [])
        self.assertTrue(D.crosscheck(d, "ldapr", "w9, [x7]"))
        self.assertTrue(D.crosscheck(d, "ldar", "w9, [x8]"))
        d = D.decode(0xf820001f)  # ldadd x0, xzr, [x0] printed by llvm as the stadd alias
        self.assertEqual(D.crosscheck(d, "stadd", "x0, [x0]")[:1], ["nregs 2!=3"])


class FlowTests(Tmp):
    """Each case is one small function plus bytes that must, or must not, count as code. Words are at BASE + 4 * index."""
    BASE = 0x100004000
    CONST = 0xb8bfc000  # a constant that happens to read as ldapr w0, [x0]

    def flow(self, words, fstarts=(0,), undecodable=(), const=b"", seg="__TEXT"):
        img = Image(self.write("m", macho(words, fstarts=fstarts, const=const, seg=seg)))
        self.addCleanup(img.close)
        return F.Flow(img, F.entry_points(img), [self.BASE + 4 * i for i in undecodable])

    def code(self, *a, **kw):
        """Indices of the words proved code."""
        f = self.flow(*a, **kw)
        n = (f.secs[0][1] - self.BASE) // 4
        return [i for i in range(n) if f.prove(self.BASE + 4 * i)]

    def test_address_of_a_constant_is_not_a_jump(self):
        self.assertEqual(self.code([0x10000040, RET, self.CONST]), [0, 1])               # adr x0, #8
        self.assertEqual(self.code([0x90000000, 0x91003000, RET, self.CONST]), [0, 1, 2])  # adrp+add x0, #12

    def test_constant_that_reads_as_a_branch_is_not_followed(self):
        self.assertEqual(self.code([RET, 0x14000002, NOP, self.CONST]), [0])  # b #8 in data

    def test_branches_reached_from_the_function_are_followed(self):
        # cbz x0, #12 ; b #12 ; .word ; ldapr ; ret
        self.assertEqual(self.code([0xb4000060, 0x14000003, self.CONST, LDAPR, RET]), [0, 1, 3, 4])

    def test_undecodable_word_stops_the_flow(self):
        self.assertEqual(self.code([NOP, 0x000211a5, LDAPR], undecodable=[1]), [0, 1])

    def test_unreached_word_proves_nothing(self):
        self.assertEqual(self.code([RET, LDAPR, RET], fstarts=()), [])

    def test_long_jump(self):
        # adrp x16, . ; add x16, x16, #16 ; br x16 ; .word ; ldapr ; ret
        self.assertEqual(self.code([0x90000010, 0x91004210, 0xd61f0200, self.CONST, LDAPR, RET]), [0, 1, 2, 4, 5])

    # adrp/add x8, table ; adr x9, #16 ; ldrsw x10, [x8, x0, lsl #2] ; add x9, x9, x10 ; br x9
    CLANG = [0xb0000008, 0x91000108, 0x10000089, 0xb8a0790a, 0x8b0a0129, 0xd61f0120]

    def test_clang_table_ends_at_the_compare(self):
        # cmp w0, #1 ; b.hi 12 ; table jump ; 8: ldapr ; ret ; 10: ldapr ; ret ; 12: ret ; .word
        words = [0x7100041f, 0x54000168, *self.CLANG, LDAPR, RET, LDAPR, RET, RET, self.CONST]
        self.assertEqual(self.code(words, const=struct.pack("<3i", 0, 8, 20)), list(range(13)))

    def test_clang_table_without_compare_stays_in_its_function(self):
        # 6: ldapr ; ret ; 8: ldapr ; ret ; next function: .word
        words = [*self.CLANG, LDAPR, RET, LDAPR, RET, self.CONST, RET]
        self.assertEqual(self.code(words, fstarts=(0, 11), const=struct.pack("<3i", 0, 8, 20)),
                         [*range(10), 11])

    def test_javascript_table_counts_from_itself(self):
        # cmp w0, #2 ; b.hs 11 ; adrp/add x16, table ; ldrsw x1, [x16, x0, lsl #2] ; add x16, x16, x1 ; br x16
        words = [0x7100081f, 0x54000142, 0xb0000010, 0x91000210, 0xb8a07a01, 0x8b010210, 0xd61f0200,
                 LDAPR, RET, LDAPR, RET, RET, self.CONST]
        rel = [4 * i - 0x1000 for i in (7, 9, 12)]  # the third word belongs to something else
        self.assertEqual(self.code(words, const=struct.pack("<3i", *rel)), list(range(12)))

    def test_table_with_an_entry_outside_code_is_refused(self):
        words = [0x7100041f, 0x54000168, *self.CLANG, LDAPR, RET, LDAPR, RET, RET, self.CONST]
        f = self.flow(words, const=struct.pack("<3i", 0, 0x4000, 0))
        self.assertIsNone(f.prove(self.BASE + 4 * 8))
        self.assertEqual(f.tables, dict(decoded=0, unknown=1))

    def test_frame_setup_starts_a_function_only_in_compiled_javascript(self):
        words = [RET, *F.FRAME, LDAPR, RET]
        self.assertEqual(self.code(words, fstarts=(), seg="__BUN_CODE"), [1, 2, 3, 4])
        self.assertEqual(self.code(words, fstarts=()), [])


class InlineDataTests(Tmp):
    """Undecodable words count as data only when code that execution reaches reads them."""
    BASE = 0x100004000
    BAD = 0x000211a5

    def explain(self, words, fstarts=(0,)):
        img = Image(self.write("m", macho(words, fstarts=fstarts)))
        self.addCleanup(img.close)
        bad = [self.BASE + 4 * i for i, w in enumerate(words) if w == self.BAD]
        flow = F.Flow(img, F.entry_points(img), bad)
        return {(va - self.BASE) // 4: e for va, e in I.explain(img, img.code_sections()[0], flow, bad).items()}

    def test_literal_load(self):
        # ldr x0, #8 ; ret ; .quad
        self.assertEqual(self.explain([0x58000040, RET, self.BAD, self.BAD]),
                         {2: ["aot:ldr-literal"], 3: ["aot:ldr-literal"]})

    def test_load_that_is_never_reached_proves_nothing(self):
        self.assertEqual(self.explain([RET, 0x58000040, RET, self.BAD]), {})

    def test_word_after_a_helper_call(self):
        # each caller: bl helper ; .word    helper (last word): ret
        def callers(n):
            return [w for i in range(n) for w in (0x94000000 + 2 * (n - i), self.BAD)] + [RET]
        n = I.HELPER_CALLS
        self.assertEqual(sorted(self.explain(callers(n), range(0, 2 * n, 2))), list(range(1, 2 * n, 2)))
        self.assertEqual(self.explain(callers(n - 1), range(0, 2 * n - 2, 2)), {})


class RunDir(Tmp):
    def run_dir(self, words, mode="probe", sha=None, fstarts=(), text_addr=0x100004000):
        img_p = self.write("claude", macho(words, text_addr, fstarts))
        R = os.path.join(self.t, "R"); os.makedirs(R, exist_ok=True)
        h = B.sha256_file(img_p)
        inp = dict(v=1, version="test", sha256=sha or h, uuid="00010203-0405-0607-0809-0A0B0C0D0E0F",
                   image_base="0x100000000", path=img_p, mode=mode, tools={}, policy_sha256=None)
        with open(os.path.join(R, "input.json"), "w") as f:
            json.dump(inp, f)
        return R

    def sites(self):
        with open(os.path.join(self.t, "R", "sites.jsonl")) as f:
            return [json.loads(l) for l in f]


class BuildTests(RunDir):
    @needs_mc
    def test_end_to_end_mixed_code_and_data(self):
        # fn: xpaci x30; ldapr w9,[x8]; ret; then an ASCII island containing " CRY"; then nops
        words = [XPACI30, LDAPR, RET, 0x746e6f4d, ASCII_CRY, 0x656d6f67, NOP, RET]
        R = self.run_dir(words)
        c = B.build(R, scan=True, log=lambda *a: None)
        self.assertTrue(c["ok"], c["diagnostics"])
        self.assertEqual(c["totals"]["candidates"], 3)
        rows = {r["va"]: r for r in self.sites()}
        self.assertEqual(rows["0x100004000"]["kind"], "unresolved")  # no entry evidence (no fstarts here)
        self.assertEqual(rows["0x100004010"]["family"], "rcpc2")      # ASCII " CRY"
        self.assertEqual(rows["0x100004010"]["kind"], "unresolved")
        self.assertEqual(rows["0x10000400c"]["kind"], "unresolved")   # nobody reached it, which doesn't make it data

    def test_version_drift(self):
        R = self.run_dir([NOP, RET], sha="0" * 64)
        with self.assertRaises(B.BuildError):
            B.build(R, scan=True, log=lambda *a: None)

    def test_saved_tsv_only_for_probe(self):
        R = self.run_dir([NOP, RET], mode="release")
        tsv = self.write("t.tsv", "", "w")
        with self.assertRaises(B.BuildError):
            B.build(R, raw_src=tsv, log=lambda *a: None)

    def test_bad_schema(self):
        R = self.run_dir([NOP, RET])
        p = os.path.join(R, "input.json")
        with open(p) as f:
            d = json.load(f)
        with open(p, "w") as f:
            json.dump(dict(d, v=2), f)
        with self.assertRaises(B.BuildError):
            B.build(R, scan=True, log=lambda *a: None)


@needs_mc
class VerifyTests(RunDir):
    """`census verify` on one good output, then on the same output with one thing wrong."""
    LDAR = 0x88dffd09  # ldar w9, [x8]

    def setUp(self):
        super().setUp()
        self.R = self.run_dir([XPACI30, LDAPR, RET, 0x746e6f4d, ASCII_CRY, 0x656d6f67, NOP, RET], fstarts=[0])
        c = B.build(self.R, scan=True, log=lambda *a: None)
        self.assertTrue(c["ok"], c["diagnostics"])
        self.pristine = os.path.join(self.t, "claude")
        self.led = [dict(v=1, sha256=s["sha256"], va=s["va"], off=s["off"], out_off=s["off"], old=s["word"], new=s["word"],
                         action={"code": "trap"}.get(s["kind"], s["kind"]), rule="test", resume=None, blocks=[],
                         refs=[], edges=[]) for s in self.sites()]
        self.led[1].update(action="inline", new=f"{self.LDAR:#010x}")
        with open(self.pristine, "rb") as f:
            self.out = bytearray(f.read())
        self.poke(1, self.LDAR)

    def poke(self, i, word):
        struct.pack_into("<I", self.out, 0x4000 + 4 * i, word)

    def verify(self):
        """(exit status, diagnostics) for the current ledger and output."""
        with open(os.path.join(self.R, "patches.jsonl"), "w") as f:
            f.writelines(json.dumps(r) + "\n" for r in self.led)
        rc = V.verify(self.R, self.write("signed", bytes(self.out)), log=lambda *a: None)
        with open(os.path.join(self.R, "verify.json")) as f:
            rep = json.load(f)
        self.assertEqual(rep["ok"], rc == 0)
        return rc, "\n".join(rep["diagnostics"])

    def fails(self, text):
        rc, diags = self.verify()
        self.assertEqual(rc, 1)
        self.assertIn(text, diags)

    def test_good_output_passes(self):
        self.assertEqual(self.verify(), (0, ""))

    def test_flipped_word_outside_any_site(self):
        self.poke(6, NOP ^ 0x20)
        self.fails("0x100004018: unexplained byte change")

    def test_flipped_word_in_code_below_0x4000(self):
        # the real __text starts at 0x2e00, right after the load commands
        self.R = self.run_dir([NOP, XPACI30, RET] + [NOP] * 0x500, fstarts=[0], text_addr=0x100002e00)
        B.build(self.R, scan=True, log=lambda *a: None)
        self.led = [dict(self.led[0], sha256=s["sha256"], va=s["va"], off=s["off"], out_off=s["off"]) for s in self.sites()]
        with open(self.pristine, "rb") as f:
            self.out = bytearray(f.read())
        self.assertEqual(self.verify(), (0, ""))
        self.out[0x2e00] ^= 0x20
        self.fails("0x100002e00: unexplained byte change")

    def test_flipped_patched_word(self):
        self.poke(1, self.LDAR ^ 1)
        self.fails("0x100004004: signed word 0x88dffd08 != ledger new 0x88dffd09")

    def test_flipped_untouched_site(self):
        self.poke(0, XPACI30 ^ 1)
        self.fails("0x100004000: signed word")

    def test_dropped_ledger_row(self):
        del self.led[0]
        self.fails("1 census sites without ledger record, first 0x100004000")

    def test_site_dropped_from_census_and_ledger(self):
        del self.led[0]
        rows = self.sites()[1:]
        with open(os.path.join(self.R, "sites.jsonl"), "w") as f:
            f.writelines(json.dumps(r) + "\n" for r in rows)
        self.fails("0x100004000: unaccounted executable reject PAC_xpac")

    def test_duplicated_ledger_row(self):
        self.led.insert(0, self.led[0])
        self.fails("duplicates")

    def test_ledger_hash_of_another_binary(self):
        self.led[2]["sha256"] = "0" * 64
        self.fails(f"ledger {self.led[2]['va']}: schema/identity mismatch")

    def test_pristine_file_is_not_the_one_in_input_json(self):
        with open(self.pristine, "r+b") as f:  # outside every segment, so only the hash can notice
            f.seek(0, 2); f.write(b"x")
        self.fails("pristine sha256")

    def test_edit_of_an_unproved_word(self):
        i = next(k for k, r in enumerate(self.led) if r["va"] == "0x100004010")
        self.assertEqual(self.led[i]["action"], "unresolved")
        self.led[i].update(action="inline", new=f"{NOP:#010x}")
        self.poke(4, NOP)
        self.fails("0x100004010: inline on a site that is not proved code")

    def test_skipped_scan_never_passes(self):
        self.verify()
        self.assertEqual(V.verify(self.R, os.path.join(self.t, "signed"), log=lambda *a: None, scan=False), 1)


if __name__ == "__main__":
    unittest.main()
