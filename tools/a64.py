"""ARMv8.0 A64 encoder shared by the emitters and the layout.

Only instructions the A9X has are encoded here. Every word keeps its assembly text, so the tests can
assemble the text with llvm-mc -mcpu=apple-a9 and compare: that checks the encoding and that the
instruction is baseline ARMv8.0.

Register 31 is SP or ZR, as the instruction defines. `sf` selects the 64-bit form.
"""

COND = {"eq": 0, "ne": 1, "lo": 3, "hi": 8, "lt": 11, "gt": 12}
SP = ZR = 31
NOP = 0xd503201f
RET = 0xd65f03c0
B_MIN, B_MAX = -0x8000000, 0x7fffffc     # B/BL displacement: 128 MiB either way
BRANCH = {"B": 0x14000000, "BL": 0x94000000}


class ReachError(ValueError):
    pass


def in_reach(pc, target):
    return not (pc | target) & 3 and B_MIN <= target - pc <= B_MAX


def branch(op, pc, target):
    """B or BL at `pc` to `target`."""
    if not in_reach(pc, target):
        raise ReachError(f"{op} {pc:#x}->{target:#x} misaligned or out of reach")
    return BRANCH[op] | (((target - pc) >> 2) & 0x3ffffff)


def _x(r, sp=False):
    if r == 31:
        return "sp" if sp else "xzr"
    return f"x{r}"


def _w(r, sp=False):
    if r == 31:
        return "wsp" if sp else "wzr"
    return f"w{r}"


def _r(sf):
    return _x if sf else _w


class Asm:
    """Words, their text, local labels (".name") and fixups [index, "B"|"BL", target] for the allocator."""

    def __init__(self):
        self.words = []
        self.text = []
        self.labels = {}
        self.local = []      # (index, shift, bits, label)
        self.fixups = []

    def emit(self, word, text):
        assert 0 <= word < 1 << 32
        self.words.append(word)
        self.text.append(text)

    def label(self, name):
        assert name not in self.labels
        self.labels[name] = len(self.words)

    def finish(self):
        """Resolve the local branches."""
        for i, shift, bits, label in self.local:
            d = self.labels[label] - i
            assert -(1 << bits - 1) <= d < 1 << bits - 1
            self.words[i] |= (d & (1 << bits) - 1) << shift
            self.text[i] = self.text[i].replace("@" + label, f"#{4 * d}")
        self.local = []
        return self

    # ---- branches
    def _to_label(self, word, text, shift, bits, label):
        self.local.append((len(self.words), shift, bits, label))
        self.emit(word, f"{text}@{label}")

    def b(self, target):
        """To a local label, or a fixup: "resume" (the instruction after the site) or a helper."""
        if target.startswith("."):
            self._to_label(BRANCH["B"], "b ", 0, 26, target)
        else:
            self.fixups.append([len(self.words), "B", target])
            self.emit(BRANCH["B"], f"b <{target}>")

    def bl(self, helper):
        self.fixups.append([len(self.words), "BL", helper])
        self.emit(BRANCH["BL"], f"bl <{helper}>")

    def bcond(self, cond, label):
        self._to_label(0x54000000 | COND[cond], f"b.{cond} ", 5, 19, label)

    def cbz(self, rt, label, sf=1):
        self._to_label(0x34000000 | sf << 31 | rt, f"cbz {_r(sf)(rt)}, ", 5, 19, label)

    def cbnz(self, rt, label, sf=1):
        self._to_label(0x35000000 | sf << 31 | rt, f"cbnz {_r(sf)(rt)}, ", 5, 19, label)

    def tbz(self, rt, bit, label):
        self._tb(0x36000000, "tbz", rt, bit, label)

    def tbnz(self, rt, bit, label):
        self._tb(0x37000000, "tbnz", rt, bit, label)

    def _tb(self, base, name, rt, bit, label):
        w = base | (bit >> 5) << 31 | (bit & 31) << 19 | rt
        self._to_label(w, f"{name} {_r(bit >= 32)(rt)}, #{bit}, ", 5, 14, label)

    def ret(self):
        self.emit(RET, "ret")

    def udf(self, imm16):
        """Permanently undefined: always traps."""
        self.emit(imm16, f"udf #{imm16}")

    # ---- arithmetic and logic
    def _addsub_imm(self, base, name, rd, rn, imm, sf):
        assert 0 <= imm < 4096
        self.emit(base | sf << 31 | imm << 10 | rn << 5 | rd,
                  f"{name} {_r(sf)(rd, True)}, {_r(sf)(rn, True)}, #{imm}")

    def add_imm(self, rd, rn, imm, sf=1):
        self._addsub_imm(0x11000000, "add", rd, rn, imm, sf)

    def sub_imm(self, rd, rn, imm, sf=1):
        self._addsub_imm(0x51000000, "sub", rd, rn, imm, sf)

    def cmp_imm(self, rn, imm):
        assert 0 <= imm < 4096
        self.emit(0xf100001f | imm << 10 | rn << 5, f"cmp {_x(rn, True)}, #{imm}")

    def cmn_imm(self, rn, imm):
        assert 0 <= imm < 4096
        self.emit(0xb100001f | imm << 10 | rn << 5, f"cmn {_x(rn, True)}, #{imm}")

    def add(self, rd, rn, rm, sf=1):
        R = _r(sf)
        self.emit(0x0b000000 | sf << 31 | rm << 16 | rn << 5 | rd, f"add {R(rd)}, {R(rn)}, {R(rm)}")

    def cmp(self, rn, rm, sf=1):
        self.emit(0x6b00001f | sf << 31 | rm << 16 | rn << 5, f"cmp {_r(sf)(rn)}, {_r(sf)(rm)}")

    def cmp_sxtw(self, rn, rm):
        """CMP Xn, Wm, SXTW."""
        self.emit(0xeb20c01f | rm << 16 | rn << 5, f"cmp {_x(rn, True)}, {_w(rm)}, sxtw")

    def neg(self, rd, rm):
        self.emit(0xcb0003e0 | rm << 16 | rd, f"neg {_x(rd)}, {_x(rm)}")

    def logic(self, op, rd, rn, rm, sf=1, shift="lsl", amount=0):
        base = {"and": 0x0a000000, "bic": 0x0a200000, "orr": 0x2a000000, "eor": 0x4a000000}[op]
        R = _r(sf)
        tail = f", {shift} #{amount}" if amount else ""
        self.emit(base | sf << 31 | ("lsl", "lsr", "asr", "ror").index(shift) << 22 | rm << 16 | amount << 10
                  | rn << 5 | rd, f"{op} {R(rd)}, {R(rn)}, {R(rm)}{tail}")

    def mov(self, rd, rm, sf=1):
        self.logic("orr", rd, ZR, rm, sf)

    def logic_imm(self, op, rd, rn, ones, lsb):
        """64-bit logical immediate: a run of `ones` one bits starting at bit `lsb`."""
        assert 1 <= ones <= 63 and 0 <= lsb <= 64 - ones
        base = {"and": 0x92400000, "orr": 0xb2400000, "ands": 0xf2400000}[op]
        self.emit(base | (-lsb % 64) << 16 | (ones - 1) << 10 | rn << 5 | rd,
                  f"{op} {_x(rd, op != 'ands')}, {_x(rn)}, #{((1 << ones) - 1) << lsb:#x}")

    def _bitfield(self, base, name, rd, rn, immr, imms, args, sf):
        self.emit(base | sf << 31 | sf << 22 | immr << 16 | imms << 10 | rn << 5 | rd,
                  f"{name} {_r(sf)(rd)}, {_r(sf)(rn)}, {args}")

    def ubfx(self, rd, rn, lsb, width, sf=1):
        self._bitfield(0x53000000, "ubfx", rd, rn, lsb, lsb + width - 1, f"#{lsb}, #{width}", sf)

    def sbfx(self, rd, rn, lsb, width, sf=1):
        self._bitfield(0x13000000, "sbfx", rd, rn, lsb, lsb + width - 1, f"#{lsb}, #{width}", sf)

    def lsr_imm(self, rd, rn, sh, sf=1):
        self._bitfield(0x53000000, "lsr", rd, rn, sh, 63 if sf else 31, f"#{sh}", sf)

    def lsl_imm(self, rd, rn, sh, sf=1):
        bits = 64 if sf else 32
        self._bitfield(0x53000000, "lsl", rd, rn, -sh % bits, bits - 1 - sh, f"#{sh}", sf)

    def ror_imm(self, rd, rn, sh):
        self.emit(0x93c00000 | rn << 16 | sh << 10 | rn << 5 | rd, f"ror {_x(rd)}, {_x(rn)}, #{sh}")

    def lsl(self, rd, rn, rm):
        self.emit(0x9ac02000 | rm << 16 | rn << 5 | rd, f"lsl {_x(rd)}, {_x(rn)}, {_x(rm)}")

    def lsr(self, rd, rn, rm):
        self.emit(0x9ac02400 | rm << 16 | rn << 5 | rd, f"lsr {_x(rd)}, {_x(rn)}, {_x(rm)}")

    def csel(self, rd, rn, rm, cond, sf=1):
        R = _r(sf)
        self.emit(0x1a800000 | sf << 31 | rm << 16 | COND[cond] << 12 | rn << 5 | rd,
                  f"csel {R(rd)}, {R(rn)}, {R(rm)}, {cond}")

    def cset(self, rd, cond):
        self.emit(0x1a9f07e0 | (COND[cond] ^ 1) << 12 | rd, f"cset {_w(rd)}, {cond}")

    def cneg(self, rd, rn, cond):
        self.emit(0xda800400 | rn << 16 | (COND[cond] ^ 1) << 12 | rn << 5 | rd, f"cneg {_x(rd)}, {_x(rn)}, {cond}")

    def _movewide(self, base, name, rd, imm16, hw, sf):
        self.emit(base | sf << 31 | hw << 21 | imm16 << 5 | rd, f"{name} {_r(sf)(rd)}, #{imm16:#x}, lsl #{16 * hw}")

    def movz(self, rd, imm16, hw=0, sf=1):
        self._movewide(0x52800000, "movz", rd, imm16, hw, sf)

    def movk(self, rd, imm16, hw=0, sf=1):
        self._movewide(0x72800000, "movk", rd, imm16, hw, sf)

    # ---- system
    def mrs_nzcv(self, rt):
        self.emit(0xd53b4200 | rt, f"mrs {_x(rt)}, NZCV")

    def msr_nzcv(self, rt):
        self.emit(0xd51b4200 | rt, f"msr NZCV, {_x(rt)}")

    def dmb_ish(self):
        self.emit(0xd5033bbf, "dmb ish")

    # ---- loads and stores
    def _pair(self, load, a, b, rn, off, mode, q):
        scale = 16 if q else 8
        assert off % scale == 0 and -64 <= off // scale < 64
        w = (0xac000000 if q else 0xa8000000) | {"post": 1, "off": 2, "pre": 3}[mode] << 23 | load << 22
        R = "q%d".__mod__ if q else _x
        self.emit(w | (off // scale & 0x7f) << 15 | b << 10 | rn << 5 | a,
                  f"{'ldp' if load else 'stp'} {R(a)}, {R(b)}, {self._addr(rn, off, mode)}")

    def _single(self, load, rt, rn, off, mode, q):
        scale = 16 if q else 8
        w = (0x3c800000 if q else 0xf8000000) | load << 22
        if mode == "off":
            assert off % scale == 0 and 0 <= off // scale < 4096
            w |= 1 << 24 | off // scale << 10
        else:
            assert -256 <= off < 256
            w |= (off & 0x1ff) << 12 | (0xc00 if mode == "pre" else 0x400)
        self.emit(w | rn << 5 | rt,
                  f"{'ldr' if load else 'str'} {f'q{rt}' if q else _x(rt)}, {self._addr(rn, off, mode)}")

    @staticmethod
    def _addr(rn, off, mode):
        return {"off": "[{}, #{}]", "pre": "[{}, #{}]!", "post": "[{}], #{}"}[mode].format(_x(rn, True), off)

    # `mode` is off, pre or post; `q` selects the 128-bit vector registers
    def stp(self, a, b, rn, off, mode="off", q=False):
        self._pair(0, a, b, rn, off, mode, q)

    def ldp(self, a, b, rn, off, mode="off", q=False):
        self._pair(1, a, b, rn, off, mode, q)

    def str(self, rt, rn, off, mode="off", q=False):
        self._single(0, rt, rn, off, mode, q)

    def ldr(self, rt, rn, off, mode="off", q=False):
        self._single(1, rt, rn, off, mode, q)

    # exclusive and ordered accesses of `size` bytes, no offset
    def _sized(self, base, name, size, rt, rn, status=""):
        suffix, R = {1: ("b", _w), 2: ("h", _w), 4: ("", _w), 8: ("", _x)}[size]
        self.emit(base | {1: 0, 2: 1, 4: 2, 8: 3}[size] << 30 | rn << 5 | rt,
                  f"{name}{suffix} {status}{R(rt)}, [{_x(rn, True)}]")

    def ldxr(self, size, rt, rn, acquire):
        self._sized(0x085f7c00 | acquire << 15, "ldaxr" if acquire else "ldxr", size, rt, rn)

    def stxr(self, size, rs, rt, rn, release):
        assert rs not in (rt, rn)
        self._sized(0x08007c00 | release << 15 | rs << 16, "stlxr" if release else "stxr", size, rt, rn, f"{_w(rs)}, ")

    def ldar(self, size, rt, rn):
        self._sized(0x08dffc00, "ldar", size, rt, rn)

    def stlr(self, size, rt, rn):
        self._sized(0x089ffc00, "stlr", size, rt, rn)

    def clrex(self):
        self.emit(0xd503305f, "clrex #0")

    # ---- FP and SIMD
    def fmov_x_d(self, xd, dn):
        self.emit(0x9e660000 | dn << 5 | xd, f"fmov {_x(xd)}, d{dn}")

    def fmov_d_x(self, dd, xn):
        self.emit(0x9e670000 | xn << 5 | dd, f"fmov d{dd}, {_x(xn)}")

    def fmov_w_s(self, wd, sn):
        self.emit(0x1e260000 | sn << 5 | wd, f"fmov {_w(wd)}, s{sn}")

    def fmov_s_w(self, sd, wn):
        self.emit(0x1e270000 | wn << 5 | sd, f"fmov s{sd}, {_w(wn)}")

    def umov_x_d1(self, xd, vn):
        self.emit(0x4e183c00 | vn << 5 | xd, f"mov {_x(xd)}, v{vn}.d[1]")

    def ins_d1_x(self, vd, xn):
        self.emit(0x4e181c00 | xn << 5 | vd, f"mov v{vd}.d[1], {_x(xn)}")

    def fcvtzs(self, rd, fn, dst64, dbl):
        self.emit(0x1e380000 | dst64 << 31 | dbl << 22 | fn << 5 | rd, f"fcvtzs {_r(dst64)(rd)}, {'sd'[dbl]}{fn}")

    def frintz(self, fd, fn, dbl):
        self.emit(0x1e25c000 | dbl << 22 | fn << 5 | fd, f"frintz {'sd'[dbl]}{fd}, {'sd'[dbl]}{fn}")

    def vlogic(self, op, vd, vn, vm):
        base = {"bic": 0x4e601c00, "orr": 0x4ea01c00, "eor": 0x6e201c00}[op]
        self.emit(base | vm << 16 | vn << 5 | vd, f"{op} v{vd}.16b, v{vn}.16b, v{vm}.16b")

    def shl_2d(self, vd, vn, sh):
        assert 0 <= sh < 64
        self.emit(0x4f405400 | sh << 16 | vn << 5 | vd, f"shl v{vd}.2d, v{vn}.2d, #{sh}")

    def sri_2d(self, vd, vn, sh):
        assert 1 <= sh <= 64
        self.emit(0x6f004400 | 128 - sh << 16 | vn << 5 | vd, f"sri v{vd}.2d, v{vn}.2d, #{sh}")

    def vmull(self, signed, upper, vd, vn, vm):
        """8-bit to 16-bit multiply of the lower or upper halves."""
        name = f"{'su'[not signed]}mull{'2' if upper else ''}"
        a = "16b" if upper else "8b"
        self.emit((0x0e20c000 if signed else 0x2e20c000) | upper << 30 | vm << 16 | vn << 5 | vd,
                  f"{name} v{vd}.8h, v{vn}.{a}, v{vm}.{a}")

    def vaddlp_4s(self, signed, vd, vn):
        self.emit((0x4e602800 if signed else 0x6e602800) | vn << 5 | vd,
                  f"{'su'[not signed]}addlp v{vd}.4s, v{vn}.8h")

    def vaddp_4s(self, vd, vn, vm):
        self.emit(0x4ea0bc00 | vm << 16 | vn << 5 | vd, f"addp v{vd}.4s, v{vn}.4s, v{vm}.4s")

    def vadd_s(self, vd, vn, vm, q):
        a = "4s" if q else "2s"
        self.emit(0x0ea08400 | q << 30 | vm << 16 | vn << 5 | vd, f"add v{vd}.{a}, v{vn}.{a}, v{vm}.{a}")

    def vdup_4s(self, vd, vn, idx):
        self.emit(0x4e040400 | idx << 19 | vn << 5 | vd, f"dup v{vd}.4s, v{vn}.s[{idx}]")
