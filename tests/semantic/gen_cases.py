#!/usr/bin/env python3
"""Generate cases.S (one trap thunk and optionally one static thunk per vector) and cases.inc (case table).

usage: python3 -m tests.semantic.gen_cases <vectors.jsonl> <outdir> [--emitters]

Thunk ABI: void case_N(struct hctx *c). The thunk saves host callee-saved state, loads NZCV/FPCR/FPSR, Q0-Q31,
SP and every GPR except x18 (platform) and the harness base register H (holds c), executes the case body, stores
a "reached" marker (proves PC continued at the next instruction), then stores all state back and returns.
Case body: trap → the raw word (`.inst`). static → the emitter's describe(site) output instantiated exactly:
inline word, or stub words with B-resume / BL-helper fixups resolved locally and helpers emitted after the thunk.
"""
import json, os, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from tools.census.decode import decode  # noqa: E402

# struct hctx offsets (must match harness.c)
OFF_X, OFF_SP, OFF_Q, OFF_NZCV, OFF_FPCR, OFF_FPSR, OFF_REACHED, OFF_HOST_SP = 0, 248, 256, 768, 772, 776, 780, 784
PREF = [9, 10, 11, 12, 13, 14, 15, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 0, 1, 2, 3, 4, 5, 6, 7, 8, 16, 17]


def used_regs(word):
    """Every register number in the word, V registers too: a few spare numbers cost nothing."""
    d = decode(word)
    f = d["fields"] if d else {}
    regs = {f[k] for k in ("rd", "rn", "rm", "ra", "rs", "rt") if isinstance(f.get(k), int)}
    if f.get("op") == "casp":
        regs |= {f["rs"] + 1, f["rt"] + 1}
    return regs


def pick_hr(word, extra=()):
    used = used_regs(word) | set(extra)
    for r in PREF:
        if r not in used:
            return r
    raise SystemExit(f"no free harness register for {word:#x}")


def thunk(label, hr, body_lines, helpers):
    L = []
    a = L.append
    a(f"\t.globl {label}\n\t.p2align 2\n{label}:")
    a("\tsub sp, sp, #176")
    for i, (r1, r2) in enumerate([(19, 20), (21, 22), (23, 24), (25, 26), (27, 28), (29, 30)]):
        a(f"\tstp x{r1}, x{r2}, [sp, #{16 * i}]")
    for i, (r1, r2) in enumerate([(8, 9), (10, 11), (12, 13), (14, 15)]):
        a(f"\tstp d{r1}, d{r2}, [sp, #{96 + 16 * i}]")
    a(f"\tmov x2, sp\n\tstr x2, [x0, #{OFF_HOST_SP}]")
    a(f"\tmov x{hr}, x0")
    a(f"\tldr w1, [x{hr}, #{OFF_NZCV}]\n\tmsr nzcv, x1")
    a(f"\tldr w1, [x{hr}, #{OFF_FPCR}]\n\tmsr fpcr, x1")
    a(f"\tldr w1, [x{hr}, #{OFF_FPSR}]\n\tmsr fpsr, x1")
    for q in range(0, 32, 2):
        a(f"\tldp q{q}, q{q + 1}, [x{hr}, #{OFF_Q + 16 * q}]")
    a(f"\tldr x1, [x{hr}, #{OFF_SP}]\n\tmov sp, x1")
    for r in range(31):
        if r not in (18, hr):
            a(f"\tldr x{r}, [x{hr}, #{OFF_X + 8 * r}]")
    L += body_lines
    a(f"\tstr wzr, [x{hr}, #{OFF_REACHED}]")
    for r in range(31):
        if r not in (18, hr):
            a(f"\tstr x{r}, [x{hr}, #{OFF_X + 8 * r}]")
    t = 1 if hr != 1 else 2
    a(f"\tmov x{t}, sp\n\tstr x{t}, [x{hr}, #{OFF_SP}]")
    a(f"\tmrs x{t}, nzcv\n\tstr w{t}, [x{hr}, #{OFF_NZCV}]")
    a(f"\tmrs x{t}, fpcr\n\tstr w{t}, [x{hr}, #{OFF_FPCR}]")
    a(f"\tmrs x{t}, fpsr\n\tstr w{t}, [x{hr}, #{OFF_FPSR}]")
    for q in range(0, 32, 2):
        a(f"\tstp q{q}, q{q + 1}, [x{hr}, #{OFF_Q + 16 * q}]")
    a(f"\tldr x{t}, [x{hr}, #{OFF_HOST_SP}]\n\tmov sp, x{t}")
    for i, (r1, r2) in enumerate([(19, 20), (21, 22), (23, 24), (25, 26), (27, 28), (29, 30)]):
        a(f"\tldp x{r1}, x{r2}, [sp, #{16 * i}]")
    for i, (r1, r2) in enumerate([(8, 9), (10, 11), (12, 13), (14, 15)]):
        a(f"\tldp d{r1}, d{r2}, [sp, #{96 + 16 * i}]")
    a("\tadd sp, sp, #176\n\tret")
    for name, words in helpers:
        a(f"\t.p2align 2\n{name}:")
        L += [f"\t.inst 0x{w:08x}" for w in words]
    return "\n".join(L) + "\n"


def site_of(v):
    word = int(v["word"], 16)
    d = decode(word)
    return dict(v=1, va="0x100000000", off="0x0", seg="__TEXT", sect="__text", word=v["word"], family=v["family"],
                mnemonic=d["mnemonic"], operands="", fields=d["fields"], kind="code", evidence=["vector:" + v["id"]])


def static_body(v, idx, emitters):
    """Return (body_lines, stub_lines, helpers[(label, words)], rule); body_lines None when not runnable."""
    fam = v["family"]
    if fam == "selftest":  # baseline v8.0 word: identical in both modes
        return [f"\t.inst {v['word']}"], [], [], "native"
    mod = emitters.get("memory" if fam in ("lse", "rcpc", "rcpc2", "pac") else "numeric")
    if mod is None:
        return None, [], [], "emitter unavailable"
    desc = mod.describe(site_of(v))
    act, rule = desc.get("action"), desc.get("rule", "")
    if act == "inline":
        return [f"\t.inst 0x{desc['word']:08x}"], [], [], rule
    if act == "trap":
        return [f"\t.inst {v['word']}"], [], [], "trap:" + rule
    if act == "block":
        return None, [], [], "block:" + rule
    if act != "stub":
        return None, [], [], f"unknown action {act!r}"
    fix = {i: (op, tgt) for i, op, tgt in desc.get("fixups", [])}
    hnames = {n: f"Lh_{idx}_{k}" for k, n in enumerate(sorted(desc.get("helpers", {})))}
    stub = []
    for i, w in enumerate(desc["words"]):
        if i in fix:
            op, tgt = fix[i]
            dest = f"Lresume_{idx}" if tgt == "resume" else hnames[tgt]
            stub.append(f"\t{'b' if op == 'B' else 'bl'} {dest}")
        else:
            stub.append(f"\t.inst 0x{w:08x}")
    # the site becomes B stub; the stub ends with its explicit B resume (site+4)
    body = [f"\tb Lstub_{idx}", f"Lresume_{idx}:"]
    return body, stub, [(hnames[n], desc["helpers"][n]) for n in sorted(hnames)], rule


def litmus_fn(label, role, word_lines, stub, helpers, tag=None):
    """C ABI leaf. writer(x0=&data,x1=&flag,w2=i); reader(x0=&data,x1=&flag) -> (flag<<32)|data. Clobbers x3,x4."""
    L = [f"\t.globl {label}\n\t.p2align 2\n{label}:"]
    if role == "w":
        L += ["\tstr w2, [x0]"] + word_lines + ["\tret"]
    else:
        L += word_lines + ["\tldr w4, [x0]", "\torr x0, x4, x3, lsl #32", "\tret"]
    if stub:
        L += [f"\t.p2align 2\nLstub_{tag}:"] + stub
    for name, words in helpers:
        L += [f"\t.p2align 2\n{name}:"] + [f"\t.inst 0x{w:08x}" for w in words]
    return "\n".join(L) + "\n"


def litmus_static(v, word_hex, fam, tag, emitters):
    """static_body for one litmus word; labels are made unique by tag. Returns (lines, stub, helpers, rule)."""
    fake = dict(v, word=word_hex, family=fam)
    if fam == "selftest":
        return [f"\t.inst {word_hex}"], [], [], "native"
    return static_body(fake, tag, emitters)


def main():
    vec, outdir = sys.argv[1], sys.argv[2]
    use_em = "--emitters" in sys.argv
    emitters = {}
    if use_em:
        for key, modname in (("memory", "tools.memory.emit"), ("numeric", "tools.numeric.emit")):
            try:
                emitters[key] = __import__(modname, fromlist=["describe"])
            except Exception as e:  # noqa: BLE001
                print(f"gen_cases: {modname} unavailable: {e}", file=sys.stderr)
    rows = [json.loads(l) for l in open(vec)]
    kept = []  # post-v8.0 words deliberately present in static code (trap rules); selfcheck demands exactness
    asm = ["\t.text"]
    table = []
    litmus = []
    for idx, v in enumerate(rows):
        if "litmus" in v:
            lm = v["litmus"]
            ent = [v["id"], v["word"], lm["writer"]]
            for role, wh in (("r", v["word"]), ("w", lm["writer"])):
                asm.append(litmus_fn(f"_litmus_{idx}_{role}_t", role, [f"\t.inst {wh}"], [], []))
            syms, rules = [f"litmus_{idx}_r_t", f"litmus_{idx}_w_t"], []
            st = ["0", "0"]
            if use_em:
                ok = True
                parts = []
                for k, (role, wh, fam) in enumerate((("r", v["word"], v["family"]),
                                                     ("w", lm["writer"], lm["writer_family"]))):
                    tag = f"lm{idx}_{role}"
                    body, stub, helpers, rule = litmus_static(v, wh, fam, tag, emitters)
                    rules.append(rule)
                    if body is None:
                        ok = False
                    parts.append((role, body, stub, helpers, tag))
                if ok:
                    for _, body, _, _, _ in parts:
                        kept += [int(l.split()[1], 16) for l in body if l.strip().startswith(".inst")
                                 and decode(int(l.split()[1], 16)) is not None]
                    for role, body, stub, helpers, tag in parts:
                        asm.append(litmus_fn(f"_litmus_{idx}_{role}_s", role, body, stub, helpers, tag))
                    st = [f"litmus_{idx}_r_s", f"litmus_{idx}_w_s"]
            litmus.append((v["id"], int(v["word"], 16), int(lm["writer"], 16), syms, st,
                           "; ".join(rules) or "static not built"))
            continue
        word = int(v["word"], 16)
        hr = pick_hr(word)
        asm.append(thunk(f"_case_trap_{idx}", hr, [f"\t.inst 0x{word:08x}"], []))
        sym, rule = "0", "static not built"
        if use_em:
            body, stub, helpers, rule = static_body(v, idx, emitters)
            if body is not None:
                kept += [int(l.split()[1], 16) for l in body if l.strip().startswith(".inst")
                         and decode(int(l.split()[1], 16)) is not None]
                t = thunk(f"_case_static_{idx}", hr, body, helpers)
                if stub:
                    t += f"\t.p2align 2\nLstub_{idx}:\n" + "\n".join(stub) + "\n"
                asm.append(t)
                sym = f"case_static_{idx}"
        table.append((v["id"], word, hr, f"case_trap_{idx}", sym, rule))
    asm.append("\t.subsections_via_symbols\n")
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "cases.S"), "w") as f:
        f.write("\n".join(asm))
    with open(os.path.join(outdir, "static_kept.json"), "w") as f:
        json.dump(sorted(kept), f)
    with open(os.path.join(outdir, "cases.inc"), "w") as f:
        for _, _, _, t, s, _ in table:
            f.write(f"extern void {t}(void *);\n")
            if s != "0":
                f.write(f"extern void {s}(void *);\n")
        f.write("static const struct case_ent CASES[] = {\n")
        for id_, word, hr, t, s, rule in table:
            f.write(f'  {{{json.dumps(id_)}, 0x{word:08x}u, {hr}, {t}, {s}, {json.dumps(rule)}}},\n')
        f.write("};\n")
        for _, _, _, t, s_, _ in litmus:
            for sym in t + [x for x in s_ if x != "0"]:
                f.write(f"extern uint64_t {sym}(uint32_t *, uint32_t *, uint32_t);\n")
        f.write("static const struct litmus_ent LITMUS[] = {\n")
        for id_, rw, ww, t, s_, rule in litmus:
            f.write(f'  {{{json.dumps(id_)}, 0x{rw:08x}u, 0x{ww:08x}u, {t[0]}, {t[1]}, {s_[0]}, {s_[1]}, '
                    f'{json.dumps(rule)}}},\n')
        f.write('  {NULL, 0, 0, NULL, NULL, NULL, NULL, NULL}\n};\n')
    print(f"gen_cases: {len(table)} cases, static built for {sum(1 for x in table if x[4] != '0')}; "
          f"{len(litmus)} litmus, static built for {sum(1 for x in litmus if x[4][0] != '0')}", file=sys.stderr)


if __name__ == "__main__":
    main()
