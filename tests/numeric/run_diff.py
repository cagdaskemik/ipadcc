"""Three-way differential test: C handler (host) vs ASL reference vs QEMU.

    python3 -m tests.numeric.run_diff [family ...] [--out FILE]

Policy:
  * C vs reference must agree exactly on rc and on the whole state.
  * rc 0/-1 must leave the state bit-identical to the input.
  * C vs QEMU (Unicorn 2.1, QEMU 5.0 'max') is compared for rc==1. Any
    disagreement is printed with the case; ones matching a documented QEMU
    deviation are counted separately (KNOWN_QEMU) and never hidden.
Exit status 1 on any C/reference mismatch, untouched-state violation or
unexplained QEMU mismatch. No case is skipped silently: unavailable QEMU is
reported and fails unless --no-qemu is given explicitly.
"""
import argparse
import json
import sys

from tests.numeric import cases, ref
from tests.numeric.ctxio import HAVE_UC, HostRunner, UcRunner, copy_state, diff_state

GENS = {
    "fjcvtzs": cases.gen_fjcvtzs,
    "frint": cases.gen_frint,
    "fp16": cases.gen_fp16,
    "int": cases.gen_int,
}


def known_qemu(cid, word, st, c_out, q_out):
    """Return a label if the C/QEMU difference matches a documented QEMU 5.0
    deviation from the Arm ARM pseudocode, else None."""
    # QEMU 5.0 HELPER(fjcvtzs): with FPCR.FZ a positive denormal input returns
    # Z=1 (it only uses the sign); ASL FPToFixedJS has the explicit clause
    # "sign == '0' && value == 0.0 && !IsZero(op<51:0>) => Z = '0'".
    if word & 0xFFFFFC00 == 0x1E7E0000 and st["fpcr"] & (1 << 24):
        n = word >> 5 & 31
        b = st["q"][n] & ((1 << 64) - 1)
        if b >> 52 == 0 and b & ((1 << 52) - 1):
            only = diff_state(c_out, q_out)
            if all(x.startswith("nzcv") for x in only):
                return "qemu5-fjcvtzs-fz-posdenorm-Z"
    return None


def norm_q(s):
    s = copy_state(s)
    s["fpsr"] &= 0x0800009F
    return s


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("families", nargs="*", default=list(GENS))
    ap.add_argument("--no-qemu", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args(argv)
    if not HAVE_UC and not args.no_qemu:
        print("FAIL: unicorn unavailable; rerun with the venv python or pass --no-qemu explicitly")
        return 1
    host = HostRunner()
    uc = UcRunner("max") if not args.no_qemu else None
    bad = 0
    summary = {}
    out = open(args.out, "w") if args.out else None
    for fam in args.families:
        items = list(GENS[fam]())
        if args.limit:
            items = items[: args.limit]
        res = host.run_many([(w, s) for _, w, s in items])
        st = {"cases": len(items), "handled": 0, "rc0": 0, "rcm1": 0, "ref_mismatch": 0,
              "untouched_violation": 0, "qemu_mismatch": 0, "qemu_known": {}}
        shown = 0
        for (cid, w, s), (rc, c_out) in zip(items, res):
            rrc, r_out = ref.step(w, s)
            row = {"v": 1, "id": cid, "word": "0x%08x" % w, "rc": rc}
            if rc != 1:
                st["rc0" if rc == 0 else "rcm1"] += 1
                if diff_state(c_out, s):
                    st["untouched_violation"] += 1
                    bad += 1
                    print("UNTOUCHED VIOLATION", cid, hex(w), diff_state(c_out, s)[:4])
            else:
                st["handled"] += 1
            if rrc != rc or (rc == 1 and diff_state(c_out, r_out)):
                st["ref_mismatch"] += 1
                bad += 1
                if shown < 12:
                    shown += 1
                    print("REF MISMATCH", cid, "%#010x" % w, "rc", rc, "ref", rrc, diff_state(c_out, r_out)[:6])
            if rc == 1 and uc is not None:
                try:
                    q_out = uc.run_insn(w, s)
                except Exception as e:  # noqa: BLE001
                    q_out = None
                    print("QEMU ERROR", cid, hex(w), e)
                if q_out is None or diff_state(norm_q(c_out), norm_q(q_out)):
                    lab = known_qemu(cid, w, s, norm_q(c_out), norm_q(q_out)) if q_out else None
                    if lab:
                        st["qemu_known"][lab] = st["qemu_known"].get(lab, 0) + 1
                        row["qemu_known"] = lab
                    else:
                        st["qemu_mismatch"] += 1
                        bad += 1
                        if shown < 24:
                            shown += 1
                            print("QEMU MISMATCH", cid, "%#010x" % w, "fpcr %#x" % s["fpcr"],
                                  diff_state(norm_q(c_out), norm_q(q_out))[:6] if q_out else "-")
            if out:
                out.write(json.dumps(row) + "\n")
        summary[fam] = st
        print(fam, json.dumps(st))
    host.close()
    if out:
        out.close()
    print("RESULT", "PASS" if bad == 0 else "FAIL (%d)" % bad)
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
