"""python3 -m tools.census build "$R" [--raw TSV]     (default: fresh strict oracle scan)
python3 -m tools.census verify "$R" "$R/claude"

Caller holds the box lock for build --scan and verify (only the outermost driver locks).
Exit 0 only when every check passes; diagnostics go to census.json / stderr.
"""
import argparse, json, sys


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tools.census", description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build"); b.add_argument("R"); g = b.add_mutually_exclusive_group()
    g.add_argument("--raw", help="saved raw TSV (probe mode only), reconciled against pristine")
    g.add_argument("--scan", action="store_true", help="fresh strict llvm-mc oracle scan (the default)")
    v = sub.add_parser("verify"); v.add_argument("R"); v.add_argument("signed")
    v.add_argument("--no-scan", action="store_true", help="skip the fresh oracle scan (diagnostic only, never promotes)")
    args = ap.parse_args(argv)
    log = lambda *x: print(*x, file=sys.stderr, flush=True)
    if args.cmd == "build":
        from .build import build, BuildError
        try:
            c = build(args.R, raw_src=args.raw, scan=True if args.scan else None, log=log)
        except (BuildError, ValueError, OSError) as e:
            log(f"census build: FAIL: {e}"); return 2
        log(json.dumps(c["totals"]), "ok" if c["ok"] else f"FAIL ({len(c['diagnostics'])} diagnostics)")
        for d in c["diagnostics"][:50]:
            log("  " + d)
        return 0 if c["ok"] else 1
    if args.cmd == "verify":
        from .verify import verify
        return verify(args.R, args.signed, log=log, scan=not args.no_scan)


if __name__ == "__main__":
    sys.exit(main())
