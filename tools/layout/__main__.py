"""python3 -m tools.layout {plan|apply|verify} RUNDIR"""
import json
import sys

from . import stages
from .islands import PlacementError


def main(argv):
    if len(argv) != 2 or argv[0] not in ("plan", "apply", "verify"):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        res = getattr(stages, argv[0])(argv[1])
    except (stages.StageError, PlacementError, ValueError, OSError) as e:
        print(f"layout {argv[0]}: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    print(json.dumps({k: v for k, v in res.items() if k != "allocator_usage"}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
