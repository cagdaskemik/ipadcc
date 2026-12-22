#!/usr/bin/env python3
"""Post-build check of the harness binary: no compiler-emitted post-v8.0 instruction.

Every word in the harness code sections that the independent decoder (tools.census.decode) claims must be a vector
word (one per trap thunk) or a raw word a static thunk keeps on purpose (trap rule, listed by gen_cases in
static_kept.json). The claimed multiset must equal that exactly: stub/helper code may hold no post-v8.0 word. usage: python3 -m tests.semantic.selfcheck <macho> <vectors.jsonl>
"""
import collections, json, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from tools.census.decode import decode  # noqa: E402
from tools.census.image import Image  # noqa: E402


def main():
    img = Image(sys.argv[1])
    vec = collections.Counter()
    for l in open(sys.argv[2]):
        r = json.loads(l)
        vec[int(r["word"], 16)] += 1
        if "litmus" in r:  # reader word above, writer word here (one trap function each)
            vec[int(r["litmus"]["writer"], 16)] += 1
    kp = os.path.join(os.path.dirname(os.path.abspath(sys.argv[1])), "static_kept.json")
    kept = collections.Counter(json.load(open(kp))) if os.path.exists(kp) else collections.Counter()
    want = vec + kept  # trap thunks carry every vector word; static thunks only their trap-rule words
    claimed = collections.Counter()
    for s in img.code_sections():
        data = img.m[s.offset:s.offset + s.size]
        for (w,) in struct.iter_unpack("<I", data):
            if decode(w) is not None:
                claimed[w] += 1
    if claimed != want:
        extra, miss = claimed - want, want - claimed
        sys.exit(f"selfcheck: FAIL extra(unexpected post-v8.0)={[hex(w) for w in extra]} missing={[hex(w) for w in miss]}")
    print(f"selfcheck: ok, {sum(claimed.values())} post-v8.0 words, {sum(vec.values())} vector words + {sum(kept.values())} static trap-rule words", file=sys.stderr)


if __name__ == "__main__":
    main()
