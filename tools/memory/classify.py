"""Word -> instruction family.

A second implementation of shim/runtime/ipa_classify.h, kept separate on purpose: the emitter and the
handler's counters must agree on every word, and tests/memory/test_classify.py compares them.
"""

FAMILIES = ["lse", "rcpc", "rcpc2", "pac", "fjcvtzs", "frint", "fp16", "crc",
            "dot", "sha3", "sha512", "unknown"]
SOURCES = ["text", "jsc", "aot", "aot_copy", "jit", "foreign", "unknown"]
MEMORY_FAMILIES = {"lse", "rcpc", "rcpc2", "pac"}

# (mask, value, family) checked in order; a None family means "ARMv8.0, unknown".
_RULES = [
    (0x3ffffc00, 0x38bfc000, "rcpc"),
    (0x3f200c00, 0x19000000, "rcpc2"),
    (0x3fa07c00, 0x08a07c00, "lse"),
    (0xbfa07c00, 0x08207c00, "lse"),
    (0x3f200c00, 0x38200000, "lse"),
    (0xffff0000, 0xdac10000, "pac"),
    (0xff200400, 0xf8200400, "pac"),
    (0xfe9ff800, 0xd61f0800, "pac"),
    (0xfffff800, 0xd71f0800, "pac"),
    (0xfffff800, 0xd73f0800, "pac"),
    (0xfffffc00, 0x1e7e0000, "fjcvtzs"),
    (0xffbe7c00, 0x1e284000, "frint"),
    (0x9fbfec00, 0x0e21e800, "frint"),
    (0x7fe0e000, 0x1ac04000, "crc"),
    (0x9fe0fc00, 0x0e809400, "dot"),
    (0x9fc0f400, 0x0f80e000, "dot"),
    (0xffe0fc00, 0xce608c00, "sha3"),
    (0xffe0f000, 0xce608000, "sha512"),
    (0xfffffc00, 0xcec08000, "sha512"),
    (0xffc08000, 0xce000000, "sha3"),
    (0xffe00000, 0xce800000, "sha3"),
    (0xfffe7c00, 0x1ee24000, None),
]
_FP16_RULES = [
    (0x9f60c400, 0x0e400400),
    (0x9f7e0c00, 0x0e780800),
    (0xdf7e0c00, 0x5e780800),
    (0xdf60c400, 0x5e400400),
    (0x9ff8fc00, 0x0f00fc00),
]


def classify(word: int) -> str:
    w = word & 0xffffffff
    for mask, value, fam in _RULES:
        if w & mask == value:
            return fam or "unknown"
    if w & 0x5f200000 == 0x1e200000 and (w >> 22) & 3 == 3:
        return "fp16"
    for mask, value in _FP16_RULES:
        if w & mask == value:
            return "fp16"
    return "unknown"

