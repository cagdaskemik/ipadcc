/* Word -> family classifier used for counters (not for semantics).
 * Mirrors tools/memory/classify.py; tests/memory/test_classify.py keeps them equal.
 * Family ids are part of the stats file format (ipa_stats.h).
 */
#ifndef IPADCC_CLASSIFY_H
#define IPADCC_CLASSIFY_H
#include <stdint.h>

enum ipa_family {
    IPA_FAM_LSE = 0,
    IPA_FAM_RCPC = 1,
    IPA_FAM_RCPC2 = 2,
    IPA_FAM_PAC = 3,
    IPA_FAM_FJCVTZS = 4,
    IPA_FAM_FRINT = 5,
    IPA_FAM_FP16 = 6,
    IPA_FAM_CRC = 7,
    IPA_FAM_DOT = 8,
    IPA_FAM_SHA3 = 9,
    IPA_FAM_SHA512 = 10,
    IPA_FAM_UNKNOWN = 11,
    IPA_NFAM = 12
};

static inline int ipa_family_is_memory(int f) { return f <= IPA_FAM_PAC; }

static inline int ipa_classify(uint32_t w)
{
    /* handled by ipa_memory */
    if ((w & 0x3ffffc00u) == 0x38bfc000u) return IPA_FAM_RCPC;            /* LDAPR{B,H,,} */
    if ((w & 0x3f200c00u) == 0x19000000u) return IPA_FAM_RCPC2;           /* LDAPUR*, STLUR* */
    if ((w & 0x3fa07c00u) == 0x08a07c00u) return IPA_FAM_LSE;             /* CAS{,A,L,AL}{B,H,,} */
    if ((w & 0xbfa07c00u) == 0x08207c00u) return IPA_FAM_LSE;             /* CASP (gated) */
    if ((w & 0x3f200c00u) == 0x38200000u) return IPA_FAM_LSE;             /* LD<op>, SWP, ST64B group */
    if ((w & 0xffff0000u) == 0xdac10000u) return IPA_FAM_PAC;             /* PAC*, AUT*, XPAC* */
    if ((w & 0xff200400u) == 0xf8200400u) return IPA_FAM_PAC;             /* LDRAA/LDRAB */
    if ((w & 0xfe9ff800u) == 0xd61f0800u) return IPA_FAM_PAC;             /* BRA*, BLRA*, RETA*, ERETA* */
    if ((w & 0xfffff800u) == 0xd71f0800u) return IPA_FAM_PAC;             /* BRAA/BRAB (reg modifier) */
    if ((w & 0xfffff800u) == 0xd73f0800u) return IPA_FAM_PAC;             /* BLRAA/BLRAB */
    /* handled by ipa_numeric */
    if ((w & 0xfffffc00u) == 0x1e7e0000u) return IPA_FAM_FJCVTZS;
    if ((w & 0xffbe7c00u) == 0x1e284000u) return IPA_FAM_FRINT;           /* FRINT{32,64}{Z,X} scalar S/D */
    if ((w & 0x9fbfec00u) == 0x0e21e800u) return IPA_FAM_FRINT;           /* FRINT{32,64}{Z,X} vector */
    if ((w & 0x7fe0e000u) == 0x1ac04000u) return IPA_FAM_CRC;             /* CRC32{,C}{B,H,W,X} */
    if ((w & 0x9fe0fc00u) == 0x0e809400u) return IPA_FAM_DOT;             /* {U,S}DOT vector */
    if ((w & 0x9fc0f400u) == 0x0f80e000u) return IPA_FAM_DOT;             /* {U,S}DOT indexed */
    if ((w & 0xffe0fc00u) == 0xce608c00u) return IPA_FAM_SHA3;            /* RAX1 */
    if ((w & 0xffe0f000u) == 0xce608000u) return IPA_FAM_SHA512;          /* SHA512H/H2/SU1 */
    if ((w & 0xfffffc00u) == 0xcec08000u) return IPA_FAM_SHA512;          /* SHA512SU0 */
    if ((w & 0xffc08000u) == 0xce000000u) return IPA_FAM_SHA3;            /* EOR3, BCAX */
    if ((w & 0xffe00000u) == 0xce800000u) return IPA_FAM_SHA3;            /* XAR */
    if ((w & 0xfffe7c00u) == 0x1ee24000u) return IPA_FAM_UNKNOWN;         /* FCVT S/D <- H is ARMv8.0 */
    if ((w & 0x5f200000u) == 0x1e200000u && ((w >> 22) & 3) == 3) return IPA_FAM_FP16; /* scalar FP, ftype=half */
    if ((w & 0x9f60c400u) == 0x0e400400u) return IPA_FAM_FP16;            /* AdvSIMD three-same fp16 */
    if ((w & 0x9f7e0c00u) == 0x0e780800u) return IPA_FAM_FP16;            /* AdvSIMD two-reg misc fp16 */
    if ((w & 0xdf7e0c00u) == 0x5e780800u) return IPA_FAM_FP16;            /* scalar two-reg misc fp16 */
    if ((w & 0xdf60c400u) == 0x5e400400u) return IPA_FAM_FP16;            /* scalar three-same fp16 */
    if ((w & 0x9ff8fc00u) == 0x0f00fc00u) return IPA_FAM_FP16;            /* FMOV Vd.<4H|8H>, #imm */
    return IPA_FAM_UNKNOWN;
}

#endif
