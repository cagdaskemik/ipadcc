/* int ipa_numeric(uint32_t word, struct ipa_ctx *c).
 * Recognizes the numeric/SIMD families listed in docs/FORMATS.md (fjcvtzs,
 * frint, fp16, crc, dot, sha3, sha512) and emulates them on the saved context.
 * 1 handled, 0 unrecognized, -1 unsafe (recognized but in a mode we cannot
 * reproduce exactly, e.g. FP exception traps enabled). Never touches pc. */
#include "nm_internal.h"

int ipa_numeric(uint32_t w, struct ipa_ctx *c)
{
    int r;
    /* Hot path first: FJCVTZS dominates (27,783 census sites, AOT). */
    if ((w & 0xfffffc00u) == 0x1e7e0000u)
        return ipa_nm_fjcvtzs(w, c);
    if ((r = ipa_nm_fp16(w, c)) != 0)
        return r;
    if ((r = ipa_nm_frint(w, c)) != 0)
        return r;
    if ((r = ipa_nm_crc(w, c)) != 0)
        return r;
    if ((r = ipa_nm_dot(w, c)) != 0)
        return r;
    if ((r = ipa_nm_sha3(w, c)) != 0)
        return r;
    return ipa_nm_sha512(w, c);
}
