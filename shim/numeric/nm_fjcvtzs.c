/* FJCVTZS Wd, Dn (FEAT_JSCVT): JavaScript ToInt32 of a binary64.
 *
 * Arm ARM FPToFixedJS(op, FPCR, Is64=TRUE):
 *   NaN                    -> result 0, IOC, Z=0
 *   Inf                    -> result 0, IOC, Z=0 (out of range)
 *   finite                 -> truncate toward zero, result = low 32 bits (wrap)
 *       |trunc| out of int32 -> IOC (no IXC), Z=0
 *       else inexact         -> IXC, Z=0
 *       else -0              -> Z=0
 *       else +denormal flushed by FPCR.FZ -> Z=0 (FPUnpack raised IDC)
 *       else                 -> Z=1
 *   Denormal without FZ: value nonzero tiny -> result 0, IXC, Z=0.
 *   Denormal with FZ: treated as zero, IDC, Z=0 for both signs.
 * NZCV = 0:Z:0:0. Wd zero-extends into Xd. FPCR rounding mode is ignored. */
#include "nm_internal.h"

uint32_t ipa_nm_fjcvtzs_core(uint64_t bits, int fz, int *z, uint32_t *flags)
{
    unsigned sign = (unsigned)(bits >> 63);
    unsigned exp = (unsigned)(bits >> 52) & 0x7ffu;
    uint64_t frac = bits & ((1ull << 52) - 1);

    if (exp == 0x7ff) {            /* NaN or infinity */
        *flags |= FPSR_IOC;
        *z = 0;
        return 0;
    }
    if (exp == 0) {
        if (frac == 0) {           /* +0 exact (Z=1); -0 Z=0 */
            *z = !sign;
        } else if (fz) {           /* flushed denormal: IDC, Z=0 */
            *flags |= FPSR_IDC;
            *z = 0;
        } else {                   /* tiny nonzero: truncates to 0, inexact */
            *flags |= FPSR_IXC;
            *z = 0;
        }
        return 0;
    }

    uint64_t m = frac | (1ull << 52);
    int e = (int)exp - 1075;       /* value = m * 2^e */
    uint64_t ip;                   /* |trunc(value)| modulo 2^64 */
    int inexact = 0;
    if (e >= 0) {
        ip = e >= 64 ? 0 : (m << e);
    } else if (e > -64) {
        inexact = (m << (64 + e)) != 0;
        ip = m >> -e;
    } else {
        inexact = 1;
        ip = 0;
    }
    /* exp > 1054 <=> |value| >= 2^32: certainly out of int32 range; below
     * that ip is exact. */
    int ovf = exp > 1054 || ip > (sign ? 0x80000000ull : 0x7fffffffull);
    if (ovf)
        *flags |= FPSR_IOC;
    else if (inexact)
        *flags |= FPSR_IXC;
    *z = !ovf && !inexact;
    return (uint32_t)(sign ? (0 - ip) : ip);
}

int ipa_nm_fjcvtzs(uint32_t w, struct ipa_ctx *c)
{
    if ((w & 0xfffffc00u) != 0x1e7e0000u)
        return 0;
    if (!nm_fpcr_ok(c->fpcr))
        return -1;
    unsigned d = w & 31, n = (w >> 5) & 31;
    uint32_t flags = 0;
    int z;
    uint32_t r = ipa_nm_fjcvtzs_core(nm_q64(c, n, 0), (c->fpcr & FPCR_FZ) != 0, &z, &flags);
    nm_xw(c, d, r);
    nm_set_nzcv(c, z ? NZCV_Z : 0);
    c->fpsr |= flags;
    return 1;
}
