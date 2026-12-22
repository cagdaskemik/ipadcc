/* FRINT32Z/FRINT32X/FRINT64Z/FRINT64X (FEAT_FRINTTS), scalar S/D and vector
 * 2S/4S/2D.
 *
 * Arm ARM FPRoundIntN(op, FPCR, rounding, intsize):
 *   Z variants round toward zero, X variants use FPCR.RMode.
 *   NaN/Inf, or rounded value outside signed intsize -> result is the floating
 *       value -2^(intsize-1), IOC, and no IXC.
 *   Zero (including an FZ-flushed denormal, which raises IDC) -> same-signed 0.
 *   Otherwise the integral value in the source format, IXC if it differs from
 *       the input. Both Z and X raise IXC on inexact (unlike FRINTZ); this
 *       follows the Arm ARM pseudocode.
 *   Negative values that round to zero give -0.
 * Vector forms apply this per lane and OR the flags; a 64-bit (Q=0) write
 * clears the upper half. Scalar writes clear everything above the element. */
#include "nm_internal.h"

static uint64_t frint_n(uint64_t op, int dbl, int intsize, unsigned rmode, int fz, uint32_t *flags)
{
    const int F = dbl ? 52 : 23;
    const int N = dbl ? 64 : 32;
    const unsigned emax = dbl ? 0x7ffu : 0xffu;
    const int bias = dbl ? 1023 : 127;
    const uint64_t fmask = (1ull << F) - 1;
    uint64_t sbit = 1ull << (N - 1);
    uint64_t sign = (op >> (N - 1)) & 1;
    unsigned exp = (unsigned)(op >> F) & emax;
    uint64_t frac = op & fmask;
    /* -2^(intsize-1) in the source format. */
    uint64_t intmin = sbit | ((uint64_t)(bias + intsize - 1) << F);

    if (exp == emax) {
        *flags |= FPSR_IOC;
        return intmin;
    }
    if (exp == 0) {
        if (frac == 0)
            return op;
        if (fz) {
            *flags |= FPSR_IDC;
            return sign ? sbit : 0;
        }
    }
    uint64_t m = exp ? (frac | (1ull << F)) : frac;
    int e = (int)(exp ? exp : 1) - bias - F; /* value = m * 2^e */
    uint64_t r;
    int inexact = 0;
    if (e >= 0) {
        int ue = (int)exp - bias;           /* m has its leading bit at F */
        if (ue > intsize - 1 || (ue == intsize - 1 && !(sign && frac == 0))) {
            *flags |= FPSR_IOC;
            return intmin;
        }
        return op; /* already integral and in range */
    }
    r = nm_round_mag(m, -e, (int)sign, rmode, &inexact);
    uint64_t lim = 1ull << (intsize - 1);
    if (sign ? r > lim : r >= lim) {
        *flags |= FPSR_IOC;
        return intmin;
    }
    if (inexact)
        *flags |= FPSR_IXC;
    if (r == 0)
        return sign ? sbit : 0;
    /* Re-encode exactly (r < 2^(F+2), always representable here). */
    int p = nm_msb64(r);
    uint64_t mant = p <= F ? (r << (F - p)) : (r >> (p - F));
    return (sign << (N - 1)) | ((uint64_t)(p + bias) << F) | (mant & fmask);
}

int ipa_nm_frint(uint32_t w, struct ipa_ctx *c)
{
    unsigned d = w & 31, n = (w >> 5) & 31;
    int dbl, intsize, x, vec, q = 1;

    if ((w & 0xff3e7c00u) == 0x1e284000u) {
        /* Scalar: 0001 1110 0 ftype(1) 1 0100 op(2) 10000 Rn Rd, ftype 00/01 */
        unsigned ftype = (w >> 22) & 3, op = (w >> 15) & 3;
        if (ftype > 1)
            return 0;
        dbl = ftype == 1;
        intsize = (op & 2) ? 64 : 32;
        x = op & 1;
        vec = 0;
    } else if ((w & 0x9fbfec00u) == 0x0e21e800u) {
        /* Vector: 0 Q U 01110 0 sz 1 0000 1111 o 10 Rn Rd */
        unsigned sz = (w >> 22) & 1;
        q = (w >> 30) & 1;
        if (sz && !q)
            return 0; /* 1D reserved */
        dbl = sz;
        intsize = (w & (1u << 12)) ? 64 : 32;
        x = (w >> 29) & 1;
        vec = 1;
    } else {
        return 0;
    }
    if (!nm_fpcr_ok(c->fpcr))
        return -1;
    unsigned rmode = x ? nm_rmode(c->fpcr) : RM_ZERO;
    int fz = (c->fpcr & FPCR_FZ) != 0;
    uint32_t flags = 0;
    uint64_t lo = nm_q64(c, n, 0), hi = nm_q64(c, n, 1), rlo, rhi = 0;

    if (!vec) {
        rlo = dbl ? frint_n(lo, 1, intsize, rmode, fz, &flags)
                  : frint_n(lo & 0xffffffffu, 0, intsize, rmode, fz, &flags);
    } else if (dbl) {
        rlo = frint_n(lo, 1, intsize, rmode, fz, &flags);
        rhi = frint_n(hi, 1, intsize, rmode, fz, &flags);
    } else {
        rlo = frint_n(lo & 0xffffffffu, 0, intsize, rmode, fz, &flags) |
              frint_n(lo >> 32, 0, intsize, rmode, fz, &flags) << 32;
        if (q)
            rhi = frint_n(hi & 0xffffffffu, 0, intsize, rmode, fz, &flags) |
                  frint_n(hi >> 32, 0, intsize, rmode, fz, &flags) << 32;
    }
    nm_qset(c, d, rlo, rhi);
    c->fpsr |= flags;
    return 1;
}
