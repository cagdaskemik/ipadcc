/* Half-precision (FEAT_FP16) moves, selects, compares, sign ops and integer
 * conversions. Covers the census forms (fmov/fcsel/fcmp/fcmeq/fneg/scvtf/
 * ucvtf/fcvtzs on H) plus their regular siblings:
 *
 *   FMOV  Hd,Hn | Hd,#imm | Wd/Xd,Hn | Hd,Wn/Xn | Vd.4H/8H,#imm
 *   FABS/FNEG  Hd,Hn | Vd.4H/8H
 *   FCSEL Hd,Hn,Hm,cond
 *   FCMP/FCMPE Hn,Hm | Hn,#0.0
 *   FCMEQ/FCMGE/FCMGT/FACGE/FACGT  (scalar H and vector 4H/8H, register)
 *   FCMEQ/FCMGE/FCMGT/FCMLE/FCMLT  #0.0 (scalar H and vector)
 *   SCVTF/UCVTF  Hd,Wn/Xn | Hd,Hn | Vd.4H/8H
 *   FCVT{N,P,M,Z,A}{S,U}  Wd/Xd,Hn | Hd,Hn | Vd.4H/8H
 *
 * Semantics per Arm ARM pseudocode (FPUnpack/FPRound/FPToFixed/FixedToFP/
 * FPCompare*). FP16 data-processing ignores FPCR.AHP. FPCR.DN never matters
 * here (no NaN results). FPCR.FZ16 is RES0 on the A9X (no FEAT_FP16), so a
 * saved FPCR with FZ16 set is not a reproducible state: fail closed (-1).
 * Sign ops are bit operations without exceptions. Scalar results clear the
 * rest of the vector register; 64-bit vector results clear the upper half. */
#include "nm_internal.h"

#define H_EXP(h) (((h) >> 10) & 0x1fu)
#define H_FRAC(h) ((h) & 0x3ffu)
#define H_ISNAN(h) (H_EXP(h) == 0x1f && H_FRAC(h) != 0)
#define H_ISSNAN(h) (H_ISNAN(h) && !((h) & 0x200u))

/* ---- rounding an integer magnitude to binary16 (FPRound, exact input) ---- */
static uint16_t int_to_f16(int sign, uint64_t mag, unsigned rmode, uint32_t *flags)
{
    if (mag == 0)
        return 0; /* SCVTF/UCVTF of 0 is +0 */
    int p = nm_msb64(mag);
    uint64_t mant;
    int inexact = 0;
    if (p <= 10) {
        mant = mag << (10 - p);
    } else {
        mant = nm_round_mag(mag, p - 10, sign, rmode, &inexact);
        if (mant == 0x800) {
            mant = 0x400;
            p++;
        }
    }
    uint16_t s = (uint16_t)(sign ? 0x8000u : 0);
    if (p > 15) { /* biased exponent would be >= 31: overflow */
        *flags |= FPSR_OFC | FPSR_IXC;
        int to_inf;
        switch (rmode) {
        case RM_POSINF: to_inf = !sign; break;
        case RM_NEGINF: to_inf = sign; break;
        case RM_ZERO: to_inf = 0; break;
        default: to_inf = 1; break;
        }
        return (uint16_t)(s | (to_inf ? 0x7c00u : 0x7bffu));
    }
    if (inexact)
        *flags |= FPSR_IXC;
    return (uint16_t)(s | ((unsigned)(p + 15) << 10) | (unsigned)(mant & 0x3ffu));
}

/* FixedToFP for an M-bit integer field (fbits = 0). */
static uint16_t cvtf16(uint64_t v, int M, int uns, unsigned rmode, uint32_t *flags)
{
    if (M < 64)
        v &= (1ull << M) - 1;
    if (!uns && (v >> (M - 1)))   /* negative: magnitude = 2^M - v (mod 2^64 for M = 64) */
        return int_to_f16(1, M < 64 ? (1ull << M) - v : 0 - v, rmode, flags);
    return int_to_f16(0, v, rmode, flags);
}

/* FPToFixed(op, 0, unsigned, FPCR, rounding) to an M-bit result
 * (returned zero-extended at M bits). */
static uint64_t f16_to_int(uint16_t h, int M, int uns, unsigned rmode, uint32_t *flags)
{
    int sign = h >> 15;
    unsigned exp = H_EXP(h), frac = H_FRAC(h);
    uint64_t mmask = M == 64 ? ~0ull : ((1ull << M) - 1);
    uint64_t smax = uns ? mmask : (mmask >> 1);            /* max positive */
    uint64_t smin = uns ? 0 : (1ull << (M - 1));           /* |min| for signed */
    uint64_t r;
    int inexact = 0;

    if (exp == 0x1f) {
        *flags |= FPSR_IOC;
        if (frac)
            return 0;                                      /* NaN -> 0 */
        return sign ? (uns ? 0 : smin) : smax;             /* Inf saturates */
    }
    if (exp == 0 && frac == 0)
        return 0;
    uint64_t m = exp ? (frac | 0x400u) : frac;
    int e = (int)(exp ? exp : 1) - 25;                     /* value = m * 2^e */
    if (e >= 0)
        r = m << e;                                        /* <= 65504 */
    else
        r = nm_round_mag(m, -e, sign, rmode, &inexact);
    int ovf = sign ? (uns ? r != 0 : r > smin) : r > smax;
    if (ovf) {
        *flags |= FPSR_IOC;
        return sign ? (uns ? 0 : smin) : smax;
    }
    if (inexact)
        *flags |= FPSR_IXC;
    return (sign ? (0 - r) : r) & mmask;
}

/* ---- comparisons ---- */
/* Totally ordered key for non-NaN halves (+0 == -0). */
static int32_t f16_key(uint16_t h)
{
    int32_t mag = h & 0x7fff;
    return (h & 0x8000) ? -mag : mag;
}

/* FPCompare: returns NZCV nibble in bits 31..28. */
static uint32_t f16_fcmp(uint16_t a, uint16_t b, int signal_all, uint32_t *flags)
{
    if (H_ISNAN(a) || H_ISNAN(b)) {
        if (signal_all || H_ISSNAN(a) || H_ISSNAN(b))
            *flags |= FPSR_IOC;
        return NZCV_C | NZCV_V;
    }
    int32_t ka = f16_key(a), kb = f16_key(b);
    if (ka == kb)
        return NZCV_Z | NZCV_C;
    return ka < kb ? NZCV_N : NZCV_C;
}

enum { CMP_EQ, CMP_GE, CMP_GT };
/* FPCompareEQ/GE/GT: EQ is quiet (IOC on SNaN only), GE/GT signal on any NaN. */
static int f16_cmp(unsigned op, uint16_t a, uint16_t b, uint32_t *flags)
{
    if (H_ISNAN(a) || H_ISNAN(b)) {
        if (op != CMP_EQ || H_ISSNAN(a) || H_ISSNAN(b))
            *flags |= FPSR_IOC;
        return 0;
    }
    int32_t ka = f16_key(a), kb = f16_key(b);
    return op == CMP_EQ ? ka == kb : op == CMP_GE ? ka >= kb : ka > kb;
}

static uint16_t f16_vfp_expand(unsigned imm8)
{
    unsigned a = (imm8 >> 7) & 1, b = (imm8 >> 6) & 1, cd = (imm8 >> 4) & 3, efgh = imm8 & 15;
    return (uint16_t)((a << 15) | ((b ^ 1) << 14) | (b << 13) | (b << 12) | (cd << 10) | (efgh << 6));
}

static inline uint16_t lane16(uint64_t lo, uint64_t hi, unsigned i)
{
    return (uint16_t)((i < 4 ? lo : hi) >> (16 * (i & 3)));
}

/* Instruction kinds decoded below. */
enum {
    K_NONE,
    K_FMOV_REG, K_FABS, K_FNEG, K_FMOV_IMM, K_FCMP, K_FCSEL,
    K_GPR_CVTF, K_GPR_FCVT, K_FMOV_TOGPR, K_FMOV_FROMGPR,
    K_VIMM,
    K_CMP3, K_CMPZ, K_CVTF_V, K_FCVT_V, K_ABSNEG_V,
};

int ipa_nm_fp16(uint32_t w, struct ipa_ctx *c)
{
    unsigned d = w & 31, n = (w >> 5) & 31, m = (w >> 16) & 31;
    unsigned kind = K_NONE;
    unsigned sub = 0, rm = RM_ZERO;
    int uns = 0, q = 1, scalar = 0, sf = 0;

    if ((w & 0x7f200000u) == 0x1e200000u && ((w >> 22) & 3) == 3) {
        /* Scalar FP, ftype = 11 (half). */
        if ((w & 0xfffffc00u) == 0x1ee04000u) kind = K_FMOV_REG;
        else if ((w & 0xfffffc00u) == 0x1ee0c000u) kind = K_FABS;
        else if ((w & 0xfffffc00u) == 0x1ee14000u) kind = K_FNEG;
        else if ((w & 0xffe01fe0u) == 0x1ee01000u) kind = K_FMOV_IMM;
        else if ((w & 0xffe0fc07u) == 0x1ee02000u) {
            kind = K_FCMP;
            sub = (w >> 3) & 3; /* bit0: compare with zero, bit1: FCMPE */
            if ((sub & 1) && m != 0)
                return 0;       /* zero form requires Rm == 00000 */
        } else if ((w & 0xffe00c00u) == 0x1ee00c00u) {
            kind = K_FCSEL;
            sub = (w >> 12) & 15;
        }
        if (kind == K_NONE && (w & 0x7f20fc00u) == 0x1e200000u) {
            /* sf 0 0 11110 11 1 rmode(2) opcode(3) 000000 Rn Rd */
            unsigned rmode2 = (w >> 19) & 3, opc = (w >> 16) & 7;
            sf = (w >> 31) & 1;
            if (opc == 2 || opc == 3) {
                if (rmode2 != 0)
                    return 0;
                kind = K_GPR_CVTF;
                uns = opc == 3;
            } else if (opc == 6 || opc == 7) {
                if (rmode2 != 0)
                    return 0;
                kind = opc == 6 ? K_FMOV_TOGPR : K_FMOV_FROMGPR;
            } else if (opc <= 1) {
                kind = K_GPR_FCVT;
                uns = opc;
                rm = rmode2 == 0 ? RM_TIEEVEN : rmode2 == 1 ? RM_POSINF : rmode2 == 2 ? RM_NEGINF : RM_ZERO;
            } else if (opc == 4 || opc == 5) {
                if (rmode2 != 0)
                    return 0;
                kind = K_GPR_FCVT;
                uns = opc == 5;
                rm = RM_TIEAWAY;
            }
        }
    } else if ((w & 0xbff8fc00u) == 0x0f00fc00u) {
        kind = K_VIMM; /* FMOV Vd.4H/8H, #imm (op=0, cmode=1111, o2=1) */
        q = (w >> 30) & 1;
    } else if ((w & 0x9f60c400u) == 0x0e400400u || (w & 0xdf60c400u) == 0x5e400400u) {
        /* Three-same FP16: 0 Q U 01110 a 10 Rm 00 opc 1 Rn Rd (vector)
         *                  01 U 11110 a 10 Rm 00 opc 1 Rn Rd (scalar) */
        unsigned u = (w >> 29) & 1, a = (w >> 23) & 1, opc = (w >> 11) & 7;
        scalar = (w >> 28) & 1;
        q = scalar ? 1 : (w >> 30) & 1;
        if (opc == 4) {
            if (!u && !a) sub = 0;        /* FCMEQ */
            else if (u && !a) sub = 1;    /* FCMGE */
            else if (u && a) sub = 2;     /* FCMGT */
            else return 0;
        } else if (opc == 5 && u) {
            sub = a ? 4 : 3;              /* FACGT : FACGE */
        } else {
            return 0;
        }
        kind = K_CMP3;
    } else if ((w & 0x9f7e0c00u) == 0x0e780800u || (w & 0xdf7e0c00u) == 0x5e780800u) {
        /* Two-reg misc FP16: 0 Q U 01110 a 1111 00 opcode 10 Rn Rd (vector)
         *                    01 U 11110 a 1111 00 opcode 10 Rn Rd (scalar) */
        unsigned u = (w >> 29) & 1, a = (w >> 23) & 1, opc = (w >> 12) & 31;
        scalar = (w >> 28) & 1;
        q = scalar ? 1 : (w >> 30) & 1;
        uns = u;
        if (a && opc >= 12 && opc <= 14) {
            /* FCMGT/FCMEQ/FCMLT #0 (u=0), FCMGE/FCMLE #0 (u=1) */
            if (u && opc == 14)
                return 0;
            kind = K_CMPZ;
            sub = u ? (opc == 12 ? 1 : 3) : (opc == 12 ? 2 : opc == 13 ? 0 : 4);
            /* sub: 0 EQ, 1 GE, 2 GT, 3 LE, 4 LT */
        } else if (a && opc == 15 && !scalar) {
            kind = K_ABSNEG_V;
            sub = u; /* 0 FABS, 1 FNEG */
        } else if (!a && opc == 29) {
            kind = K_CVTF_V;
        } else if (opc >= 26 && opc <= 28 && !(a && opc == 28)) {
            kind = K_FCVT_V;
            if (!a)
                rm = opc == 26 ? RM_TIEEVEN : opc == 27 ? RM_NEGINF : RM_TIEAWAY;
            else
                rm = opc == 26 ? RM_POSINF : RM_ZERO;
        } else {
            return 0;
        }
    }
    if (kind == K_NONE)
        return 0;

    uint32_t fpcr = c->fpcr;
    if (!nm_fpcr_ok(fpcr) || (fpcr & FPCR_FZ16))
        return -1;
    unsigned fprm = nm_rmode(fpcr);
    uint32_t flags = 0;
    uint64_t nlo = nm_q64(c, n, 0), nhi = nm_q64(c, n, 1);
    uint16_t hn = (uint16_t)nlo, hm = (uint16_t)nm_q64(c, m, 0);
    unsigned lanes = scalar ? 1 : (q ? 8 : 4);
    uint64_t rlo = 0, rhi = 0;

    switch (kind) {
    case K_FMOV_REG: nm_qset(c, d, hn, 0); return 1;
    case K_FABS: nm_qset(c, d, hn & 0x7fffu, 0); return 1;
    case K_FNEG: nm_qset(c, d, hn ^ 0x8000u, 0); return 1;
    case K_FMOV_IMM: nm_qset(c, d, f16_vfp_expand((w >> 13) & 0xff), 0); return 1;
    case K_FCSEL:
        nm_qset(c, d, nm_cond(sub, c->nzcv) ? hn : hm, 0);
        return 1;
    case K_FCMP: {
        uint32_t nz = f16_fcmp(hn, (sub & 1) ? 0 : hm, (sub & 2) != 0, &flags);
        nm_set_nzcv(c, nz);
        c->fpsr |= flags;
        return 1;
    }
    case K_FMOV_TOGPR:
        nm_xw(c, d, hn);
        return 1;
    case K_FMOV_FROMGPR:
        nm_qset(c, d, nm_xr(c, n) & 0xffffu, 0);
        return 1;
    case K_GPR_CVTF: {
        uint16_t r = cvtf16(nm_xr(c, n), sf ? 64 : 32, uns, fprm, &flags);
        nm_qset(c, d, r, 0);
        c->fpsr |= flags;
        return 1;
    }
    case K_GPR_FCVT: {
        uint64_t r = f16_to_int(hn, sf ? 64 : 32, uns, rm, &flags);
        nm_xw(c, d, r);
        c->fpsr |= flags;
        return 1;
    }
    case K_VIMM: {
        uint16_t h = f16_vfp_expand(((w >> 11) & 0xe0u) | ((w >> 5) & 0x1fu));
        uint64_t rep = (uint64_t)h * 0x0001000100010001ull;
        nm_qset(c, d, rep, q ? rep : 0);
        return 1;
    }
    default:
        break;
    }

    /* Lane-wise kinds (scalar SIMD uses lane 0 only). */
    uint64_t mlo = nm_q64(c, m, 0), mhi = nm_q64(c, m, 1);
    for (unsigned i = 0; i < lanes; i++) {
        uint16_t a = lane16(nlo, nhi, i), b = lane16(mlo, mhi, i), r = 0;
        switch (kind) {
        case K_CMP3:
            if (sub >= 3) {
                a &= 0x7fffu; /* FPAbs */
                b &= 0x7fffu;
            }
            r = f16_cmp(sub == 0 ? CMP_EQ : (sub == 1 || sub == 3) ? CMP_GE : CMP_GT, a, b, &flags) ? 0xffffu : 0;
            break;
        case K_CMPZ: {
            int t;
            switch (sub) {
            case 0: t = f16_cmp(CMP_EQ, a, 0, &flags); break;
            case 1: t = f16_cmp(CMP_GE, a, 0, &flags); break;
            case 2: t = f16_cmp(CMP_GT, a, 0, &flags); break;
            case 3: t = f16_cmp(CMP_GE, 0, a, &flags); break;
            default: t = f16_cmp(CMP_GT, 0, a, &flags); break;
            }
            r = t ? 0xffffu : 0;
            break;
        }
        case K_ABSNEG_V:
            r = sub ? (uint16_t)(a ^ 0x8000u) : (uint16_t)(a & 0x7fffu);
            break;
        case K_CVTF_V:
            r = cvtf16(a, 16, uns, fprm, &flags);
            break;
        case K_FCVT_V:
            r = (uint16_t)f16_to_int(a, 16, uns, rm, &flags);
            break;
        default:
            return 0;
        }
        if (i < 4)
            rlo |= (uint64_t)r << (16 * i);
        else
            rhi |= (uint64_t)r << (16 * (i - 4));
    }
    nm_qset(c, d, rlo, rhi);
    c->fpsr |= flags;
    return 1;
}
