/* Numeric/SIMD trap semantics: internal helpers.
 *
 * Every handler operates only on the saved context (struct ipa_ctx). No native
 * floating-point operations, no heap, no libc calls, no locks: all arithmetic
 * is integer arithmetic on raw bit patterns, so the handler is signal-safe and
 * its results do not depend on the handler thread's own FPCR/FPSR.
 *
 * Return convention (docs/FORMATS.md): 1 handled, 0 unrecognized, -1 unsafe.
 * Handlers fully decode and compute into locals first; the context is mutated
 * only after the point of no return, so 0/-1 never leave partial writes.
 * PC is never touched here. */
#ifndef IPA_NM_INTERNAL_H
#define IPA_NM_INTERNAL_H

#include <stdint.h>
#include "runtime/ctx.h"

#define NM_HIDDEN __attribute__((visibility("hidden")))

/* FPSR cumulative exception bits. */
#define FPSR_IOC (1u << 0)
#define FPSR_DZC (1u << 1)
#define FPSR_OFC (1u << 2)
#define FPSR_UFC (1u << 3)
#define FPSR_IXC (1u << 4)
#define FPSR_IDC (1u << 7)

/* FPCR fields (AArch64). */
#define FPCR_FZ16  (1u << 19)
#define FPCR_RMODE_SHIFT 22
#define FPCR_FZ    (1u << 24)
#define FPCR_DN    (1u << 25)
#define FPCR_AHP   (1u << 26)
/* Exception trap enables: IOE DZE OFE UFE IXE IDE. Not implemented on Apple
 * cores (RAZ/WI), so a saved FPCR with any of them set is not a state we can
 * reproduce: fail closed. */
#define FPCR_TRAPS ((1u << 8) | (1u << 9) | (1u << 10) | (1u << 11) | (1u << 12) | (1u << 15))
/* Bits whose value we model (all others must be zero). */
#define FPCR_MODELLED (FPCR_AHP | FPCR_DN | FPCR_FZ | (3u << FPCR_RMODE_SHIFT) | FPCR_FZ16)

/* Rounding modes: architectural FPCR.RMode encoding plus internal TIEAWAY. */
enum { RM_TIEEVEN = 0, RM_POSINF = 1, RM_NEGINF = 2, RM_ZERO = 3, RM_TIEAWAY = 4 };

#define NZCV_N 0x80000000u
#define NZCV_Z 0x40000000u
#define NZCV_C 0x20000000u
#define NZCV_V 0x10000000u

/* 1 when the saved FPCR only uses modelled, reproducible controls. */
static inline int nm_fpcr_ok(uint32_t fpcr)
{
    return (fpcr & ~FPCR_MODELLED) == 0;
}

static inline unsigned nm_rmode(uint32_t fpcr)
{
    return (fpcr >> FPCR_RMODE_SHIFT) & 3u;
}

/* Q register access, bytes little-endian (low lane first). */
static inline uint64_t nm_q64(const struct ipa_ctx *c, unsigned r, unsigned half)
{
    const uint8_t *p = c->q[r] + 8 * half;
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--)
        v = (v << 8) | p[i];
    return v;
}

static inline void nm_qset(struct ipa_ctx *c, unsigned r, uint64_t lo, uint64_t hi)
{
    uint8_t *p = c->q[r];
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)(lo >> (8 * i));
        p[8 + i] = (uint8_t)(hi >> (8 * i));
    }
}

/* General register read with register 31 = zero register. */
static inline uint64_t nm_xr(const struct ipa_ctx *c, unsigned r)
{
    return r == 31 ? 0 : c->x[r];
}

/* General register write with register 31 = discard. */
static inline void nm_xw(struct ipa_ctx *c, unsigned r, uint64_t v)
{
    if (r != 31)
        c->x[r] = v;
}

static inline void nm_set_nzcv(struct ipa_ctx *c, uint32_t flags4)
{
    c->nzcv = (c->nzcv & 0x0fffffffu) | (flags4 & 0xf0000000u);
}

static inline int nm_msb64(uint64_t v) /* v != 0 */
{
    return 63 - __builtin_clzll(v);
}

/* ConditionHolds(cond) on an NZCV word (bits 31..28). */
static inline int nm_cond(unsigned cond, uint32_t nzcv)
{
    int n = !!(nzcv & NZCV_N), z = !!(nzcv & NZCV_Z), cc = !!(nzcv & NZCV_C), v = !!(nzcv & NZCV_V);
    int r;
    switch (cond >> 1) {
    case 0: r = z; break;
    case 1: r = cc; break;
    case 2: r = n; break;
    case 3: r = v; break;
    case 4: r = cc && !z; break;
    case 5: r = n == v; break;
    case 6: r = (n == v) && !z; break;
    default: r = 1; break;
    }
    if ((cond & 1) && cond != 15)
        r = !r;
    return r;
}

/* Round a non-negative magnitude m * 2^-sh (sh >= 0) to an integer under rmode,
 * where sign says whether the real value is negative (for directed modes).
 * Sets *inexact when the discarded part is nonzero. Exact for any sh. */
static inline uint64_t nm_round_mag(uint64_t m, int sh, int sign, unsigned rmode, int *inexact)
{
    uint64_t ip, rem, half;
    int hi_set, lo_set; /* rem vs half: hi_set = rem >= half, lo_set = rem has bits below half */
    if (sh == 0) {
        *inexact = 0;
        return m;
    }
    if (sh >= 65) {
        ip = 0;
        hi_set = 0;
        lo_set = m != 0;
    } else if (sh == 64) {
        ip = 0;
        hi_set = (int)(m >> 63);
        lo_set = (m << 1) != 0;
    } else {
        ip = m >> sh;
        rem = m & ((1ull << sh) - 1);
        half = 1ull << (sh - 1);
        hi_set = (rem & half) != 0;
        lo_set = (rem & (half - 1)) != 0;
    }
    *inexact = hi_set || lo_set;
    int up = 0;
    switch (rmode) {
    case RM_TIEEVEN: up = hi_set && (lo_set || (ip & 1)); break;
    case RM_TIEAWAY: up = hi_set; break;
    case RM_POSINF: up = !sign && *inexact; break;
    case RM_NEGINF: up = sign && *inexact; break;
    default: up = 0; break;
    }
    return ip + (uint64_t)up;
}

/* Family handlers. */
NM_HIDDEN int ipa_nm_fjcvtzs(uint32_t w, struct ipa_ctx *c);
NM_HIDDEN int ipa_nm_frint(uint32_t w, struct ipa_ctx *c);
NM_HIDDEN int ipa_nm_fp16(uint32_t w, struct ipa_ctx *c);
NM_HIDDEN int ipa_nm_crc(uint32_t w, struct ipa_ctx *c);
NM_HIDDEN int ipa_nm_dot(uint32_t w, struct ipa_ctx *c);
NM_HIDDEN int ipa_nm_sha3(uint32_t w, struct ipa_ctx *c);
NM_HIDDEN int ipa_nm_sha512(uint32_t w, struct ipa_ctx *c);

/* Pure FJCVTZS core, shared with tests: returns low-32 result, sets *z and ORs
 * FPSR bits into *flags. fz = FPCR.FZ. */
NM_HIDDEN uint32_t ipa_nm_fjcvtzs_core(uint64_t bits, int fz, int *z, uint32_t *flags);

#endif
