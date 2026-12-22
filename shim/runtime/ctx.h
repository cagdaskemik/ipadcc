/* ipadcc trap interface v1 (docs/FORMATS.md "Trap interface").
 *
 * The SIGILL runtime (shim/runtime/ipa_sigill.c) converts the Darwin signal context
 * into struct ipa_ctx, calls a family handler, then merges the result back.
 *
 *   x[0..30]  general registers (x29 = fp, x30 = lr). Register 31 is not here:
 *             handlers map encoding 31 to sp or to zr themselves.
 *   sp, pc    stack pointer and faulting pc (unslid runtime address).
 *   q[n]      full 128-bit vector registers, byte 0 = least significant byte.
 *   nzcv      PSTATE flags in bits 31..28, every other bit zero on entry.
 *   fpcr/fpsr architectural values.
 *
 * Return values: 1 handled (outputs written), 0 unrecognized, -1 recognized but
 * unsafe (operand value, address, alignment or policy refused). A handler must
 * not mutate *c when it returns 0 or -1 and must never advance pc. The runtime
 * advances pc by 4 and merges x, q, nzcv (bits 31..28 only), fpcr and fpsr.
 *
 * Handlers run inside the SIGILL handler: no malloc, locks, stdio, loader
 * queries, lazily bound calls or native FP operations used as a proxy for the
 * saved FP state.
 */
#ifndef IPADCC_CTX_H
#define IPADCC_CTX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct ipa_ctx {
    uint64_t x[31];
    uint64_t sp;
    uint64_t pc;
    uint8_t q[32][16];
    uint32_t nzcv;
    uint32_t fpcr;
    uint32_t fpsr;
};

#define IPA_HANDLED       1
#define IPA_UNRECOGNIZED  0
#define IPA_UNSAFE      (-1)

#define IPA_NZCV_MASK 0xf0000000u

/* XPACI, LDAPR, LDAPUR/STLUR, single-register LSE (CAS, LD<op>, SWP). */
int ipa_memory(uint32_t word, struct ipa_ctx *c);
/* FJCVTZS, FRINT32/64, FP16, CRC, DOT, SHA3, SHA512. */
int ipa_numeric(uint32_t word, struct ipa_ctx *c);

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(offsetof(struct ipa_ctx, sp) == 248, "ipa_ctx.sp");
_Static_assert(offsetof(struct ipa_ctx, pc) == 256, "ipa_ctx.pc");
_Static_assert(offsetof(struct ipa_ctx, q) == 264, "ipa_ctx.q");
_Static_assert(offsetof(struct ipa_ctx, nzcv) == 776, "ipa_ctx.nzcv");
_Static_assert(offsetof(struct ipa_ctx, fpcr) == 780, "ipa_ctx.fpcr");
_Static_assert(offsetof(struct ipa_ctx, fpsr) == 784, "ipa_ctx.fpsr");
_Static_assert(sizeof(struct ipa_ctx) == 792, "ipa_ctx size");
#endif

#ifdef __cplusplus
}
#endif
#endif
