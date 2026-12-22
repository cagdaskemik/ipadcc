/* Internal decoder interface for ipa_memory, exposed for unit tests and for the emitter parity check (tools/memory/decode.py).
 */
#ifndef IPADCC_MEMORY_H
#define IPADCC_MEMORY_H
#include <stdint.h>
#include "ctx.h"

enum ipa_mem_kind {
    IPA_MK_NONE = 0,
    IPA_MK_XPACI,   /* XPACI Xd */
    IPA_MK_LDAPR,   /* LDAPR{B,H} Wt / LDAPR Xt, [Xn|SP] */
    IPA_MK_LDAPUR,  /* LDAPUR{,B,H,SB,SH,SW} Rt, [Xn|SP, #imm9] */
    IPA_MK_STLUR,   /* STLUR{,B,H} Rt, [Xn|SP, #imm9] */
    IPA_MK_RMW,     /* LD<op>{A}{L}{B,H} Rs, Rt, [Xn|SP] and SWP */
    IPA_MK_CAS      /* CAS{A}{L}{B,H} Rs, Rt, [Xn|SP] */
};

enum ipa_mem_op {
    IPA_OP_ADD = 0, IPA_OP_CLR, IPA_OP_EOR, IPA_OP_SET,
    IPA_OP_SMAX, IPA_OP_SMIN, IPA_OP_UMAX, IPA_OP_UMIN,
    IPA_OP_SWP, IPA_OP_NONE
};

/* bit 0 = acquire, bit 1 = release */
enum ipa_mem_order { IPA_ORD_NONE = 0, IPA_ORD_A = 1, IPA_ORD_L = 2, IPA_ORD_AL = 3 };

struct ipa_mem_insn {
    uint8_t kind;    /* enum ipa_mem_kind */
    uint8_t size;    /* access size in bytes: 1, 2, 4, 8 (0 for XPACI) */
    uint8_t op;      /* enum ipa_mem_op for RMW */
    uint8_t order;   /* enum ipa_mem_order: architectural ordering of the word */
    uint8_t rn, rt, rs;
    uint8_t sext;    /* 0 zero-extend, 32 or 64: sign-extend loaded value to that width */
    uint8_t dst64;   /* destination written as X (1) or W (0) */
    int16_t imm;     /* signed byte offset (LDAPUR/STLUR) */
};

/* 1 = decoded, 0 = not a supported form. Pure function. */
int ipa_memory_decode(uint32_t word, struct ipa_mem_insn *d);

/* Lowest address the handler will dereference. Below this ipa_memory returns -1.
 * On iOS arm64 the 4 GiB __PAGEZERO makes [0, 4 GiB) unmapped for the main image. */
#if defined(__APPLE__) && defined(__aarch64__)
#define IPA_MEM_MIN_ADDR 0x100000000ull
#else
#define IPA_MEM_MIN_ADDR 0x10000ull
#endif
/* Highest canonical user address + 1 (47-bit user VA on Darwin arm64). Tagged or
 * non-canonical addresses are refused. */
#define IPA_MEM_LIMIT_ADDR 0x0000800000000000ull
/* Darwin arm64 red zone below SP (bytes). */
#define IPA_RED_ZONE 128

#endif
