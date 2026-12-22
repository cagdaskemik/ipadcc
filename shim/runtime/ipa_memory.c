/* ipa_memory: trap emulation of XPACI, RCpc, RCpc2 and single-register LSE
 * on an ARMv8.0 core (A9X). Interface: docs/FORMATS.md "Trap interface".
 *
 * Every atomic is executed with width-specific ARMv8.0 exclusives (LDXR/LDAXR,
 * STXR/STLXR) or LDAR/STLR, written in inline assembly so the compiler cannot
 * substitute LSE, outlined helpers or stack traffic inside an exclusive pair.
 * Ordering is never weaker than the encoded word:
 *   LDAPR/LDAPUR  -> LDAR   (RCsc acquire, stronger than RCpc)
 *   STLUR         -> STLR
 *   <op>A         -> LDAXR, <op>L -> STLXR, <op>AL -> both.
 *   Discard-result LD<op>A (Rt = zr) keeps acquire (stronger than required).
 * Inputs (address, operand, expected, desired) are snapshotted before any write,
 * so every register alias of Rs, Rt and Rn behaves architecturally.
 *
 * Refusals (-1, no mutation): SP-based LDAPUR/STLUR more than 128 bytes below
 * SP (outside the Darwin red zone the kernel's signal frame and this handler's
 * frame live there when no alternate stack is in use; native code cannot rely
 * on that memory either), address below IPA_MEM_MIN_ADDR, tagged or above
 * the 47-bit user range, misaligned for the access size (all of these forms
 * require natural alignment without FEAT_LSE2), XPACI on a value with any of
 * bits 63..47 set (possibly signed or tagged: stripping cannot be proved).
 * Unsupported (0): XPACD, PAC/AUT, authenticated branches and loads, CASP,
 * ST64B/LD64B and every unallocated encoding in these groups.
 *
 * On a host build (not aarch64) the atomics use compiler __atomic builtins so
 * the decoder and the register semantics can be unit tested without an iPad.
 */
#include "ipa_memory.h"

#ifndef __aarch64__
#define IPA_HOST_BACKEND 1
#endif

int ipa_memory_decode(uint32_t w, struct ipa_mem_insn *d)
{
    struct ipa_mem_insn z = {0};
    *d = z;
    d->op = IPA_OP_NONE;
    d->rt = (uint8_t)(w & 31);
    d->rn = (uint8_t)((w >> 5) & 31);
    d->rs = (uint8_t)((w >> 16) & 31);

    if ((w & 0xffffffe0u) == 0xdac143e0u) {          /* XPACI Xd */
        d->kind = IPA_MK_XPACI;
        d->dst64 = 1;
        d->rn = d->rs = 0;
        return 1;
    }
    unsigned size = 1u << (w >> 30);
    if ((w & 0x3ffffc00u) == 0x38bfc000u) {          /* LDAPR */
        d->kind = IPA_MK_LDAPR;
        d->size = (uint8_t)size;
        d->order = IPA_ORD_A;
        d->dst64 = size == 8;
        d->rs = 0;
        return 1;
    }
    if ((w & 0x3f200c00u) == 0x19000000u) {          /* LDAPUR / STLUR */
        unsigned opc = (w >> 22) & 3;
        int32_t imm = (int32_t)((w >> 12) & 0x1ff);
        if (imm & 0x100) imm -= 0x200;
        d->imm = (int16_t)imm;
        d->size = (uint8_t)size;
        d->rs = 0;
        switch (opc) {
        case 0:
            d->kind = IPA_MK_STLUR;
            d->order = IPA_ORD_L;
            d->dst64 = 0;
            return 1;
        case 1:
            d->kind = IPA_MK_LDAPUR;
            d->order = IPA_ORD_A;
            d->dst64 = size == 8;
            return 1;
        case 2:                                       /* LDAPURS{B,H,W} Xt */
            if (size == 8) return 0;
            d->kind = IPA_MK_LDAPUR;
            d->order = IPA_ORD_A;
            d->sext = 64;
            d->dst64 = 1;
            return 1;
        default:                                      /* LDAPURS{B,H} Wt */
            if (size >= 4) return 0;
            d->kind = IPA_MK_LDAPUR;
            d->order = IPA_ORD_A;
            d->sext = 32;
            d->dst64 = 0;
            return 1;
        }
    }
    if ((w & 0x3fa07c00u) == 0x08a07c00u) {          /* CAS{A}{L}{B,H} */
        d->kind = IPA_MK_CAS;
        d->size = (uint8_t)size;
        d->order = (uint8_t)(((w >> 22) & 1) | (((w >> 15) & 1) << 1));
        d->dst64 = size == 8;
        return 1;
    }
    if ((w & 0x3f200c00u) == 0x38200000u) {          /* LD<op>, SWP */
        unsigned o3 = (w >> 15) & 1, opc = (w >> 12) & 7;
        if (o3 && opc != 0) return 0;                 /* LDAPR handled above, ST64B etc. */
        d->kind = IPA_MK_RMW;
        d->size = (uint8_t)size;
        d->op = (uint8_t)(o3 ? IPA_OP_SWP : opc);
        d->order = (uint8_t)(((w >> 23) & 1) | (((w >> 22) & 1) << 1));
        d->dst64 = size == 8;
        return 1;
    }
    return 0;
}

/* ---------------------------------------------------------------- backend */

#ifdef IPA_HOST_BACKEND

static uint64_t be_load_acq(uint64_t a, unsigned size)
{
    switch (size) {
    case 1: return __atomic_load_n((volatile uint8_t *)a, __ATOMIC_ACQUIRE);
    case 2: return __atomic_load_n((volatile uint16_t *)a, __ATOMIC_ACQUIRE);
    case 4: return __atomic_load_n((volatile uint32_t *)a, __ATOMIC_ACQUIRE);
    default: return __atomic_load_n((volatile uint64_t *)a, __ATOMIC_ACQUIRE);
    }
}

static void be_store_rel(uint64_t a, unsigned size, uint64_t v)
{
    switch (size) {
    case 1: __atomic_store_n((volatile uint8_t *)a, (uint8_t)v, __ATOMIC_RELEASE); break;
    case 2: __atomic_store_n((volatile uint16_t *)a, (uint16_t)v, __ATOMIC_RELEASE); break;
    case 4: __atomic_store_n((volatile uint32_t *)a, (uint32_t)v, __ATOMIC_RELEASE); break;
    default: __atomic_store_n((volatile uint64_t *)a, v, __ATOMIC_RELEASE); break;
    }
}

#define HOST_RMW(T, ST)                                                        \
    do {                                                                       \
        volatile T *p = (volatile T *)a;                                       \
        T o = __atomic_load_n(p, __ATOMIC_RELAXED), n;                         \
        do {                                                                   \
            switch (op) {                                                      \
            case IPA_OP_ADD: n = (T)(o + (T)v); break;                         \
            case IPA_OP_CLR: n = (T)(o & (T)~(T)v); break;                     \
            case IPA_OP_EOR: n = (T)(o ^ (T)v); break;                         \
            case IPA_OP_SET: n = (T)(o | (T)v); break;                         \
            case IPA_OP_SMAX: n = (ST)o > (ST)(T)v ? o : (T)v; break;          \
            case IPA_OP_SMIN: n = (ST)o < (ST)(T)v ? o : (T)v; break;          \
            case IPA_OP_UMAX: n = o > (T)v ? o : (T)v; break;                  \
            case IPA_OP_UMIN: n = o < (T)v ? o : (T)v; break;                  \
            default: n = (T)v; break;                                          \
            }                                                                  \
        } while (!__atomic_compare_exchange_n(p, &o, n, 1, __ATOMIC_SEQ_CST,   \
                                              __ATOMIC_SEQ_CST));              \
        return (uint64_t)o;                                                    \
    } while (0)

static uint64_t be_rmw(uint64_t a, unsigned size, unsigned order, unsigned op, uint64_t v)
{
    (void)order;
    switch (size) {
    case 1: HOST_RMW(uint8_t, int8_t);
    case 2: HOST_RMW(uint16_t, int16_t);
    case 4: HOST_RMW(uint32_t, int32_t);
    default: HOST_RMW(uint64_t, int64_t);
    }
}

#define HOST_CAS(T)                                                            \
    do {                                                                       \
        T o = (T)e;                                                            \
        __atomic_compare_exchange_n((volatile T *)a, &o, (T)n, 0,              \
                                    __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);       \
        return (uint64_t)o;                                                    \
    } while (0)

static uint64_t be_cas(uint64_t a, unsigned size, unsigned order, uint64_t e, uint64_t n)
{
    (void)order;
    switch (size) {
    case 1: HOST_CAS(uint8_t);
    case 2: HOST_CAS(uint16_t);
    case 4: HOST_CAS(uint32_t);
    default: HOST_CAS(uint64_t);
    }
}

#else /* aarch64: ARMv8.0 exclusives only */

static uint64_t be_load_acq(uint64_t a, unsigned size)
{
    uint64_t v;
    switch (size) {
    case 1: __asm__ __volatile__("ldarb %w0, [%1]" : "=r"(v) : "r"(a) : "memory"); break;
    case 2: __asm__ __volatile__("ldarh %w0, [%1]" : "=r"(v) : "r"(a) : "memory"); break;
    case 4: __asm__ __volatile__("ldar %w0, [%1]" : "=r"(v) : "r"(a) : "memory"); break;
    default: __asm__ __volatile__("ldar %x0, [%1]" : "=r"(v) : "r"(a) : "memory"); break;
    }
    return v;
}

static void be_store_rel(uint64_t a, unsigned size, uint64_t v)
{
    switch (size) {
    case 1: __asm__ __volatile__("stlrb %w0, [%1]" : : "r"(v), "r"(a) : "memory"); break;
    case 2: __asm__ __volatile__("stlrh %w0, [%1]" : : "r"(v), "r"(a) : "memory"); break;
    case 4: __asm__ __volatile__("stlr %w0, [%1]" : : "r"(v), "r"(a) : "memory"); break;
    default: __asm__ __volatile__("stlr %x0, [%1]" : : "r"(v), "r"(a) : "memory"); break;
    }
}

#define IPA_LOOP(LD, ST, R, BODY)                                              \
    __asm__ __volatile__("1:\n\t" LD " %" R "[old], [%[a]]\n\t" BODY "\n\t"     \
                         ST " %w[st], %" R "[nw], [%[a]]\n\t"                   \
                         "cbnz %w[st], 1b"                                      \
                         : [old] "=&r"(old), [nw] "=&r"(nw), [st] "=&r"(st),    \
                           [t] "=&r"(t)                                         \
                         : [a] "r"(a), [v] "r"(v)                               \
                         : "memory", "cc")

#define OPB(R, INS) INS " %" R "[nw], %" R "[old], %" R "[v]"
#define OPMM(R, EXT, CMPREG, COND)                                             \
    EXT "\n\tcmp %" R "[" CMPREG "], %" R "[v]\n\tcsel %" R "[nw], %" R        \
        "[old], %" R "[v], " COND

/* EXT computes t = sign-extended old for signed min/max on narrow widths. */
#define DEF_RMW(NAME, LD, ST, R, EXT)                                          \
    static uint64_t NAME(uint64_t a, unsigned op, uint64_t v)                  \
    {                                                                          \
        uint64_t old, nw, t;                                                   \
        uint32_t st;                                                           \
        switch (op) {                                                          \
        case IPA_OP_ADD: IPA_LOOP(LD, ST, R, OPB(R, "add")); break;            \
        case IPA_OP_CLR: IPA_LOOP(LD, ST, R, OPB(R, "bic")); break;            \
        case IPA_OP_EOR: IPA_LOOP(LD, ST, R, OPB(R, "eor")); break;            \
        case IPA_OP_SET: IPA_LOOP(LD, ST, R, OPB(R, "orr")); break;            \
        case IPA_OP_SMAX: IPA_LOOP(LD, ST, R, OPMM(R, EXT, "t", "gt")); break; \
        case IPA_OP_SMIN: IPA_LOOP(LD, ST, R, OPMM(R, EXT, "t", "lt")); break; \
        case IPA_OP_UMAX: IPA_LOOP(LD, ST, R, OPMM(R, "", "old", "hi")); break; \
        case IPA_OP_UMIN: IPA_LOOP(LD, ST, R, OPMM(R, "", "old", "lo")); break; \
        default: IPA_LOOP(LD, ST, R, "mov %" R "[nw], %" R "[v]"); break;     \
        }                                                                      \
        (void)t;                                                               \
        return old;                                                            \
    }

#define DEF_CAS(NAME, LD, ST, R)                                               \
    static uint64_t NAME(uint64_t a, uint64_t e, uint64_t d)                   \
    {                                                                          \
        uint64_t old;                                                          \
        uint32_t st;                                                           \
        __asm__ __volatile__("1:\n\t" LD " %" R "[old], [%[a]]\n\t"            \
                             "cmp %" R "[old], %" R "[e]\n\t"                   \
                             "b.ne 2f\n\t"                                      \
                             ST " %w[st], %" R "[d], [%[a]]\n\t"                \
                             "cbnz %w[st], 1b\n\t"                              \
                             "b 3f\n"                                           \
                             "2:\n\tclrex\n"                                    \
                             "3:"                                               \
                             : [old] "=&r"(old), [st] "=&r"(st)                 \
                             : [a] "r"(a), [e] "r"(e), [d] "r"(d)               \
                             : "memory", "cc");                                 \
        return old;                                                            \
    }

#define SXTB "sxtb %w[t], %w[old]"
#define SXTH "sxth %w[t], %w[old]"
#define MOVW "mov %w[t], %w[old]"
#define MOVX "mov %x[t], %x[old]"

DEF_RMW(rmw_b0, "ldxrb", "stxrb", "w", SXTB)
DEF_RMW(rmw_b1, "ldaxrb", "stxrb", "w", SXTB)
DEF_RMW(rmw_b2, "ldxrb", "stlxrb", "w", SXTB)
DEF_RMW(rmw_b3, "ldaxrb", "stlxrb", "w", SXTB)
DEF_RMW(rmw_h0, "ldxrh", "stxrh", "w", SXTH)
DEF_RMW(rmw_h1, "ldaxrh", "stxrh", "w", SXTH)
DEF_RMW(rmw_h2, "ldxrh", "stlxrh", "w", SXTH)
DEF_RMW(rmw_h3, "ldaxrh", "stlxrh", "w", SXTH)
DEF_RMW(rmw_w0, "ldxr", "stxr", "w", MOVW)
DEF_RMW(rmw_w1, "ldaxr", "stxr", "w", MOVW)
DEF_RMW(rmw_w2, "ldxr", "stlxr", "w", MOVW)
DEF_RMW(rmw_w3, "ldaxr", "stlxr", "w", MOVW)
DEF_RMW(rmw_x0, "ldxr", "stxr", "x", MOVX)
DEF_RMW(rmw_x1, "ldaxr", "stxr", "x", MOVX)
DEF_RMW(rmw_x2, "ldxr", "stlxr", "x", MOVX)
DEF_RMW(rmw_x3, "ldaxr", "stlxr", "x", MOVX)

DEF_CAS(cas_b0, "ldxrb", "stxrb", "w")
DEF_CAS(cas_b1, "ldaxrb", "stxrb", "w")
DEF_CAS(cas_b2, "ldxrb", "stlxrb", "w")
DEF_CAS(cas_b3, "ldaxrb", "stlxrb", "w")
DEF_CAS(cas_h0, "ldxrh", "stxrh", "w")
DEF_CAS(cas_h1, "ldaxrh", "stxrh", "w")
DEF_CAS(cas_h2, "ldxrh", "stlxrh", "w")
DEF_CAS(cas_h3, "ldaxrh", "stlxrh", "w")
DEF_CAS(cas_w0, "ldxr", "stxr", "w")
DEF_CAS(cas_w1, "ldaxr", "stxr", "w")
DEF_CAS(cas_w2, "ldxr", "stlxr", "w")
DEF_CAS(cas_w3, "ldaxr", "stlxr", "w")
DEF_CAS(cas_x0, "ldxr", "stxr", "x")
DEF_CAS(cas_x1, "ldaxr", "stxr", "x")
DEF_CAS(cas_x2, "ldxr", "stlxr", "x")
DEF_CAS(cas_x3, "ldaxr", "stlxr", "x")

/* size index: 1->0, 2->1, 4->2, 8->3 */
static inline unsigned szidx(unsigned size) { return size == 1 ? 0 : size == 2 ? 1 : size == 4 ? 2 : 3; }

static uint64_t be_rmw(uint64_t a, unsigned size, unsigned order, unsigned op, uint64_t v)
{
    switch (szidx(size) * 4 + (order & 3)) {
    case 0: return rmw_b0(a, op, v);
    case 1: return rmw_b1(a, op, v);
    case 2: return rmw_b2(a, op, v);
    case 3: return rmw_b3(a, op, v);
    case 4: return rmw_h0(a, op, v);
    case 5: return rmw_h1(a, op, v);
    case 6: return rmw_h2(a, op, v);
    case 7: return rmw_h3(a, op, v);
    case 8: return rmw_w0(a, op, v);
    case 9: return rmw_w1(a, op, v);
    case 10: return rmw_w2(a, op, v);
    case 11: return rmw_w3(a, op, v);
    case 12: return rmw_x0(a, op, v);
    case 13: return rmw_x1(a, op, v);
    case 14: return rmw_x2(a, op, v);
    default: return rmw_x3(a, op, v);
    }
}

static uint64_t be_cas(uint64_t a, unsigned size, unsigned order, uint64_t e, uint64_t n)
{
    switch (szidx(size) * 4 + (order & 3)) {
    case 0: return cas_b0(a, e, n);
    case 1: return cas_b1(a, e, n);
    case 2: return cas_b2(a, e, n);
    case 3: return cas_b3(a, e, n);
    case 4: return cas_h0(a, e, n);
    case 5: return cas_h1(a, e, n);
    case 6: return cas_h2(a, e, n);
    case 7: return cas_h3(a, e, n);
    case 8: return cas_w0(a, e, n);
    case 9: return cas_w1(a, e, n);
    case 10: return cas_w2(a, e, n);
    case 11: return cas_w3(a, e, n);
    case 12: return cas_x0(a, e, n);
    case 13: return cas_x1(a, e, n);
    case 14: return cas_x2(a, e, n);
    default: return cas_x3(a, e, n);
    }
}

#endif /* backend */

/* ---------------------------------------------------------------- semantics */

static inline uint64_t width_mask(unsigned size)
{
    return size >= 8 ? ~0ull : ((1ull << (size * 8)) - 1);
}

static inline uint64_t sext_from(uint64_t v, unsigned bits)
{
    if (bits >= 64) return v;
    uint64_t m = 1ull << (bits - 1);
    v &= (1ull << bits) - 1;
    return (v ^ m) - m;
}

static inline int addr_ok(uint64_t a, unsigned size)
{
    if (a & (uint64_t)(size - 1)) return 0;
    if (a < IPA_MEM_MIN_ADDR) return 0;
    if (a >= IPA_MEM_LIMIT_ADDR || a + size > IPA_MEM_LIMIT_ADDR) return 0;
    return 1;
}

static inline uint64_t reg_zr(const struct ipa_ctx *c, unsigned r) { return r == 31 ? 0 : c->x[r]; }
static inline uint64_t reg_sp(const struct ipa_ctx *c, unsigned r) { return r == 31 ? c->sp : c->x[r]; }

int ipa_memory(uint32_t word, struct ipa_ctx *c)
{
    struct ipa_mem_insn d;
    if (!ipa_memory_decode(word, &d)) return IPA_UNRECOGNIZED;

    switch (d.kind) {
    case IPA_MK_XPACI: {
        /* Plain arm64 process on a core without FEAT_PAuth: nothing in this
         * process can produce a signed pointer. Stripping is the identity
         * exactly when bits 63..47 are already zero (47-bit user VA on the
         * M1 reference). Anything else might be signed or tagged: refuse. */
        if (d.rt == 31) return IPA_HANDLED;
        if (c->x[d.rt] >> 47) return IPA_UNSAFE;
        return IPA_HANDLED;
    }
    case IPA_MK_LDAPR: {
        uint64_t a = reg_sp(c, d.rn);
        if (!addr_ok(a, d.size)) return IPA_UNSAFE;
        uint64_t v = be_load_acq(a, d.size);
        if (d.rt != 31) c->x[d.rt] = v;
        return IPA_HANDLED;
    }
    case IPA_MK_LDAPUR: {
        if (d.rn == 31 && d.imm < -IPA_RED_ZONE) return IPA_UNSAFE;
        uint64_t a = reg_sp(c, d.rn) + (uint64_t)(int64_t)d.imm;
        if (!addr_ok(a, d.size)) return IPA_UNSAFE;
        uint64_t v = be_load_acq(a, d.size);
        if (d.sext == 64) v = sext_from(v, d.size * 8);
        else if (d.sext == 32) v = sext_from(v, d.size * 8) & 0xffffffffull;
        if (d.rt != 31) c->x[d.rt] = v;
        return IPA_HANDLED;
    }
    case IPA_MK_STLUR: {
        if (d.rn == 31 && d.imm < -IPA_RED_ZONE) return IPA_UNSAFE;
        uint64_t a = reg_sp(c, d.rn) + (uint64_t)(int64_t)d.imm;
        uint64_t v = reg_zr(c, d.rt) & width_mask(d.size);
        if (!addr_ok(a, d.size)) return IPA_UNSAFE;
        be_store_rel(a, d.size, v);
        return IPA_HANDLED;
    }
    case IPA_MK_RMW: {
        uint64_t a = reg_sp(c, d.rn);
        uint64_t v = reg_zr(c, d.rs);
        if (!addr_ok(a, d.size)) return IPA_UNSAFE;
        if (d.op == IPA_OP_SMAX || d.op == IPA_OP_SMIN) v = sext_from(v, d.size * 8);
        else v &= width_mask(d.size);
        uint64_t old = be_rmw(a, d.size, d.order, d.op, v) & width_mask(d.size);
        if (d.rt != 31) c->x[d.rt] = old;
        return IPA_HANDLED;
    }
    case IPA_MK_CAS: {
        uint64_t a = reg_sp(c, d.rn);
        uint64_t e = reg_zr(c, d.rs) & width_mask(d.size);
        uint64_t n = reg_zr(c, d.rt) & width_mask(d.size);
        if (!addr_ok(a, d.size)) return IPA_UNSAFE;
        uint64_t old = be_cas(a, d.size, d.order, e, n) & width_mask(d.size);
        if (d.rs != 31) c->x[d.rs] = old;
        return IPA_HANDLED;
    }
    default:
        return IPA_UNRECOGNIZED;
    }
}
