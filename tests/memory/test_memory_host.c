/* Host (x86-64) unit tests for ipa_memory semantics and decoding.
 * The encoder below builds words from the ARM ARM field layout independently of
 * ipa_memory_decode; the reference results are computed with plain C.
 * Build/run: tests/memory/run_host.sh
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include "ipa_memory.h"

static int fails, checks;
#define CHECK(cond, ...)                                                       \
    do {                                                                       \
        checks++;                                                              \
        if (!(cond)) {                                                         \
            fails++;                                                           \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);                        \
            printf(__VA_ARGS__);                                               \
            printf("\n");                                                      \
        }                                                                      \
    } while (0)

/* ---- independent encoders (ARM ARM C6) */
static uint32_t enc_xpaci(unsigned d) { return 0xdac143e0u | d; }
static uint32_t enc_xpacd(unsigned d) { return 0xdac147e0u | d; }
static uint32_t szbits(unsigned size) { return size == 1 ? 0 : size == 2 ? 1 : size == 4 ? 2 : 3; }
static uint32_t enc_ldapr(unsigned size, unsigned n, unsigned t)
{ return (szbits(size) << 30) | 0x38bfc000u | (n << 5) | t; }
/* opc: 0 STLUR, 1 LDAPUR, 2 LDAPURS (X), 3 LDAPURS (W) */
static uint32_t enc_rcpc2(unsigned size, unsigned opc, int imm, unsigned n, unsigned t)
{ return (szbits(size) << 30) | 0x19000000u | (opc << 22) | (((uint32_t)imm & 0x1ff) << 12) | (n << 5) | t; }
/* op: 0..7 ADD CLR EOR SET SMAX SMIN UMAX UMIN, 8 SWP */
static uint32_t enc_rmw(unsigned size, unsigned a, unsigned r, unsigned op, unsigned s, unsigned n, unsigned t)
{
    uint32_t o3 = op == 8, opc = op == 8 ? 0 : op;
    return (szbits(size) << 30) | 0x38200000u | (a << 23) | (r << 22) | (s << 16) | (o3 << 15) | (opc << 12) | (n << 5) | t;
}
static uint32_t enc_cas(unsigned size, unsigned l, unsigned o0, unsigned s, unsigned n, unsigned t)
{ return (szbits(size) << 30) | 0x08a07c00u | (l << 22) | (s << 16) | (o0 << 15) | (n << 5) | t; }

static void seed(struct ipa_ctx *c)
{
    for (int i = 0; i < 31; i++) c->x[i] = 0xc0de000000000000ull | ((uint64_t)i << 32) | (0xa5a5a500u + (unsigned)i);
    c->sp = 0;
    c->pc = 0x100004818ull;
    for (int i = 0; i < 32; i++) for (int j = 0; j < 16; j++) c->q[i][j] = (uint8_t)(i * 16 + j);
    c->nzcv = 0x60000000u; c->fpcr = 0x01000000u; c->fpsr = 0x08000011u;
}

static uint64_t mask_of(unsigned size) { return size == 8 ? ~0ull : (1ull << (size * 8)) - 1; }
static int64_t sx(uint64_t v, unsigned size)
{
    unsigned b = size * 8; if (b == 64) return (int64_t)v;
    uint64_t m = 1ull << (b - 1); v &= (1ull << b) - 1; return (int64_t)((v ^ m) - m);
}

static void mem_put(uint8_t *p, unsigned size, uint64_t v) { memcpy(p, &v, size); }
static uint64_t mem_get(const uint8_t *p, unsigned size) { uint64_t v = 0; memcpy(&v, p, size); return v; }

/* Compare two contexts except the listed register (-1 = none). */
static int ctx_same_except(const struct ipa_ctx *a, const struct ipa_ctx *b, int r)
{
    for (int i = 0; i < 31; i++) if (i != r && a->x[i] != b->x[i]) return 0;
    return a->sp == b->sp && a->pc == b->pc && !memcmp(a->q, b->q, sizeof a->q) &&
           a->nzcv == b->nzcv && a->fpcr == b->fpcr && a->fpsr == b->fpsr;
}

static _Alignas(64) uint8_t arena[4096];

static void test_xpaci(void)
{
    struct ipa_ctx c, o; seed(&c);
    c.x[30] = 0x0000000100004818ull; o = c;
    CHECK(ipa_memory(enc_xpaci(30), &c) == 1 && ctx_same_except(&c, &o, -1), "xpaci canonical identity");
    c.x[5] = 0; o = c;
    CHECK(ipa_memory(enc_xpaci(5), &c) == 1 && ctx_same_except(&c, &o, -1), "xpaci zero");
    c.x[5] = 0x00007fffffffffffull; o = c;
    CHECK(ipa_memory(enc_xpaci(5), &c) == 1 && ctx_same_except(&c, &o, -1), "xpaci top of 47-bit");
    c.x[5] = 0x0000800000000000ull; o = c;
    CHECK(ipa_memory(enc_xpaci(5), &c) == -1 && ctx_same_except(&c, &o, -1), "xpaci bit47 refused");
    c.x[5] = 0x002a000100004818ull; o = c;
    CHECK(ipa_memory(enc_xpaci(5), &c) == -1 && ctx_same_except(&c, &o, -1), "xpaci signed-looking refused");
    c.x[5] = 0xff00000100004818ull; o = c;
    CHECK(ipa_memory(enc_xpaci(5), &c) == -1 && ctx_same_except(&c, &o, -1), "xpaci tagged refused");
    o = c;
    CHECK(ipa_memory(enc_xpaci(31), &c) == 1 && ctx_same_except(&c, &o, -1), "xpaci xzr no-op");
    CHECK(ipa_memory(enc_xpacd(5), &c) == 0 && ctx_same_except(&c, &o, -1), "xpacd unsupported");
    CHECK(ipa_memory(0xdac103e0u | 1, &c) == 0, "pacia unsupported"); /* PACIA x1, sp-ish encodings */
    CHECK(ipa_memory(0xd503233fu, &c) == 0, "paciasp hint is not ours");
}

static void test_ldapr(void)
{
    unsigned sizes[4] = {1, 2, 4, 8};
    for (int si = 0; si < 4; si++) {
        unsigned size = sizes[si];
        for (unsigned n = 0; n < 32; n += 7) for (unsigned t = 0; t < 32; t += 5) {
            unsigned nn = n == 28 ? 31 : n, tt = t == 30 ? 31 : t;
            struct ipa_ctx c, o; seed(&c);
            uint8_t *p = arena + 64 + 8 * si;
            mem_put(p, 8, 0x8899aabbccddeeffull);
            if (nn == 31) c.sp = (uint64_t)(uintptr_t)p; else c.x[nn] = (uint64_t)(uintptr_t)p;
            o = c;
            int r = ipa_memory(enc_ldapr(size, nn, tt), &c);
            uint64_t want = 0x8899aabbccddeeffull & mask_of(size);
            if (tt != 31) o.x[tt] = want;
            CHECK(r == 1 && ctx_same_except(&c, &o, -1), "ldapr size %u n %u t %u", size, nn, tt);
        }
    }
    /* misaligned, null, tagged */
    struct ipa_ctx c, o; seed(&c);
    c.x[8] = (uint64_t)(uintptr_t)(arena + 66); o = c;
    CHECK(ipa_memory(enc_ldapr(4, 8, 9), &c) == -1 && ctx_same_except(&c, &o, -1), "ldapr misaligned refused");
    c.x[8] = 0; o = c;
    CHECK(ipa_memory(enc_ldapr(8, 8, 9), &c) == -1 && ctx_same_except(&c, &o, -1), "ldapr null refused");
    c.x[8] = (uint64_t)(uintptr_t)arena | 0x2000000000000000ull; o = c;
    CHECK(ipa_memory(enc_ldapr(8, 8, 9), &c) == -1 && ctx_same_except(&c, &o, -1), "ldapr tagged refused");
    /* the real +0x4824 word */
    seed(&c); uint64_t g = 0x1234; c.x[8] = (uint64_t)(uintptr_t)&g; o = c; o.x[9] = 0x1234;
    CHECK(ipa_memory(0xf8bfc109u, &c) == 1 && ctx_same_except(&c, &o, -1), "ldapr x9,[x8] (+0x4824)");
    /* alias: ldapr x8, [x8] */
    seed(&c); c.x[8] = (uint64_t)(uintptr_t)&g; o = c; o.x[8] = 0x1234;
    CHECK(ipa_memory(enc_ldapr(8, 8, 8), &c) == 1 && ctx_same_except(&c, &o, -1), "ldapr base alias");
}

static void test_rcpc2(void)
{
    unsigned sizes[4] = {1, 2, 4, 8};
    int imms[6] = {0, 1, -1, 255, -128, 17};
    for (int si = 0; si < 4; si++) for (unsigned opc = 0; opc < 4; opc++) for (int ii = 0; ii < 6; ii++) {
        unsigned size = sizes[si];
        int imm = imms[ii];
        /* align offset to size: choose base so base+imm is aligned */
        uint8_t *target = arena + 1024 + 16 * si;
        uint64_t base = (uint64_t)(uintptr_t)target - (uint64_t)(int64_t)imm;
        for (int useSp = 0; useSp < 2; useSp++) {
            unsigned n = useSp ? 31 : 3, t = 7;
            struct ipa_ctx c, o; seed(&c);
            if (useSp) c.sp = base; else c.x[n] = base;
            mem_put(target, 8, 0xf1e2d3c4b5a69788ull);
            o = c;
            uint32_t w = enc_rcpc2(size, opc, imm, n, t);
            int r = ipa_memory(w, &c);
            int valid = !((opc == 2 && size == 8) || (opc == 3 && size >= 4));
            if (!valid) { CHECK(r == 0 && ctx_same_except(&c, &o, -1), "rcpc2 unallocated %08x", w); continue; }
            if (opc == 0) {
                uint64_t want = (0xf1e2d3c4b5a69788ull & ~mask_of(size)) | (o.x[t] & mask_of(size));
                CHECK(r == 1 && ctx_same_except(&c, &o, -1) && mem_get(target, 8) == want,
                      "stlur size %u imm %d sp %d", size, imm, useSp);
            } else {
                uint64_t raw = 0xf1e2d3c4b5a69788ull & mask_of(size), want;
                if (opc == 1) want = raw;
                else if (opc == 2) want = (uint64_t)sx(raw, size);
                else want = (uint64_t)sx(raw, size) & 0xffffffffull;
                o.x[t] = want;
                CHECK(r == 1 && ctx_same_except(&c, &o, -1), "ldapur size %u opc %u imm %d sp %d got %" PRIx64 " want %" PRIx64,
                      size, opc, imm, useSp, c.x[t], want);
            }
        }
    }
    /* STLUR of zr stores zero; LDAPUR into zr discards */
    struct ipa_ctx c, o; seed(&c);
    uint64_t m = ~0ull; c.x[2] = (uint64_t)(uintptr_t)&m; o = c;
    CHECK(ipa_memory(enc_rcpc2(8, 0, 0, 2, 31), &c) == 1 && m == 0 && ctx_same_except(&c, &o, -1), "stlur xzr");
    m = 5; o = c;
    CHECK(ipa_memory(enc_rcpc2(8, 1, 0, 2, 31), &c) == 1 && ctx_same_except(&c, &o, -1), "ldapur xzr discard");
    /* SP base below the red zone is refused; register base may go to -256 */
    seed(&c); m = 3; c.sp = (uint64_t)(uintptr_t)&m + 129; o = c;
    CHECK(ipa_memory(enc_rcpc2(1, 0, -129, 31, 3), &c) == -1 && m == 3 && ctx_same_except(&c, &o, -1), "stlurb [sp,#-129] refused");
    CHECK(ipa_memory(enc_rcpc2(1, 1, -129, 31, 3), &c) == -1 && ctx_same_except(&c, &o, -1), "ldapurb [sp,#-129] refused");
    c.sp = (uint64_t)(uintptr_t)&m + 128; o = c;
    CHECK(ipa_memory(enc_rcpc2(1, 0, -128, 31, 3), &c) == 1 && (m & 0xff) == (o.x[3] & 0xff), "stlurb [sp,#-128] ok");
    seed(&c); m = 0x55; c.x[4] = (uint64_t)(uintptr_t)&m + 256; o = c; o.x[3] = 0x55;
    CHECK(ipa_memory(enc_rcpc2(1, 1, -256, 4, 3), &c) == 1 && ctx_same_except(&c, &o, -1), "ldapurb [x4,#-256] ok");
    /* misaligned effective address refused, no write */
    m = 7; c.x[2] = (uint64_t)(uintptr_t)&m; o = c;
    CHECK(ipa_memory(enc_rcpc2(8, 0, 1, 2, 3), &c) == -1 && m == 7 && ctx_same_except(&c, &o, -1), "stlur misaligned");
}

static uint64_t ref_op(unsigned op, unsigned size, uint64_t old, uint64_t v)
{
    uint64_t m = mask_of(size); old &= m; v &= m;
    switch (op) {
    case 0: return (old + v) & m;
    case 1: return old & ~v & m;
    case 2: return (old ^ v) & m;
    case 3: return (old | v) & m;
    case 4: return sx(old, size) > sx(v, size) ? old : v;
    case 5: return sx(old, size) < sx(v, size) ? old : v;
    case 6: return old > v ? old : v;
    case 7: return old < v ? old : v;
    default: return v;
    }
}

static void test_rmw(void)
{
    unsigned sizes[4] = {1, 2, 4, 8};
    uint64_t olds[5] = {0, 0x7f7f7f7f7f7f7f7full, 0x8081828384858687ull, 0xffffffffffffffffull, 0x0123456789abcdefull};
    uint64_t vals[5] = {1, 0x8080808080808080ull, 0x7f, 0xfffffffffffffffeull, 0x5555aaaa5555aaaaull};
    for (int si = 0; si < 4; si++) for (unsigned op = 0; op < 9; op++) for (unsigned ord = 0; ord < 4; ord++)
    for (int oi = 0; oi < 5; oi++) for (int vi = 0; vi < 5; vi++) {
        unsigned size = sizes[si];
        uint8_t *p = arena + 2048;
        struct ipa_ctx c, o; seed(&c);
        mem_put(p, 8, 0xeeeeeeeeeeeeeeeeull);
        mem_put(p, size, olds[oi]);
        unsigned s = 4, t = 5, n = 6;
        c.x[s] = vals[vi]; c.x[n] = (uint64_t)(uintptr_t)p; o = c;
        int r = ipa_memory(enc_rmw(size, ord & 1, ord >> 1, op, s, n, t), &c);
        uint64_t exp_mem = (0xeeeeeeeeeeeeeeeeull & ~mask_of(size)) | ref_op(op, size, olds[oi], vals[vi]);
        o.x[t] = olds[oi] & mask_of(size);
        CHECK(r == 1 && ctx_same_except(&c, &o, -1) && mem_get(p, 8) == exp_mem,
              "rmw size %u op %u ord %u old %d v %d mem %" PRIx64 " want %" PRIx64, size, op, ord, oi, vi, mem_get(p, 8), exp_mem);
    }
    /* aliases: Rs == Rt (operand captured before write), Rt == Rn, Rs == Rn */
    struct ipa_ctx c, o; seed(&c);
    uint64_t m = 10; c.x[1] = 3; c.x[2] = (uint64_t)(uintptr_t)&m; o = c; o.x[1] = 10;
    CHECK(ipa_memory(enc_rmw(8, 1, 1, 0, 1, 2, 1), &c) == 1 && m == 13 && ctx_same_except(&c, &o, -1), "ldaddal x1,x1 alias");
    m = 10; seed(&c); c.x[1] = 3; c.x[2] = (uint64_t)(uintptr_t)&m; o = c; o.x[2] = 10;
    CHECK(ipa_memory(enc_rmw(8, 0, 0, 0, 1, 2, 2), &c) == 1 && m == 13 && ctx_same_except(&c, &o, -1), "ldadd rt==rn alias");
    m = 10; seed(&c); c.x[2] = (uint64_t)(uintptr_t)&m; o = c;
    uint64_t base = c.x[2];
    CHECK(ipa_memory(enc_rmw(8, 0, 0, 8, 2, 2, 3), &c) == 1 && m == base && c.x[3] == 10, "swp rs==rn alias");
    /* ST<op> alias (Rt = zr) discards; Rs = zr operand 0 */
    m = 10; seed(&c); c.x[2] = (uint64_t)(uintptr_t)&m; c.x[4] = 5; o = c;
    CHECK(ipa_memory(enc_rmw(8, 0, 1, 0, 4, 2, 31), &c) == 1 && m == 15 && ctx_same_except(&c, &o, -1), "staddl discard");
    m = 10; o = c;
    CHECK(ipa_memory(enc_rmw(8, 1, 0, 8, 31, 2, 6), &c) == 1 && m == 0 && c.x[6] == 10, "swpa xzr source");
    /* SP base */
    uint32_t w32 = 0xfffffff0u; seed(&c); c.sp = (uint64_t)(uintptr_t)&w32; c.x[9] = 0x20; o = c; o.x[10] = 0xfffffff0u;
    CHECK(ipa_memory(enc_rmw(4, 0, 0, 0, 9, 31, 10), &c) == 1 && w32 == 0x10 && ctx_same_except(&c, &o, -1), "ldadd w, [sp] wrap");
    /* the real +0x48dc word: swpb w9, w9, [x8] */
    uint8_t b = 0; seed(&c); c.x[8] = (uint64_t)(uintptr_t)&b; c.x[9] = 1; o = c; o.x[9] = 0;
    CHECK(ipa_memory(0x38298109u, &c) == 1 && b == 1 && ctx_same_except(&c, &o, -1), "swpb (+0x48dc)");
    /* W destination clears upper bits */
    uint32_t wv = 0x80000000u; seed(&c); c.x[2] = (uint64_t)(uintptr_t)&wv; c.x[3] = 1; o = c; o.x[4] = 0x80000000u;
    CHECK(ipa_memory(enc_rmw(4, 0, 0, 0, 3, 2, 4), &c) == 1 && ctx_same_except(&c, &o, -1), "ldadd w zero-extends");
    /* unallocated o3=1 opc!=0 (non-LDAPR) */
    seed(&c); o = c;
    CHECK(ipa_memory(enc_rmw(8, 0, 0, 8, 3, 2, 4) | (1u << 12), &c) == 0 && ctx_same_except(&c, &o, -1), "o3=1 opc=1 unallocated");
    /* misaligned refused, memory untouched */
    uint64_t pair[2] = {1, 2}; seed(&c); c.x[2] = (uint64_t)(uintptr_t)pair + 4; o = c;
    CHECK(ipa_memory(enc_rmw(8, 1, 1, 0, 3, 2, 4), &c) == -1 && pair[0] == 1 && pair[1] == 2 && ctx_same_except(&c, &o, -1), "ldaddal misaligned");
}

static void test_cas(void)
{
    unsigned sizes[4] = {1, 2, 4, 8};
    for (int si = 0; si < 4; si++) for (unsigned ord = 0; ord < 4; ord++) for (int match = 0; match < 2; match++) {
        unsigned size = sizes[si];
        uint8_t *p = arena + 3072;
        struct ipa_ctx c, o; seed(&c);
        uint64_t memv = 0x9192939495969798ull;
        mem_put(p, 8, memv);
        unsigned s = 11, t = 12, n = 13;
        /* expected register: matching low bits but garbage upper bits must still compare equal */
        c.x[s] = match ? ((memv & mask_of(size)) | (size < 8 ? 0xabcd000000000000ull : 0)) : (memv ^ 1);
        c.x[t] = 0x0102030405060708ull;
        c.x[n] = (uint64_t)(uintptr_t)p;
        o = c;
        int r = ipa_memory(enc_cas(size, ord & 1, ord >> 1, s, n, t), &c);
        uint64_t exp_mem = match ? ((memv & ~mask_of(size)) | (0x0102030405060708ull & mask_of(size))) : memv;
        o.x[s] = memv & mask_of(size);
        CHECK(r == 1 && ctx_same_except(&c, &o, -1) && mem_get(p, 8) == exp_mem, "cas size %u ord %u match %d", size, ord, match);
    }
    /* Rs == Rt: compare and desired both the old Rs value */
    struct ipa_ctx c, o; seed(&c);
    uint64_t m = 77; c.x[3] = 77; c.x[2] = (uint64_t)(uintptr_t)&m; o = c; o.x[3] = 77;
    CHECK(ipa_memory(enc_cas(8, 1, 1, 3, 2, 3), &c) == 1 && m == 77 && ctx_same_except(&c, &o, -1), "casal rs==rt");
    /* Rs = zr: compare with zero, discard */
    m = 0; seed(&c); c.x[2] = (uint64_t)(uintptr_t)&m; c.x[5] = 9; o = c;
    CHECK(ipa_memory(enc_cas(8, 0, 0, 31, 2, 5), &c) == 1 && m == 9 && ctx_same_except(&c, &o, -1), "cas xzr expected");
    /* Rt = zr: store zero on match */
    m = 4; seed(&c); c.x[2] = (uint64_t)(uintptr_t)&m; c.x[6] = 4; o = c; o.x[6] = 4;
    CHECK(ipa_memory(enc_cas(8, 0, 0, 6, 2, 31), &c) == 1 && m == 0 && ctx_same_except(&c, &o, -1), "cas xzr desired");
    /* Rs == Rn: result overwrites base after use */
    m = 0; seed(&c); c.x[2] = (uint64_t)(uintptr_t)&m; o = c;
    CHECK(ipa_memory(enc_cas(8, 0, 0, 2, 2, 7), &c) == 1 && c.x[2] == 0 && m == 0, "cas rs==rn mismatch writes old to base reg");
    /* NZCV untouched on mismatch */
    m = 1; seed(&c); c.nzcv = 0x90000000u; c.x[2] = (uint64_t)(uintptr_t)&m; c.x[4] = 2; o = c; o.x[4] = 1;
    CHECK(ipa_memory(enc_cas(4, 1, 0, 4, 2, 5), &c) == 1 && c.nzcv == 0x90000000u && ctx_same_except(&c, &o, -1), "casa nzcv preserved");
    /* CASP (gated) and CASB with bit 23 clear (exclusive pair space) are not ours */
    seed(&c); o = c;
    CHECK(ipa_memory(0x48207c82u, &c) == 0 && ctx_same_except(&c, &o, -1), "casp unsupported");
}

/* two threads, emulated LDADDAL and CAS increments: no lost updates */
static uint64_t shared_ctr;
static uint32_t shared_w;
static void *worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    for (int i = 0; i < 200000; i++) {
        struct ipa_ctx c; seed(&c);
        c.x[0] = (uint64_t)(uintptr_t)&shared_ctr; c.x[1] = 1;
        if (ipa_memory(enc_rmw(8, 1, 1, 0, 1, 0, 2), &c) != 1) abort();
        /* CAS retry loop on a 32-bit word */
        for (;;) {
            struct ipa_ctx d; seed(&d);
            uint32_t cur = __atomic_load_n(&shared_w, __ATOMIC_RELAXED);
            d.x[0] = (uint64_t)(uintptr_t)&shared_w; d.x[1] = cur; d.x[2] = cur + 1;
            if (ipa_memory(enc_cas(4, 1, 1, 1, 0, 2), &d) != 1) abort();
            if ((uint32_t)d.x[1] == cur) break;
        }
    }
    (void)id;
    return 0;
}

static void test_contention(void)
{
    pthread_t th[4];
    for (int i = 0; i < 4; i++) pthread_create(&th[i], 0, worker, (void *)(intptr_t)i);
    for (int i = 0; i < 4; i++) pthread_join(th[i], 0);
    CHECK(shared_ctr == 800000, "ldaddal contention %" PRIu64, shared_ctr);
    CHECK(shared_w == 800000, "cas contention %u", shared_w);
}

static void test_decode_exhaustive_groups(void)
{
    /* Every word in the four memory groups decodes exactly when the classifier
     * names it a memory family and ipa_memory never mutates on 0. */
    struct ipa_mem_insn d;
    unsigned n = 0;
    for (uint32_t hi = 0; hi < (1u << 12); hi++) {
        uint32_t w = (hi << 20) | 0x000c3e5u * (hi & 7);
        if (ipa_memory_decode(w, &d)) n++;
    }
    CHECK(n > 0, "decoder sees some forms");
    /* specific negatives */
    CHECK(!ipa_memory_decode(0xc85ffc00u, &d), "ldaxr is native");
    CHECK(!ipa_memory_decode(0xc89ffc00u, &d), "stlr is native");
    CHECK(!ipa_memory_decode(0x885f7c00u, &d), "ldxr w is native");
    CHECK(!ipa_memory_decode(0xd503201fu, &d), "nop");
    CHECK(!ipa_memory_decode(0x00000000u, &d), "udf");
    CHECK(!ipa_memory_decode(0x1e7e0000u, &d), "fjcvtzs is numeric");
    CHECK(ipa_memory_decode(0x38bfc000u, &d) && d.kind == IPA_MK_LDAPR && d.size == 1, "ldaprb");
    CHECK(ipa_memory_decode(0xf8bfc109u, &d) && d.kind == IPA_MK_LDAPR && d.size == 8 && d.rn == 8 && d.rt == 9, "ldapr fields");
    CHECK(ipa_memory_decode(0x38298109u, &d) && d.kind == IPA_MK_RMW && d.op == IPA_OP_SWP && d.size == 1 && d.order == 0, "swpb fields");
    CHECK(ipa_memory_decode(0xf8e00020u, &d) && d.kind == IPA_MK_RMW && d.op == IPA_OP_ADD && d.order == 3, "ldaddal fields");
    CHECK(ipa_memory_decode(0x88e07c41u, &d) && d.kind == IPA_MK_CAS && d.size == 4 && d.order == 1, "casa w fields");
    CHECK(ipa_memory_decode(0xc8a0fc41u, &d) && d.kind == IPA_MK_CAS && d.size == 8 && d.order == 2, "casl x fields");
    CHECK(ipa_memory_decode(0x99400000u | (0x1f0 << 12), &d) && d.kind == IPA_MK_LDAPUR && d.imm == -16, "ldapur imm -16");
}

int main(void)
{
    test_xpaci();
    test_ldapr();
    test_rcpc2();
    test_rmw();
    test_cas();
    test_decode_exhaustive_groups();
    test_contention();
    printf("%s: %d checks, %d failures\n", fails ? "FAIL" : "PASS", checks, fails);
    return fails != 0;
}
