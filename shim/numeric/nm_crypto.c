/* Integer SIMD/crypto families: CRC32/CRC32C, UDOT/SDOT, SHA3 (EOR3/BCAX/
 * RAX1/XAR) and SHA512 (H/H2/SU0/SU1). No FP state involved. All register
 * sources are snapshotted before the destination is written, so any
 * overlap (Vd == Vn == Vm ...) is handled. */
#include "nm_internal.h"

/* ---- CRC32{B,H,W,X} / CRC32C{B,H,W,X} ---------------------------------- */
/* sf 0 0 11010110 Rm 010 C sz Rn Rd. Reflected bitwise CRC: crc ^= byte,
 * eight right shifts with conditional XOR of the reflected polynomial, low
 * byte first, no pre/post complement. Wn seed, Wd result (zero-extended). */
int ipa_nm_crc(uint32_t w, struct ipa_ctx *c)
{
    if ((w & 0x7fe0e000u) != 0x1ac04000u)
        return 0;
    unsigned sf = w >> 31, sz = (w >> 10) & 3, cc = (w >> 12) & 1;
    if ((sf == 1) != (sz == 3))
        return 0; /* unallocated combinations */
    unsigned d = w & 31, n = (w >> 5) & 31, m = (w >> 16) & 31;
    uint32_t poly = cc ? 0x82f63b78u : 0xedb88320u;
    uint32_t crc = (uint32_t)nm_xr(c, n);
    uint64_t val = nm_xr(c, m);
    unsigned bytes = 1u << sz;
    for (unsigned i = 0; i < bytes; i++) {
        crc ^= (uint32_t)(val >> (8 * i)) & 0xffu;
        for (int k = 0; k < 8; k++)
            crc = (crc >> 1) ^ (poly & (0u - (crc & 1u)));
    }
    nm_xw(c, d, crc);
    return 1;
}

/* ---- UDOT/SDOT (vector and by element), 32-bit lanes ------------------- */
/* Vector:  0 Q U 01110 10 0 Rm 1 0010 1 Rn Rd
 * Element: 0 Q U 01111 10 L M Rm 1110 H 0 Rn Rd   (index = H:L, Vm = M:Rm)
 * d[e] += sum_{k<4} ext(n[4e+k]) * ext(m[4j+k]), j = e or index, mod 2^32. */
int ipa_nm_dot(uint32_t w, struct ipa_ctx *c)
{
    int idx;
    unsigned index = 0;
    if ((w & 0x9fe0fc00u) == 0x0e809400u)
        idx = 0;
    else if ((w & 0x9fc0f400u) == 0x0f80e000u) {
        idx = 1;
        index = (((w >> 11) & 1) << 1) | ((w >> 21) & 1);
    } else
        return 0;
    unsigned q = (w >> 30) & 1, u = (w >> 29) & 1;
    unsigned d = w & 31, n = (w >> 5) & 31, m = (w >> 16) & 31;
    /* Snapshot sources as 64-bit halves (no local arrays: keeps the object
     * free of stack-protector references). */
    uint64_t n0 = nm_q64(c, n, 0), n1 = nm_q64(c, n, 1);
    uint64_t m0 = nm_q64(c, m, 0), m1 = nm_q64(c, m, 1);
    uint64_t d0 = nm_q64(c, d, 0), d1 = nm_q64(c, d, 1);
    int lanes = q ? 4 : 2;
    uint64_t lo = 0, hi = 0;
    for (int e = 0; e < lanes; e++) {
        unsigned j = idx ? index : (unsigned)e;
        uint32_t sum = (uint32_t)((e < 2 ? d0 : d1) >> (32 * (e & 1)));
        uint32_t nw = (uint32_t)((e < 2 ? n0 : n1) >> (32 * (e & 1)));
        uint32_t mw = (uint32_t)((j < 2 ? m0 : m1) >> (32 * (j & 1)));
        for (int k = 0; k < 4; k++) {
            uint8_t a = (uint8_t)(nw >> (8 * k)), b = (uint8_t)(mw >> (8 * k));
            if (u)
                sum += (uint32_t)a * (uint32_t)b;
            else
                sum += (uint32_t)((int32_t)(int8_t)a * (int32_t)(int8_t)b);
        }
        if (e < 2)
            lo |= (uint64_t)sum << (32 * e);
        else
            hi |= (uint64_t)sum << (32 * (e - 2));
    }
    nm_qset(c, d, lo, hi);
    return 1;
}

static inline uint64_t ror64(uint64_t x, unsigned r)
{
    r &= 63;
    return r ? (x >> r) | (x << (64 - r)) : x;
}

/* ---- SHA3: EOR3, BCAX, RAX1, XAR --------------------------------------- */
int ipa_nm_sha3(uint32_t w, struct ipa_ctx *c)
{
    unsigned d = w & 31, n = (w >> 5) & 31, m = (w >> 16) & 31, a = (w >> 10) & 31;
    uint64_t nl = nm_q64(c, n, 0), nh = nm_q64(c, n, 1);
    uint64_t ml = nm_q64(c, m, 0), mh = nm_q64(c, m, 1);
    uint64_t rl, rh;
    if ((w & 0xffe08000u) == 0xce000000u) {          /* EOR3 Vd.16B, Vn, Vm, Va */
        rl = nl ^ ml ^ nm_q64(c, a, 0);
        rh = nh ^ mh ^ nm_q64(c, a, 1);
    } else if ((w & 0xffe08000u) == 0xce200000u) {   /* BCAX: n ^ (m & ~a) */
        rl = nl ^ (ml & ~nm_q64(c, a, 0));
        rh = nh ^ (mh & ~nm_q64(c, a, 1));
    } else if ((w & 0xffe0fc00u) == 0xce608c00u) {   /* RAX1 Vd.2D: n ^ rol(m,1) */
        rl = nl ^ ror64(ml, 63);
        rh = nh ^ ror64(mh, 63);
    } else if ((w & 0xffe00000u) == 0xce800000u) {   /* XAR Vd.2D, #imm6: ror(n ^ m) */
        unsigned imm = (w >> 10) & 63;
        rl = ror64(nl ^ ml, imm);
        rh = ror64(nh ^ mh, imm);
    } else {
        return 0;
    }
    nm_qset(c, d, rl, rh);
    return 1;
}

/* ---- SHA512H / SHA512H2 / SHA512SU0 / SHA512SU1 ------------------------- */
#define S0(x) (ror64(x, 28) ^ ror64(x, 34) ^ ror64(x, 39))
#define S1(x) (ror64(x, 14) ^ ror64(x, 18) ^ ror64(x, 41))
#define s0(x) (ror64(x, 1) ^ ror64(x, 8) ^ ((x) >> 7))
#define s1(x) (ror64(x, 19) ^ ror64(x, 61) ^ ((x) >> 6))
#define CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))

int ipa_nm_sha512(uint32_t w, struct ipa_ctx *c)
{
    unsigned d = w & 31, n = (w >> 5) & 31, m = (w >> 16) & 31;
    unsigned op;
    if ((w & 0xffe0f000u) == 0xce608000u && ((w >> 10) & 3) != 3)
        op = (w >> 10) & 3;                  /* 0 H, 1 H2, 2 SU1 */
    else if ((w & 0xfffffc00u) == 0xcec08000u)
        op = 3;                              /* SU0 */
    else
        return 0;
    uint64_t d0 = nm_q64(c, d, 0), d1 = nm_q64(c, d, 1);
    uint64_t n0 = nm_q64(c, n, 0), n1 = nm_q64(c, n, 1);
    uint64_t m0 = nm_q64(c, m, 0), m1 = nm_q64(c, m, 1);
    uint64_t h, l;
    switch (op) {
    case 0: /* high h = D1 + F(M1,N0,N1); low = D0 + F(M0+h, M1, N0) */
        h = d1 + S1(m1) + CH(m1, n0, n1);
        l = d0 + S1(m0 + h) + CH(m0 + h, m1, n0);
        break;
    case 1: /* high h = D1 + G(M0,M1,N0); low = D0 + G(h, M0, M1) */
        h = d1 + S0(m0) + MAJ(m0, m1, n0);
        l = d0 + S0(h) + MAJ(h, m0, m1);
        break;
    case 2: /* SU1: D += s1(N) + M per lane */
        l = d0 + s1(n0) + m0;
        h = d1 + s1(n1) + m1;
        break;
    default: /* SU0: D0 += s0(D1), D1 += s0(N0) */
        l = d0 + s0(d1);
        h = d1 + s0(n0);
        break;
    }
    nm_qset(c, d, l, h);
    return 1;
}
