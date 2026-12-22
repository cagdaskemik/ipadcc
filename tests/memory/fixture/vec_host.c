/* Host check: the device fixture vectors (gen.py reference model) against
 * shim/runtime/ipa_memory.c through the handler's own interface. Expected faults
 * must return 0 or -1 with no context or memory mutation.
 *   cc -std=gnu11 -Ishim -I$GEN -DVEC_HOST vec_host.c shim/runtime/ipa_memory.c
 */
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "runtime/ctx.h"

struct hregs;
struct vec {
    const char *id, *family;
    uint32_t word;
    void (*fn)(struct hregs *);
    uint32_t amask;
    int32_t off[32];
    uint64_t x0[31], x1[31];
    uint32_t omask;
    uint8_t mem0[256], mem1[256];
    uint32_t nzcv;
    int fault;
};
#include "vectors.h"

static uint8_t stack[65536] __attribute__((aligned(16384)));

int main(void)
{
    uint8_t *M = stack + 49152;
    int fails = 0, faults = 0;
    for (int i = 0; i < NVEC; i++) {
        const struct vec *v = &VECS[i];
        struct ipa_ctx c, o;
        memset(&c, 0, sizeof c);
        for (int k = 0; k < 31; k++)
            c.x[k] = (v->amask >> k & 1) ? (uint64_t)(uintptr_t)(M + v->off[k]) : v->x0[k];
        c.sp = (uint64_t)(uintptr_t)(M + v->off[31]);
        c.pc = 0x100004818ull;
        c.nzcv = v->nzcv;
        for (int q = 0; q < 32; q++)
            for (int b = 0; b < 16; b++) c.q[q][b] = (uint8_t)(q * 16 + b);
        o = c;
        memcpy(M + VWIN_LO, v->mem0, VWIN);
        int r = ipa_memory(v->word, &c);
        char why[200] = "";
        if (v->fault) {
            faults++;
            if (r == 1) snprintf(why, sizeof why, "handled, expected refusal");
            else if (memcmp(&c, &o, sizeof c)) snprintf(why, sizeof why, "context mutated on %d", r);
            else if (memcmp(M + VWIN_LO, v->mem0, VWIN)) snprintf(why, sizeof why, "memory mutated on %d", r);
        } else if (r != 1) {
            snprintf(why, sizeof why, "returned %d", r);
        } else {
            for (int k = 0; k < 31 && !why[0]; k++) {
                uint64_t want = (v->omask >> k & 1) ? (uint64_t)(uintptr_t)(M + v->off[k]) : v->x1[k];
                if (c.x[k] != want)
                    snprintf(why, sizeof why, "x%d=%016" PRIx64 " want %016" PRIx64, k, c.x[k], want);
            }
            if (!why[0] && (c.sp != o.sp || c.pc != o.pc || c.nzcv != o.nzcv || c.fpcr != o.fpcr ||
                            c.fpsr != o.fpsr || memcmp(c.q, o.q, sizeof c.q)))
                snprintf(why, sizeof why, "sp/pc/nzcv/fp/q changed");
            if (!why[0] && memcmp(M + VWIN_LO, v->mem1, VWIN)) {
                int at = 0;
                while (M[VWIN_LO + at] == v->mem1[at]) at++;
                snprintf(why, sizeof why, "mem at M%+d: %02x want %02x", at + VWIN_LO, M[VWIN_LO + at], v->mem1[at]);
            }
        }
        if (why[0]) {
            fails++;
            printf("FAIL %s word=%08x: %s\n", v->id, v->word, why);
        }
    }
    printf("%s: %d vectors (%d expected refusals), %d failures\n", fails ? "FAIL" : "PASS", NVEC, faults, fails);
    return fails != 0;
}
