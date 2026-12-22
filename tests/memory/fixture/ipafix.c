/* Signed device fixture (iOS arm64, links libccshim.dylib).
 *
 *   ipafix                 run every test, JSONL on stdout, exit 0 iff all pass
 *   ipafix child <case>    helper for death tests (unknown|unsafe|async)
 *
 * Tests (ids):
 *   order.ctor          dependent-dylib constructor ran before this image's
 *                       initializer, which executes xpaci x30 + ldapr like claude +0x480c
 *   vec.<id>            generated vectors (trap result vs reference model) with
 *                       X/SP/NZCV/Q canaries, red zone and memory window checks
 *   prior.virtualized   program SIGILL handler becomes the forwarding target
 *   async.kill          kill()/pthread_kill SIGILL is forwarded, not emulated
 *   sigreturn.edit      saved NZCV/NEON/FPSR edits survive sigreturn (SIGTRAP)
 *   stack.main|noalt|alt  red zone intact; altstack keeps the thread stack clean
 *   mt.ldaddal|mt.casal two-thread contention, exact totals
 *   mt.mp               STLUR/LDAPR message passing, zero violations
 *   jit.icache|jit.clear_cache  trap in generated code, attribution
 *   rate.<form>         calibrated incremental cost per trap (us)
 *   stats.exact         runtime counters equal the traps this process executed
 *   child.<case>        spawned child under a 10 s deadline: unknown/unsafe/async die
 *                       with SIGILL and first_* evidence; prior_unknown runs a
 *                       program handler that itself traps (must terminate, not
 *                       spin); masked blocks SIGILL every way and still traps
 */
#include <errno.h>
#include <stdarg.h>
#include <inttypes.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach-o/dyld_images.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/ucontext.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>

#include "runtime/ipa_rt.h"
#include "runtime/ipa_stats.h"

extern char **environ;

struct hregs {
    uint64_t x[31];
    uint64_t sp;
    uint64_t nzcv;
    uint64_t pad;
    uint8_t q[32][16];
} __attribute__((aligned(16)));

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

extern uint64_t init_probe(void);
extern uint64_t trap_ldaddal(uint64_t *, uint64_t);
extern uint64_t native_ldaddal(uint64_t *, uint64_t);
extern uint64_t trap_casal(uint64_t *, uint64_t, uint64_t);
extern uint64_t native_casal(uint64_t *, uint64_t, uint64_t);
extern uint32_t trap_ldapr_w(uint32_t *);
extern uint32_t native_ldar_w(uint32_t *);
extern void trap_stlur_w(uint32_t *, uint32_t);
extern void native_stlr_w(uint32_t *, uint32_t);
extern uint64_t trap_xpaci(uint64_t);
extern void native_nop(void);
extern uint8_t trap_swpb(uint8_t *, uint8_t);
extern uint64_t trap_unknown(void);
extern uint64_t trap_stack_probe(uint64_t, uint64_t *);
extern void brk_probe(uint64_t out[4]);
extern void ccshim_clear_cache(void *, void *) __asm__("___clear_cache");
extern void sys_icache_invalidate(void *, size_t);

uint64_t g_guard = 0x5a5a;
static uint64_t g_init_mach, g_init_val;
static int g_init_ok, g_init_installed;
static uint64_t g_traps;        /* traps this process executed on purpose (sync) */
static int g_fails, g_tests;

__attribute__((constructor)) static void fixture_init(void)
{
    g_init_mach = mach_absolute_time();
    g_init_installed = ipa_rt_installed();
    g_init_val = init_probe();
    g_init_ok = 1;
    g_traps += 2;
}

static void result(const char *id, int pass, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void result(const char *id, int pass, const char *fmt, ...)
{
    char buf[1024] = "";
    if (fmt) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(buf, sizeof buf, fmt, ap);
        va_end(ap);
    }
    g_tests++;
    if (!pass) g_fails++;
    printf("{\"v\":1,\"id\":\"%s\",\"pass\":%s,\"detail\":\"%s\"}\n", id, pass ? "true" : "false", buf);
    fflush(stdout);
}

static double mach_us(uint64_t d)
{
    static mach_timebase_info_data_t tb;
    if (!tb.denom) mach_timebase_info(&tb);
    return (double)d * tb.numer / tb.denom / 1000.0;
}

/* ---------------------------------------------------------------- prior */

static volatile int g_fault_seen;
static volatile int g_fault_code, g_fault_pid;
static volatile unsigned g_fault_class;   /* exception class the CPU reported; 0 = undefined instruction */
static volatile uint64_t g_fault_addr, g_fault_pc;

static void fixture_sigill(int sig, siginfo_t *si, void *uap)
{
    ucontext_t *uc = (ucontext_t *)uap;
    (void)sig;
    g_fault_seen++;
    g_fault_code = si ? si->si_code : -1;
    g_fault_pid = si ? si->si_pid : -1;
    g_fault_addr = si ? (uint64_t)(uintptr_t)si->si_addr : 0;
    g_fault_pc = uc->uc_mcontext->__ss.__pc;
    g_fault_class = uc->uc_mcontext->__es.__esr >> 26;
    /* A sent signal interrupted an instruction that still has to run; siginfo looks the same for both. */
    if (g_fault_class == 0) uc->uc_mcontext->__ss.__pc += 4;
}

static void install_prior(void)
{
    struct sigaction a, q;
    memset(&a, 0, sizeof a);
    a.sa_sigaction = fixture_sigill;
    a.sa_flags = SA_SIGINFO;
    sigemptyset(&a.sa_mask);
    sigaction(SIGILL, &a, 0);
    memset(&q, 0, sizeof q);
    sigaction(SIGILL, 0, &q);
    const struct ipa_stats *st = ipa_rt_stats();
    int interposed = st && (st->flags & 2);
    int lost = ipa_rt_check_owner();
    result("prior.virtualized", (q.sa_sigaction == fixture_sigill) && !lost && ipa_rt_installed(),
           "query_returns_fixture=%d interposing_observed=%d owner_lost=%d installed=%d",
           q.sa_sigaction == fixture_sigill, interposed, lost, ipa_rt_installed());
}

/* -------------------------------------------------------------- vectors */

static uint8_t vstack[65536] __attribute__((aligned(16384)));
#define MOFF 49152

static void run_vectors(void)
{
    uint8_t *M = vstack + MOFF;
    int npass = 0, nfail = 0;
    for (int i = 0; i < NVEC; i++) {
        const struct vec *v = &VECS[i];
        struct hregs r, init;
        memset(&r, 0, sizeof r);
        for (int k = 0; k < 31; k++)
            r.x[k] = (v->amask >> k & 1) ? (uint64_t)(uintptr_t)(M + v->off[k]) : v->x0[k];
        r.sp = (uint64_t)(uintptr_t)(M + v->off[31]);
        r.nzcv = v->nzcv;
        for (int q = 0; q < 32; q++)
            for (int b = 0; b < 16; b++) r.q[q][b] = (uint8_t)((q * 16 + b) ^ (i * 7));
        init = r;
        memcpy(M + VWIN_LO, v->mem0, VWIN);
        g_fault_seen = 0;
        v->fn(&r);
        g_traps++;
        char why[256] = "";
        int ok = 1;
        if (v->fault ? g_fault_seen != 1 : g_fault_seen != 0) {
            ok = 0;
            snprintf(why, sizeof why, "fault_seen=%d expected_fault=%d", g_fault_seen, v->fault);
        }
        for (int k = 0; ok && k < 31; k++) {
            if (k == 18) continue;   /* platform register: not preserved by the kernel */
            uint64_t want = v->fault ? init.x[k]
                            : ((v->omask >> k & 1) ? (uint64_t)(uintptr_t)(M + v->off[k]) : v->x1[k]);
            if (r.x[k] != want) {
                ok = 0;
                snprintf(why, sizeof why, "x%d=%016" PRIx64 " want %016" PRIx64, k, r.x[k], want);
            }
        }
        if (ok && r.sp != init.sp) { ok = 0; snprintf(why, sizeof why, "sp changed"); }
        if (ok && (r.nzcv & 0xf0000000u) != (init.nzcv & 0xf0000000u)) {
            ok = 0;
            snprintf(why, sizeof why, "nzcv %08" PRIx64 " want %08" PRIx64, r.nzcv, init.nzcv);
        }
        if (ok && memcmp(r.q, init.q, sizeof r.q)) { ok = 0; snprintf(why, sizeof why, "q changed"); }
        if (ok && memcmp(M + VWIN_LO, v->fault ? v->mem0 : v->mem1, VWIN)) {
            int at = 0;
            const uint8_t *e = v->fault ? v->mem0 : v->mem1;
            while (at < VWIN && M[VWIN_LO + at] == e[at]) at++;
            ok = 0;
            snprintf(why, sizeof why, "mem differs at window offset %d (M%+d): %02x want %02x", at, at + VWIN_LO,
                     M[VWIN_LO + at], e[at]);
        }
        if (ok) npass++;
        else { nfail++; char id[160]; snprintf(id, sizeof id, "vec.%s", v->id); result(id, 0, "%s word=%08x", why, v->word); }
    }
    result("vec.summary", nfail == 0, "vectors=%d pass=%d fail=%d", NVEC, npass, nfail);
}

/* ------------------------------------------------------------ async/brk */

static void test_async(void)
{
    const struct ipa_stats *st = ipa_rt_stats();
    uint64_t handled = st->rejects[IPA_REJ_HANDLED], async = st->rejects[IPA_REJ_ASYNC];
    g_fault_seen = 0;
    pthread_kill(pthread_self(), SIGILL);
    int a1 = g_fault_seen, code1 = g_fault_code, pid1 = g_fault_pid;
    unsigned class1 = g_fault_class;
    g_fault_seen = 0;
    kill(getpid(), SIGILL);
    int a2 = g_fault_seen, code2 = g_fault_code, pid2 = g_fault_pid;
    unsigned class2 = g_fault_class;
    handled = st->rejects[IPA_REJ_HANDLED] - handled;
    async = st->rejects[IPA_REJ_ASYNC] - async;
    result("async.kill", a1 == 1 && a2 == 1 && handled == 0 && async == 2,
           "pthread_kill: seen=%d si_code=%d si_pid=%d class=0x%02x; kill: seen=%d si_code=%d si_pid=%d class=0x%02x; "
           "handled_delta=%" PRIu64 " async_delta=%" PRIu64,
           a1, code1, pid1, class1, a2, code2, pid2, class2, handled, async);
    /* evidence for the sync-fault test: what a real undefined instruction looks like */
    g_fault_seen = 0;
    async = st->rejects[IPA_REJ_ASYNC];
    uint64_t r = trap_unknown();
    g_traps++;
    async = st->rejects[IPA_REJ_ASYNC] - async;
    result("sync.siginfo", g_fault_seen == 1 && r == 0x1234 && async == 0,
           "unknown word forwarded: seen=%d si_code=%d si_pid=%d class=0x%02x si_addr_eq_pc=%d async_delta=%" PRIu64,
           g_fault_seen, g_fault_code, g_fault_pid, g_fault_class, g_fault_addr == g_fault_pc, async);
}

static void fixture_sigtrap(int sig, siginfo_t *si, void *uap)
{
    ucontext_t *uc = (ucontext_t *)uap;
    (void)sig; (void)si;
    uc->uc_mcontext->__ss.__cpsr = (uc->uc_mcontext->__ss.__cpsr & 0x0fffffffu) | 0xa0000000u;
    uc->uc_mcontext->__ns.__v[5] = ((__uint128_t)0x1122334455667788ull << 64) | 0x99aabbccddeeff00ull;
    uc->uc_mcontext->__ns.__fpsr |= 0x10u;   /* IXC sticky */
    uc->uc_mcontext->__ss.__pc += 4;
}

static void test_sigreturn(void)
{
    struct sigaction a, old;
    memset(&a, 0, sizeof a);
    a.sa_sigaction = fixture_sigtrap;
    a.sa_flags = SA_SIGINFO;
    sigaction(SIGTRAP, &a, &old);
    uint64_t out[4] = {0};
    brk_probe(out);
    sigaction(SIGTRAP, &old, 0);
    result("sigreturn.edit",
           (out[0] & 0xf0000000u) == 0xa0000000u && out[1] == 0x99aabbccddeeff00ull && out[2] == 0x1122334455667788ull &&
               (out[3] & 0x10u),
           "nzcv=%08" PRIx64 " q5=%016" PRIx64 ":%016" PRIx64 " fpsr=%08" PRIx64, out[0], out[2], out[1], out[3]);
}

/* -------------------------------------------------------------- stacks */

static uint64_t g_valid = 42;

struct probe_res { uint32_t below, redzone; int handled; };

static void probe(struct probe_res *p)
{
    uint64_t h0 = ipa_rt_stats()->rejects[IPA_REJ_HANDLED];
    uint64_t r = trap_stack_probe(0xfeedfacecafebeefull, &g_valid);
    __atomic_fetch_add(&g_traps, 1, __ATOMIC_RELAXED);
    p->below = (uint32_t)r;
    p->redzone = (uint32_t)(r >> 32);
    p->handled = ipa_rt_stats()->rejects[IPA_REJ_HANDLED] > h0;
}

static void *probe_thread(void *arg)
{
    struct probe_res *p = (struct probe_res *)arg;
    if (p->handled == 1) {   /* request: use an alternate stack */
        stack_t ss;
        ss.ss_sp = malloc(65536);
        ss.ss_size = 65536;
        ss.ss_flags = 0;
        sigaltstack(&ss, 0);
    }
    probe(p);
    return 0;
}

static void test_stacks(void)
{
    struct probe_res m = {0};
    probe(&m);
    result("stack.main", m.handled && m.redzone == 0, "redzone_bad=%u below_bad=%u", m.redzone, m.below);
    struct probe_res a = {0, 0, 0}, b = {0, 0, 1};
    pthread_t t;
    pthread_create(&t, 0, probe_thread, &a);
    pthread_join(t, 0);
    result("stack.noalt", a.handled && a.redzone == 0 && a.below > 0,
           "redzone_bad=%u below_bad=%u (frame on thread stack expected)", a.redzone, a.below);
    pthread_create(&t, 0, probe_thread, &b);
    pthread_join(t, 0);
    result("stack.alt", b.handled && b.redzone == 0 && b.below == 0,
           "redzone_bad=%u below_bad=%u (frame on altstack expected)", b.redzone, b.below);
}

/* -------------------------------------------------------- contention/mp */

#define MT_N 50000
static uint64_t g_ctr, g_cas;
static uint32_t g_flag, g_data;
static volatile int g_go;
static uint64_t g_mp_viol, g_mp_seen;

static void *mt_worker(void *arg)
{
    (void)arg;
    while (!g_go) {}
    for (int i = 0; i < MT_N; i++) {
        trap_ldaddal(&g_ctr, 1);
        for (;;) {
            uint64_t cur = __atomic_load_n(&g_cas, __ATOMIC_RELAXED);
            uint64_t old = trap_casal(&g_cas, cur, cur + 1);
            __atomic_fetch_add(&g_traps, 1, __ATOMIC_RELAXED);
            if (old == cur) break;
        }
    }
    __atomic_fetch_add(&g_traps, MT_N, __ATOMIC_RELAXED);
    return 0;
}

static void *mp_writer(void *arg)
{
    (void)arg;
    while (!g_go) {}
    for (uint32_t i = 1; i <= MT_N; i++) {
        __atomic_store_n(&g_data, i, __ATOMIC_RELAXED);
        trap_stlur_w(&g_flag, i);            /* release */
    }
    __atomic_fetch_add(&g_traps, MT_N, __ATOMIC_RELAXED);
    return 0;
}

static void *mp_reader(void *arg)
{
    (void)arg;
    while (!g_go) {}
    uint32_t last = 0;
    uint64_t n = 0;
    while (last < MT_N) {
        uint32_t f = trap_ldapr_w(&g_flag);  /* acquire */
        n++;
        uint32_t d = __atomic_load_n(&g_data, __ATOMIC_RELAXED);
        if (d < f) g_mp_viol++;
        if (f < last) g_mp_viol++;
        last = f;
    }
    g_mp_seen = n;
    __atomic_fetch_add(&g_traps, n, __ATOMIC_RELAXED);
    return 0;
}

static void test_mt(void)
{
    pthread_t a, b;
    g_go = 0;
    pthread_create(&a, 0, mt_worker, 0);
    pthread_create(&b, 0, mt_worker, 0);
    uint64_t t0 = mach_absolute_time();
    g_go = 1;
    pthread_join(a, 0);
    pthread_join(b, 0);
    double us = mach_us(mach_absolute_time() - t0);
    result("mt.ldaddal", g_ctr == 2 * MT_N, "total=%" PRIu64 " want %d", g_ctr, 2 * MT_N);
    result("mt.casal", g_cas == 2 * MT_N, "total=%" PRIu64 " want %d elapsed_us=%.0f", g_cas, 2 * MT_N, us);
    g_go = 0;
    pthread_create(&a, 0, mp_writer, 0);
    pthread_create(&b, 0, mp_reader, 0);
    g_go = 1;
    pthread_join(a, 0);
    pthread_join(b, 0);
    result("mt.mp", g_mp_viol == 0, "violations=%" PRIu64 " reader_traps=%" PRIu64, g_mp_viol, g_mp_seen);
}

/* ----------------------------------------------------------------- jit */

static void test_jit(int use_clear_cache)
{
    const char *id = use_clear_cache ? "jit.clear_cache" : "jit.icache";
    /* iPadOS 16.7 refuses every MAP_JIT mapping (EINVAL), with Claude's entitlements too, and takes the
     * execute right off a writable one. Write first, then make it executable. */
    uint32_t *p = mmap(0, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (p == MAP_FAILED) { result(id, 0, "mmap failed errno=%d", errno); return; }
    p[0] = 0xf8e10002u;   /* ldaddal x1, x2, [x0] */
    p[1] = 0xaa0203e0u;   /* mov x0, x2 */
    p[2] = 0xd65f03c0u;   /* ret */
    if (mprotect(p, 16384, PROT_READ | PROT_EXEC) != 0) {
        result(id, 0, "mprotect to r-x failed errno=%d", errno);
        munmap(p, 16384);
        return;
    }
    if (use_clear_cache) ccshim_clear_cache(p, p + 3);
    else sys_icache_invalidate(p, 12);
    unsigned src = 99, slot = 0, gen = 0;
    uint64_t off = 0;
    int known = ipa_rt_lookup((uint64_t)(uintptr_t)p, &src, &off, &slot, &gen);
    uint64_t cell = 10;
    g_fault_seen = 0;
    uint64_t (*fn)(uint64_t *, uint64_t) = (uint64_t (*)(uint64_t *, uint64_t))(uintptr_t)p;
    uint64_t old = fn(&cell, 5);
    g_traps++;
    result(id, known && src == IPA_SRC_JIT && old == 10 && cell == 15 && !g_fault_seen,
           "attributed=%d source=%u map=m%ug%u offset=0x%" PRIx64 " old=%" PRIu64 " cell=%" PRIu64 " fault=%d", known, src,
           slot, gen, off, old, cell, g_fault_seen);
    munmap(p, 16384);
}

/* --------------------------------------------------------- attribution */

static void test_attr(void)
{
    unsigned src = 99, slot = 0, gen = 0;
    uint64_t off = 0;
    int k = ipa_rt_lookup((uint64_t)(uintptr_t)init_probe, &src, &off, &slot, &gen);
    result("attr.text", k && src == IPA_SRC_TEXT, "known=%d source=%u offset=0x%" PRIx64, k, src, off);
    struct task_dyld_info di;
    mach_msg_type_number_t n = TASK_DYLD_INFO_COUNT;
    uint64_t dy = 0;
    if (task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&di, &n) == KERN_SUCCESS && di.all_image_info_addr)
        dy = (uint64_t)(uintptr_t)((const struct dyld_all_image_infos *)(uintptr_t)di.all_image_info_addr)->dyldImageLoadAddress;
    src = 99;
    k = dy ? ipa_rt_lookup(dy + 0x1000, &src, &off, &slot, &gen) : 0;
    result("attr.dyld", k && src == IPA_SRC_FOREIGN, "dyld=0x%" PRIx64 " known=%d source=%u map=m%ug%u", dy, k, src, slot, gen);
    src = 99;
    k = ipa_rt_lookup((uint64_t)(uintptr_t)getpid, &src, &off, &slot, &gen);
    result("attr.libsystem", k && src == IPA_SRC_FOREIGN, "known=%d source=%u", k, src);
}

/* --------------------------------------------------------------- rates */

#define RATE_N 20000

static void rate(const char *name, uint64_t trap_t, uint64_t native_t)
{
    double t = mach_us(trap_t) / RATE_N, n = mach_us(native_t) / RATE_N;
    char id[64];
    snprintf(id, sizeof id, "rate.%s", name);
    result(id, 1, "trap_us=%.3f native_us=%.4f incremental_us=%.3f n=%d", t, n, t - n, RATE_N);
}

static void test_rates(void)
{
    uint64_t cell = 0, t0, t1, t2;
    uint32_t w = 0;
    uint8_t b = 0;
    t0 = mach_absolute_time();
    for (int i = 0; i < RATE_N; i++) trap_ldaddal(&cell, 1);
    t1 = mach_absolute_time();
    for (int i = 0; i < RATE_N; i++) native_ldaddal(&cell, 1);
    t2 = mach_absolute_time();
    rate("ldaddal", t1 - t0, t2 - t1);
    t0 = mach_absolute_time();
    for (int i = 0; i < RATE_N; i++) trap_casal(&cell, cell, cell + 1);
    t1 = mach_absolute_time();
    for (int i = 0; i < RATE_N; i++) native_casal(&cell, cell, cell + 1);
    t2 = mach_absolute_time();
    rate("casal", t1 - t0, t2 - t1);
    t0 = mach_absolute_time();
    for (int i = 0; i < RATE_N; i++) (void)trap_ldapr_w(&w);
    t1 = mach_absolute_time();
    for (int i = 0; i < RATE_N; i++) (void)native_ldar_w(&w);
    t2 = mach_absolute_time();
    rate("ldapr", t1 - t0, t2 - t1);
    t0 = mach_absolute_time();
    for (int i = 0; i < RATE_N; i++) trap_stlur_w(&w, (uint32_t)i);
    t1 = mach_absolute_time();
    for (int i = 0; i < RATE_N; i++) native_stlr_w(&w, (uint32_t)i);
    t2 = mach_absolute_time();
    rate("stlur", t1 - t0, t2 - t1);
    t0 = mach_absolute_time();
    for (int i = 0; i < RATE_N; i++) (void)trap_xpaci(0x100004818ull);
    t1 = mach_absolute_time();
    for (int i = 0; i < RATE_N; i++) native_nop();
    t2 = mach_absolute_time();
    rate("xpaci", t1 - t0, t2 - t1);
    t0 = mach_absolute_time();
    for (int i = 0; i < RATE_N; i++) (void)trap_swpb(&b, 1);
    t1 = mach_absolute_time();
    rate("swpb", t1 - t0, 0);
    g_traps += 6ull * RATE_N;
}

/* ---------------------------------------------------------------- stats */

static void test_stats(void)
{
    const struct ipa_stats *st = ipa_rt_stats();
    uint64_t total = 0, lost = 0;
    for (int s = 0; s < IPA_NSRC; s++)
        for (int f = 0; f < IPA_NFAM; f++) { total += st->counts[s][f]; lost += st->lost[s][f]; }
    result("stats.exact", total == g_traps && lost == 0,
           "counted=%" PRIu64 " executed=%" PRIu64 " lost=%" PRIu64 " handled=%" PRIu64 " unrecognized=%" PRIu64
           " unsafe=%" PRIu64 " async=%" PRIu64 " sites=%" PRIu64,
           total, g_traps, lost, st->rejects[IPA_REJ_HANDLED], st->rejects[IPA_REJ_UNRECOGNIZED],
           st->rejects[IPA_REJ_UNSAFE], st->rejects[IPA_REJ_ASYNC], st->sites_used);
}

/* --------------------------------------------------------------- death */

/* Children run each case with a deadline: a hang is a failure, never a stall. */

static volatile uint64_t g_child_cell;

/* Like a crash reporter in the main image: executes trapping words while
 * handling the unknown fault, then restores the default and returns. */
static void child_prior(int sig, siginfo_t *si, void *uap)
{
    (void)sig; (void)si; (void)uap;
    trap_ldaddal((uint64_t *)&g_child_cell, 1);
    (void)trap_ldapr_w((uint32_t *)&g_child_cell);
    struct sigaction d;
    memset(&d, 0, sizeof d);
    d.sa_handler = SIG_DFL;
    sigaction(SIGILL, &d, 0);
}

static void child_usr1(int sig)
{
    (void)sig;
    trap_ldaddal((uint64_t *)&g_child_cell, 1);
}

static int child_main(const char *c)
{
    if (!strcmp(c, "unknown")) trap_unknown();
    else if (!strcmp(c, "unsafe")) trap_xpaci(0x002a000100004818ull);
    else if (!strcmp(c, "async")) kill(getpid(), SIGILL);
    else if (!strcmp(c, "prior_unknown")) {
        struct sigaction a;
        memset(&a, 0, sizeof a);
        a.sa_sigaction = child_prior;
        a.sa_flags = SA_SIGINFO;
        sigfillset(&a.sa_mask);
        sigaction(SIGILL, &a, 0);
        trap_unknown();
    } else if (!strcmp(c, "masked")) {
        sigset_t all;
        sigfillset(&all);
        pthread_sigmask(SIG_BLOCK, &all, 0);          /* SIGILL stripped by the runtime */
        trap_ldaddal((uint64_t *)&g_child_cell, 1);
        sigprocmask(SIG_SETMASK, &all, 0);
        trap_ldaddal((uint64_t *)&g_child_cell, 1);
        sigset_t none;
        sigemptyset(&none);
        pthread_sigmask(SIG_SETMASK, &none, 0);
        struct sigaction a;
        memset(&a, 0, sizeof a);
        a.sa_handler = child_usr1;
        sigfillset(&a.sa_mask);                       /* SIGILL stripped from sa_mask */
        sigaction(SIGUSR1, &a, 0);
        raise(SIGUSR1);
        return g_child_cell == 3 ? 0 : 8;
    }
    usleep(100000);
    return 7;   /* reaching here is a failure */
}

static void test_child(const char *self, const char *c, int want_sig, int want_exit, unsigned want_status)
{
    char id[64];
    snprintf(id, sizeof id, "child.%s", c);
    char *argv[] = {(char *)self, "child", (char *)c, 0};
    pid_t pid;
    if (posix_spawn(&pid, self, 0, 0, argv, environ) != 0) { result(id, 0, "posix_spawn failed errno=%d", errno); return; }
    int status = 0, hung = 0;
    uint64_t t0 = mach_absolute_time();
    for (;;) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) break;
        if (r < 0) { result(id, 0, "waitpid errno=%d", errno); return; }
        if (mach_us(mach_absolute_time() - t0) > 10e6) {
            hung = 1;
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            break;
        }
        usleep(10000);
    }
    double ms = mach_us(mach_absolute_time() - t0) / 1000.0;
    int sig = WIFSIGNALED(status) ? WTERMSIG(status) : 0;
    int ex = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    unsigned cst = 99;
    int have = 0, first = 0;
    uint64_t nested = 0, strips = 0;
    const char *path = getenv("IPADCC_STATS");
    if (path) {
        char p[1024];
        snprintf(p, sizeof p, "%s.%d", path, (int)pid);
        int fd = open(p, O_RDONLY);
        if (fd >= 0) {
            struct ipa_stats *st = mmap(0, sizeof *st, PROT_READ, MAP_SHARED, fd, 0);
            if (st != MAP_FAILED) {
                have = 1;
                cst = st->status;
                first = want_status == IPA_ST_STOP_UNKNOWN ? (int)st->first_unknown.set
                        : want_status == IPA_ST_STOP_UNSAFE ? (int)st->first_unsafe.set
                        : want_status == IPA_ST_STOP_FOREIGN ? (int)st->first_foreign.set
                                                             : 1;
                nested = st->rejects[IPA_REJ_NESTED_FORWARD];
                strips = st->rejects[IPA_REJ_MASK_STRIPS];
                munmap(st, sizeof *st);
            }
            close(fd);
        }
    }
    int ok = !hung && sig == want_sig && (want_sig || ex == want_exit) &&
             (!path || (have && cst == want_status && first == 1));
    result(id, ok,
           "hung=%d term_signal=%d exit=%d ms=%.0f stats=%d status=%u want=%u first_set=%d nested_forward=%" PRIu64
           " mask_strips=%" PRIu64,
           hung, sig, ex, ms, have, cst, want_status, first, nested, strips);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "child")) return child_main(argv[2]);
    result("order.ctor", g_init_ok && g_init_installed && ipa_rt_ctor_mach() <= g_init_mach && g_init_val == 0x5a5a,
           "init_ok=%d installed_at_init=%d ctor_mach=%" PRIu64 " init_mach=%" PRIu64, g_init_ok, g_init_installed,
           ipa_rt_ctor_mach(), g_init_mach);
    install_prior();
    run_vectors();
    test_async();
    test_sigreturn();
    test_stacks();
    test_mt();
    test_attr();
    test_jit(0);
    test_jit(1);
    test_rates();
    test_stats();
    test_child(argv[0], "unknown", SIGILL, 0, IPA_ST_STOP_UNKNOWN);
    test_child(argv[0], "unsafe", SIGILL, 0, IPA_ST_STOP_UNSAFE);
    test_child(argv[0], "async", SIGILL, 0, IPA_ST_STOP_FOREIGN);
    test_child(argv[0], "prior_unknown", SIGILL, 0, IPA_ST_STOP_UNKNOWN);
    test_child(argv[0], "masked", 0, 0, IPA_ST_EXITED);
    printf("{\"v\":1,\"id\":\"summary\",\"pass\":%s,\"detail\":\"tests=%d failures=%d\"}\n", g_fails ? "false" : "true",
           g_tests, g_fails);
    return g_fails != 0;
}
