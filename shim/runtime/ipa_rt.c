/* Runtime startup and diagnostics.
 *
 * Load order: libccshim.dylib is an LC_LOAD_DYLIB dependency of the patched
 * executable, so dyld runs this constructor before any initializer of the main
 * image (the first of which faults on XPACI at +0x4818).
 *
 * Environment:
 *   IPADCC_RT=0          do not install anything (A/B baseline)
 *   IPADCC_STATS=/abs    stats file (see ipa_stats.h); anonymous memory otherwise
 *   IPADCC_MODE=str      copied into the stats header
 *   IPADCC_SAMPLER=0     no sampler thread
 *   IPADCC_VMSCAN_S=n    VM scan period in seconds (default 2, 0 = off)
 *   IPADCC_REASSERT=1    reinstall the handler if the disposition was replaced
 *                        behind the interposer (default: record and keep going)
 *   IPADCC_EXC_STRIP=1   remove EXC_MASK_BAD_INSTRUCTION from exception port
 *                        registrations (default: observe only)
 */
#include <mach/mach_time.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ipa_internal.h"
#include "ipa_rt.h"

static uint64_t g_ctor_mach;

static int env_flag(const char *name, int dflt)
{
    const char *v = getenv(name);
    if (!v || !*v) return dflt;
    return !(v[0] == '0' && v[1] == 0);
}

static void prewarm(void)
{
    /* Bind and fault in everything the handler may reach. */
    struct sigaction q;
    sigaction(SIGILL, 0, &q);
    sigset_t m;
    pthread_sigmask(SIG_BLOCK, 0, &m);
    (void)getpid();
    (void)mach_absolute_time();
    (void)tid_hash();
    uint64_t cell = 0x1000;
    struct ipa_ctx c;
    memset(&c, 0, sizeof c);
    c.x[0] = (uint64_t)(uintptr_t)&cell;
    c.x[1] = 1;
    (void)ipa_memory(0xf8e10002u, &c);   /* ldaddal x1, x2, [x0] */
    (void)ipa_memory(0xf8bfc003u, &c);   /* ldapr x3, [x0] */
    (void)ipa_numeric(0u, &c);
    struct ipa_hit h;
    (void)ipa_map_lookup(0, &h);
    (void)kill(getpid(), 0);             /* binds kill(); signal 0 sends nothing */
}

__attribute__((constructor)) static void ipa_rt_init(void)
{
    g_ctor_mach = mach_absolute_time();
    if (!env_flag("IPADCC_RT", 1)) return;
    g_st = ipa_stats_open();
    if (!g_st) return;
    g_reassert = env_flag("IPADCC_REASSERT", 0);
    g_exc_strip = env_flag("IPADCC_EXC_STRIP", 0);
    const char *vs = getenv("IPADCC_VMSCAN_S");
    if (vs) g_vmscan_s = (unsigned)strtoul(vs, 0, 10);
    if (g_reassert) g_st->flags |= 4;

    ipa_maps_init();
    prewarm();
    ipa_sigill_install(g_ctor_mach);
    atexit(ipa_at_exit);
    if (env_flag("IPADCC_SAMPLER", 1)) ipa_sampler_start();
}

/* ------------------------------------------------------ test/diag API */

int ipa_rt_installed(void) { return g_installed; }
int ipa_rt_check_owner(void) { return g_st ? ipa_check_owner() : 0; }
uint64_t ipa_rt_ctor_mach(void) { return g_ctor_mach; }
const struct ipa_stats *ipa_rt_stats(void) { return g_st; }

int ipa_rt_lookup(uint64_t pc, unsigned *source, uint64_t *offset, unsigned *slot, unsigned *gen)
{
    struct ipa_hit h;
    if (!g_st || !ipa_map_lookup(pc, &h)) return 0;
    if (source) *source = h.source;
    if (offset) *offset = pc - h.base;
    if (slot) *slot = h.slot;
    if (gen) *gen = h.gen;
    return 1;
}

void ipa_rt_mark(uint64_t phase)
{
    ipa_ev(IPA_EV_MARK, phase, 0, 0, 0);
}
