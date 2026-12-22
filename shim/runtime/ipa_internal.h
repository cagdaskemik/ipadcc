/* Shared by the runtime's own files; not visible outside the dylib.
 *   ipa_rt.c      startup and diagnostics
 *   ipa_sigill.c  SIGILL handler, forwarding, signal and exception port interposers
 *   ipa_prior.c   the SIGILL disposition the program thinks it has
 *   ipa_maps.c    which executable mapping a pc belongs to
 *   ipa_stats.c   stats file, counters, sampler thread
 *   ipa_spawn.c   process launching
 *   ipa_dlopen.c  macOS framework paths
 */
#ifndef IPADCC_INTERNAL_H
#define IPADCC_INTERNAL_H
#include <mach/mach.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>

#include "ctx.h"
#include "ipa_stats.h"

#pragma GCC visibility push(hidden)

/* ipa_stats.c */
extern struct ipa_stats *g_st;   /* 0 until startup has opened it */
extern unsigned g_vmscan_s;      /* VM scan period in seconds, 0 = off */
struct ipa_hit;
struct ipa_stats *ipa_stats_open(void);
void ipa_sampler_start(void);
void ipa_at_exit(void);
void ipa_ev(uint32_t kind, uint64_t a, uint64_t b, uint64_t c, uint64_t d);
void ipa_site_hit(uint64_t key, uint32_t word, unsigned fam, unsigned src);
void ipa_record_first(struct ipa_stats_first *f, uint64_t pc, const struct ipa_hit *h, uint32_t word,
                      unsigned fam, unsigned reason, uint64_t value);
void ipa_interpose_seen(void);
uint64_t ipa_fnv64(const uint8_t *p, size_t n);

static inline void inc(uint64_t *p) { __atomic_fetch_add(p, 1, __ATOMIC_RELAXED); }
static inline void rej(unsigned i) { inc(&g_st->rejects[i]); }

static inline uint32_t tid_hash(void)
{
#if defined(__aarch64__)
    uint64_t t;
    __asm__ __volatile__("mrs %0, tpidrro_el0" : "=r"(t));
    t &= ~7ull;
    return (uint32_t)(t ^ (t >> 32));
#else
    return 0;
#endif
}

/* ipa_maps.c */
struct ipa_hit { uint64_t base; unsigned source, slot, gen; };
void ipa_maps_init(void);
int ipa_map_lookup(uint64_t pc, struct ipa_hit *h);
int ipa_in_main_image(uint64_t a);
void ipa_vmscan(void);

/* ipa_sigill.c */
extern int g_installed, g_reassert, g_exc_strip;
void ipa_sigill(int sig, siginfo_t *si, void *uap);
void ipa_sigill_install(uint64_t ctor_mach);
int ipa_check_owner(void);

typedef struct { const void *replacement; const void *replacee; } ipa_interpose_t;
#define IPA_INTERPOSE(rep, orig)                                                         \
    __attribute__((used)) static const ipa_interpose_t ipa_ip_##orig                     \
        __attribute__((section("__DATA,__interpose"))) = {(const void *)(uintptr_t)&rep, \
                                                          (const void *)(uintptr_t)&orig}

#pragma GCC visibility pop
#endif
