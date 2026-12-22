/* Runtime: internal hooks and diagnostic API (not part of the contract). */
#ifndef IPADCC_RT_H
#define IPADCC_RT_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct ipa_stats;

/* Cache publication hook (called by ___clear_cache in ccshim.c and by the
 * sys_icache_invalidate interposer). via = IPA_VIA_ICACHE / IPA_VIA_CLEAR_CACHE. */
void ipa_rt_note_publish(const void *start, size_t len, unsigned via);

/* Diagnostics for fixtures and the sampler. */
int ipa_rt_installed(void);
/* 1 if our SIGILL handler was found replaced (direct sigaction syscall path). */
int ipa_rt_check_owner(void);
uint64_t ipa_rt_ctor_mach(void);
const struct ipa_stats *ipa_rt_stats(void);
int ipa_rt_lookup(uint64_t pc, unsigned *source, uint64_t *offset, unsigned *slot, unsigned *gen);
void ipa_rt_mark(uint64_t phase);

#ifdef __cplusplus
}
#endif
#endif
