/* The handler can interrupt any thread at any point, so it must never see a record
 * that is being written. Records are written once, published, and never reused:
 * a program has a handful of dispositions, so equal ones share a record and a small
 * fixed pool is enough. No lock, because sigaction may be called in a handler too. */
#include <errno.h>
#include <string.h>

#include "ipa_prior.h"

enum { FREE, WRITING, READY };

static struct { int state; struct sigaction act; } g_pool[IPA_PRIOR_MAX];
static const struct sigaction g_default;               /* all zero: SIG_DFL */
static const struct sigaction *g_prior = &g_default;

static int same(const struct sigaction *a, const struct sigaction *b)
{
    return a->sa_sigaction == b->sa_sigaction && a->sa_flags == b->sa_flags &&
           !memcmp(&a->sa_mask, &b->sa_mask, sizeof a->sa_mask);
}

static const struct sigaction *record_for(const struct sigaction *act)
{
    for (int i = 0; i < IPA_PRIOR_MAX; i++) {
        int s = __atomic_load_n(&g_pool[i].state, __ATOMIC_ACQUIRE);
        if (s == FREE && __atomic_compare_exchange_n(&g_pool[i].state, &s, WRITING, 0, __ATOMIC_ACQUIRE,
                                                     __ATOMIC_ACQUIRE)) {
            g_pool[i].act = *act;
            __atomic_store_n(&g_pool[i].state, READY, __ATOMIC_RELEASE);
            return &g_pool[i].act;
        }
        if (s == READY && same(&g_pool[i].act, act)) return &g_pool[i].act;
    }
    return 0;
}

const struct sigaction *ipa_prior_get(void)
{
    return __atomic_load_n(&g_prior, __ATOMIC_ACQUIRE);
}

int ipa_prior_set(const struct sigaction *act, struct sigaction *old)
{
    const struct sigaction *was;
    if (act) {
        const struct sigaction *r = record_for(act);
        if (!r) { errno = ENOMEM; return -1; }
        was = __atomic_exchange_n(&g_prior, r, __ATOMIC_ACQ_REL);
    } else {
        was = ipa_prior_get();
    }
    if (old) *old = *was;
    return 0;
}

void ipa_prior_reset(const struct sigaction *seen)
{
    __atomic_compare_exchange_n(&g_prior, &seen, &g_default, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
}
