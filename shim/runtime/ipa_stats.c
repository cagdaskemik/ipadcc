/* The stats file (layout in ipa_stats.h), the counters the handler bumps, and the
 * optional one-second sampler thread: history, ownership check, VM scan. */
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#include "ipa_internal.h"

struct ipa_stats *g_st;

unsigned g_vmscan_s = 2;

/* -------------------------------------------------------------- events */

void ipa_ev(uint32_t kind, uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
    struct ipa_stats *st = g_st;
    if (!st) return;
    uint64_t i = __atomic_fetch_add(&st->events_head, 1, __ATOMIC_RELAXED);
    if (i >= IPA_STATS_EVENTS) inc(&st->events_dropped);  /* ring overwrote an older event */
    struct ipa_stats_event *e = &st->events[i % IPA_STATS_EVENTS];
    e->mach = mach_absolute_time();
    e->kind = kind;
    e->tid = tid_hash();
    e->a = a; e->b = b; e->c = c; e->d = d;
}

/* ------------------------------------------------------- site counters */

static inline uint64_t mix64(uint64_t k)
{
    k ^= k >> 33; k *= 0xff51afd7ed558ccdull; k ^= k >> 33; k *= 0xc4ceb9fe1a85ec53ull; k ^= k >> 33;
    return k;
}

void ipa_site_hit(uint64_t key, uint32_t word, unsigned fam, unsigned src)
{
    struct ipa_stats *st = g_st;
    uint64_t h = mix64(key);
    for (unsigned i = 0; i < IPA_STATS_PROBE; i++) {
        struct ipa_stats_site *s = &st->sites[(h + i) & (IPA_STATS_SITES - 1)];
        uint64_t k = __atomic_load_n(&s->key, __ATOMIC_ACQUIRE);
        if (k == 0) {
            uint64_t expect = 0;
            if (__atomic_compare_exchange_n(&s->key, &expect, key, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                s->word = word; s->family = (uint8_t)fam; s->source = (uint8_t)src;
                s->first_mach = mach_absolute_time();
                inc(&s->count);
                inc(&st->sites_used);
                return;
            }
            k = expect;
        }
        if (k == key) { inc(&s->count); return; }
    }
    inc(&st->lost[src][fam]);
}

void ipa_record_first(struct ipa_stats_first *f, uint64_t pc, const struct ipa_hit *h, uint32_t word,
                         unsigned fam, unsigned reason, uint64_t value)
{
    uint64_t expect = 0;
    if (!__atomic_compare_exchange_n(&f->set, &expect, 2, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return;
    f->pc = pc;
    f->offset = h ? pc - h->base : 0;
    f->value = value;
    f->word = word;
    f->slot = (uint16_t)(h ? h->slot : 0xffff);
    f->gen = (uint16_t)(h ? h->gen : 0);
    f->source = (uint8_t)(h ? h->source : IPA_SRC_UNKNOWN);
    f->family = (uint8_t)fam;
    f->reason = (uint8_t)reason;
    f->tid = tid_hash();
    __atomic_store_n(&f->set, 1, __ATOMIC_RELEASE);
}

uint64_t ipa_fnv64(const uint8_t *p, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 0x100000001b3ull; }
    return h;
}

void ipa_interpose_seen(void)
{
    if (g_st && !(g_st->flags & 2)) __atomic_fetch_or(&g_st->flags, 2u, __ATOMIC_RELAXED);
    if (g_st) rej(IPA_REJ_INTERPOSE_HITS);
}

/* ------------------------------------------------------------ sampler */

static void snapshot(void)
{
    struct ipa_stats *st = g_st;
    uint64_t i = st->hist_head;
    struct ipa_stats_hist *h = &st->hist[i % IPA_STATS_HIST];
    h->mach = mach_absolute_time();
    task_vm_info_data_t vi;
    mach_msg_type_number_t cnt = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vi, &cnt) == KERN_SUCCESS) {
        h->phys_footprint = vi.phys_footprint;
        h->resident = vi.resident_size;
    }
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) == 0) {
        h->user_us = (uint64_t)ru.ru_utime.tv_sec * 1000000u + (uint64_t)ru.ru_utime.tv_usec;
        h->system_us = (uint64_t)ru.ru_stime.tv_sec * 1000000u + (uint64_t)ru.ru_stime.tv_usec;
    }
    for (unsigned s = 0; s < IPA_NSRC; s++)
        for (unsigned f = 0; f < IPA_NFAM; f++) h->counts[s][f] = __atomic_load_n(&st->counts[s][f], __ATOMIC_RELAXED);
    for (unsigned r = 0; r < IPA_NREJ; r++) h->rejects[r] = __atomic_load_n(&st->rejects[r], __ATOMIC_RELAXED);
    __atomic_store_n(&st->hist_head, i + 1, __ATOMIC_RELEASE);
    __atomic_store_n(&st->last_update_mach, h->mach, __ATOMIC_RELEASE);
}

static void *sampler(void *arg)
{
    (void)arg;
    pthread_setname_np("ipadcc-rt");
    for (unsigned tick = 1;; tick++) {
        struct timespec ts = {1, 0};
        while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
        snapshot();
        ipa_check_owner();
        if (g_vmscan_s && tick % g_vmscan_s == 0) ipa_vmscan();
    }
    return 0;
}

void ipa_at_exit(void)
{
    if (!g_st) return;
    snapshot();
    uint32_t cur = __atomic_load_n(&g_st->status, __ATOMIC_RELAXED);
    if (cur == IPA_ST_RUNNING) __atomic_store_n(&g_st->status, IPA_ST_EXITED, __ATOMIC_RELEASE);
    ipa_ev(IPA_EV_EXIT, 0, 0, 0, 0);
}

void ipa_sampler_start(void)
{
    pthread_t t;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 64 * 1024);
    if (pthread_create(&t, &a, sampler, 0) == 0) g_st->flags |= 8;
    pthread_attr_destroy(&a);
}

/* --------------------------------------------------------------- file */

struct ipa_stats *ipa_stats_open(void)
{
    size_t sz = (sizeof(struct ipa_stats) + 0x3fff) & ~(size_t)0x3fff;
    const char *path = getenv("IPADCC_STATS");
    void *m = MAP_FAILED;
    if (path && path[0] == '/' && strlen(path) < 900) {
        int fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0 && errno == EEXIST) {
            char alt[1024];
            size_t n = strlen(path);
            memcpy(alt, path, n);
            alt[n++] = '.';
            char digits[16];
            int k = 0;
            for (unsigned v = (unsigned)getpid(); v || !k; v /= 10) digits[k++] = (char)('0' + v % 10);
            while (k) alt[n++] = digits[--k];
            alt[n] = 0;
            fd = open(alt, O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        }
        if (fd >= 0) {
            if (ftruncate(fd, (off_t)sz) == 0) m = mmap(0, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            close(fd);
        }
    }
    if (m == MAP_FAILED) m = mmap(0, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (m == MAP_FAILED) return 0;
    struct ipa_stats *st = (struct ipa_stats *)m;
    st->version = IPA_STATS_VERSION;
    st->header_size = 256;
    st->total_size = sizeof(struct ipa_stats);
    st->n_src = IPA_NSRC; st->n_fam = IPA_NFAM; st->n_rej = IPA_NREJ; st->n_sites = IPA_STATS_SITES;
    st->n_maps_cap = IPA_STATS_MAPS; st->n_hist = IPA_STATS_HIST; st->n_events = IPA_STATS_EVENTS;
    st->n_samples = IPA_STATS_SAMPLES; st->n_unattr = IPA_STATS_UNATTR; st->n_static = IPA_STATS_STATIC;
    st->pid = getpid();
    mach_timebase_info_data_t tb;
    mach_timebase_info(&tb);
    st->tb_numer = tb.numer; st->tb_denom = tb.denom;
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    st->start_unix_ns = (uint64_t)now.tv_sec * 1000000000ull + (uint64_t)now.tv_nsec;
    st->start_mach = mach_absolute_time();
    const char *mode = getenv("IPADCC_MODE");
    if (mode) { size_t n = strlen(mode); if (n > 15) n = 15; memcpy(st->mode, mode, n); }
    st->handler_addr = (uint64_t)(uintptr_t)ipa_sigill;
    __atomic_store_n(&st->magic, IPA_STATS_MAGIC, __ATOMIC_RELEASE);
    return st;
}
