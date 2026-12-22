/* Attributes a pc to the executable mapping it belongs to: the main image's static
 * ranges, then mappings learned from dyld, the mapping calls and cache flushes. */
#include <errno.h>
#include <mach-o/dyld.h>
#include <mach-o/dyld_images.h>
#include <mach-o/loader.h>
#include <mach/mach_time.h>
#include <os/lock.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ipa_classify.h"
#include "ipa_internal.h"
#include "ipa_rt.h"

/* Not declared in the iOS SDK headers; exported by libSystem (16.5 .tbd). */
extern const void *_dyld_get_shared_cache_range(size_t *length);
extern kern_return_t mach_vm_protect(vm_map_t, mach_vm_address_t, mach_vm_size_t, boolean_t, vm_prot_t);
extern kern_return_t mach_vm_map(vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t, int,
                                 mem_entry_name_port_t, memory_object_offset_t, boolean_t, vm_prot_t, vm_prot_t,
                                 vm_inherit_t);
extern kern_return_t mach_vm_remap(vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t, int, vm_map_t,
                                   mach_vm_address_t, boolean_t, vm_prot_t *, vm_prot_t *, vm_inherit_t);
extern void sys_icache_invalidate(void *start, size_t len);

struct ipa_static_range { uint64_t lo, hi; uint8_t source, slot; };

static struct ipa_static_range g_static[IPA_STATS_STATIC];
static unsigned g_nstatic;
static uint64_t g_img_rt_base;       /* runtime address of image vmbase */
static uint64_t g_cache_lo, g_cache_hi;
static dev_t g_exe_dev;
static ino_t g_exe_ino;
static uint64_t g_bun_code_fileoff, g_bun_code_filesize, g_bun_code_vmaddr;
static os_unfair_lock g_lock = OS_UNFAIR_LOCK_INIT;  /* writers only, never in the handler */
static uint64_t g_map_order;

/* ---------------------------------------------------------- map table */

/* Writer side (g_lock held). Returns slot<<16 | gen. */
static uint32_t map_add_locked(uint64_t lo, uint64_t hi, uint64_t base, unsigned source, unsigned via,
                               unsigned prot, uint64_t fileoff, unsigned flags)
{
    struct ipa_stats *st = g_st;
    unsigned n = (unsigned)st->n_maps, slot = IPA_STATS_MAPS;
    for (unsigned i = IPA_STATS_STATIC; i < n; i++)
        if (!(st->maps[i].flags & 1)) { slot = i; break; }
    if (slot == IPA_STATS_MAPS) {
        if (n < IPA_STATS_STATIC) n = IPA_STATS_STATIC;
        if (n >= IPA_STATS_MAPS) return 0xffffffffu;
        slot = n;
        __atomic_store_n(&st->n_maps, (uint64_t)n + 1, __ATOMIC_RELEASE);
    }
    struct ipa_stats_map *m = &st->maps[slot];
    uint32_t s = m->seq;
    __atomic_store_n(&m->seq, s + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    m->gen = (uint16_t)((m->gen + 1) & 0xfff);
    m->source = (uint8_t)source;
    m->via = via;
    m->prot = prot;
    m->lo = lo; m->hi = hi; m->base = base;
    m->created_mach = mach_absolute_time();
    m->order = ++g_map_order;
    m->fileoff = fileoff;
    m->flags = (uint8_t)(flags | 1);
    __atomic_store_n(&m->seq, s + 2, __ATOMIC_RELEASE);
    return (slot << 16) | m->gen;
}

static void map_kill_locked(unsigned slot)
{
    struct ipa_stats_map *m = &g_st->maps[slot];
    uint32_t s = m->seq;
    __atomic_store_n(&m->seq, s + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    m->flags &= (uint8_t)~1u;
    __atomic_store_n(&m->seq, s + 2, __ATOMIC_RELEASE);
}

/* Signal-safe reader: static ranges first (immutable), then newest live map. */
int ipa_map_lookup(uint64_t pc, struct ipa_hit *h)
{
    for (unsigned i = 0; i < g_nstatic; i++)
        if (pc >= g_static[i].lo && pc < g_static[i].hi) {
            h->base = g_img_rt_base;
            h->source = g_static[i].source;
            h->slot = g_static[i].slot;
            h->gen = 0;
            return 1;
        }
    struct ipa_stats *st = g_st;
    unsigned n = (unsigned)__atomic_load_n(&st->n_maps, __ATOMIC_ACQUIRE);
    uint64_t best = 0;
    int found = 0;
    for (unsigned i = IPA_STATS_STATIC; i < n && i < IPA_STATS_MAPS; i++) {
        struct ipa_stats_map *m = &st->maps[i];
        for (int tries = 0;; tries++) {
            uint32_t s1 = __atomic_load_n(&m->seq, __ATOMIC_ACQUIRE);
            if (s1 & 1) {
                if (tries > 64) { rej(IPA_REJ_MAP_RACE); break; }
                continue;
            }
            uint8_t flags = __atomic_load_n(&m->flags, __ATOMIC_RELAXED);
            uint64_t lo = __atomic_load_n(&m->lo, __ATOMIC_RELAXED);
            uint64_t hi = __atomic_load_n(&m->hi, __ATOMIC_RELAXED);
            uint64_t base = __atomic_load_n(&m->base, __ATOMIC_RELAXED);
            uint64_t order = __atomic_load_n(&m->order, __ATOMIC_RELAXED);
            uint8_t source = __atomic_load_n(&m->source, __ATOMIC_RELAXED);
            uint16_t gen = __atomic_load_n(&m->gen, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&m->seq, __ATOMIC_RELAXED) != s1) {
                if (tries > 64) { rej(IPA_REJ_MAP_RACE); break; }
                continue;
            }
            if ((flags & 1) && pc >= lo && pc < hi && order > best) {
                best = order;
                h->base = base; h->source = source; h->slot = i; h->gen = gen;
                found = 1;
            }
            break;
        }
    }
    return found;
}

static int covered_locked(uint64_t lo, uint64_t hi)
{
    if (lo >= g_cache_lo && hi <= g_cache_hi && g_cache_hi) return 1;
    for (unsigned i = 0; i < g_nstatic; i++)
        if (lo >= g_static[i].lo && hi <= g_static[i].hi) return 1;
    struct ipa_stats *st = g_st;
    for (unsigned i = IPA_STATS_STATIC; i < st->n_maps; i++) {
        struct ipa_stats_map *m = &st->maps[i];
        if ((m->flags & 1) && lo >= m->lo && hi <= m->hi) return 1;
    }
    return 0;
}

/* Find which static range / main-image segment a runtime address belongs to. */
int ipa_in_main_image(uint64_t a)
{
    for (unsigned i = 0; i < g_nstatic; i++)
        if (a >= g_static[i].lo && a < g_static[i].hi) return 1;
    return 0;
}

/* ---------------------------------------------------- image discovery */

static void add_static(uint64_t lo, uint64_t hi, unsigned source)
{
    if (g_nstatic >= IPA_STATS_STATIC || hi <= lo) return;
    unsigned slot = g_nstatic;
    g_static[slot].lo = lo; g_static[slot].hi = hi;
    g_static[slot].source = (uint8_t)source; g_static[slot].slot = (uint8_t)slot;
    struct ipa_stats_map *m = &g_st->maps[slot];
    m->gen = 0; m->source = (uint8_t)source; m->via = IPA_VIA_IMAGE; m->prot = VM_PROT_READ | VM_PROT_EXECUTE;
    m->lo = lo; m->hi = hi; m->base = g_img_rt_base; m->created_mach = mach_absolute_time();
    m->order = 0; m->fileoff = 0; m->flags = 3;
    g_nstatic++;
}

static void scan_main_image(void)
{
    const struct mach_header_64 *mh = 0;
    intptr_t slide = 0;
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const struct mach_header *h = _dyld_get_image_header(i);
        if (h && h->filetype == MH_EXECUTE) {
            mh = (const struct mach_header_64 *)h;
            slide = _dyld_get_image_vmaddr_slide(i);
            break;
        }
    }
    if (!mh || mh->magic != MH_MAGIC_64) return;
    struct ipa_stats *st = g_st;
    st->image_slide = (uint64_t)slide;
    /* pass 1: segments and the jsc sections */
    const uint8_t *p = (const uint8_t *)(mh + 1);
    uint64_t vmbase = 0;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sg = (const struct segment_command_64 *)p;
            if (!strcmp(sg->segname, "__TEXT")) vmbase = sg->vmaddr;
            if (!strcmp(sg->segname, "__BUN_CODE")) {
                g_bun_code_fileoff = sg->fileoff;
                g_bun_code_filesize = sg->filesize;
                g_bun_code_vmaddr = sg->vmaddr;
            }
        } else if (lc->cmd == LC_UUID) {
            memcpy(st->image_uuid, ((const struct uuid_command *)p)->uuid, 16);
        }
        p += lc->cmdsize;
    }
    st->image_vmbase = vmbase;
    g_img_rt_base = vmbase + (uint64_t)slide;
    p = (const uint8_t *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sg = (const struct segment_command_64 *)p;
            const struct section_64 *sc = (const struct section_64 *)(sg + 1);
            for (uint32_t k = 0; k < sg->nsects; k++)
                if (!strncmp(sc[k].sectname, "__jsc_", 6) && (sg->initprot & VM_PROT_EXECUTE))
                    add_static(sc[k].addr + (uint64_t)slide, sc[k].addr + sc[k].size + (uint64_t)slide, IPA_SRC_JSC);
        }
        p += lc->cmdsize;
    }
    p = (const uint8_t *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sg = (const struct segment_command_64 *)p;
            if (sg->initprot & VM_PROT_EXECUTE)
                add_static(sg->vmaddr + (uint64_t)slide, sg->vmaddr + sg->vmsize + (uint64_t)slide,
                           !strcmp(sg->segname, "__BUN_CODE") ? IPA_SRC_AOT : IPA_SRC_TEXT);
        }
        p += lc->cmdsize;
    }
    st->n_maps = g_nstatic < IPA_STATS_STATIC ? IPA_STATS_STATIC : g_nstatic;
}

static void on_add_image(const struct mach_header *mh, intptr_t slide)
{
    uint64_t a = (uint64_t)(uintptr_t)mh;
    if (!g_st || !mh || mh->magic != MH_MAGIC_64 || mh->filetype == MH_EXECUTE) return;
    if (g_cache_hi && a >= g_cache_lo && a < g_cache_hi) return;
    const struct mach_header_64 *h = (const struct mach_header_64 *)mh;
    const uint8_t *p = (const uint8_t *)(h + 1);
    os_unfair_lock_lock(&g_lock);
    for (uint32_t i = 0; i < h->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sg = (const struct segment_command_64 *)p;
            if (sg->initprot & VM_PROT_EXECUTE) {
                uint64_t lo = sg->vmaddr + (uint64_t)slide;
                uint32_t id = map_add_locked(lo, lo + sg->vmsize, a, IPA_SRC_FOREIGN, IPA_VIA_DYLD_ADD,
                                             (unsigned)sg->initprot, 0, 0);
                ipa_ev(IPA_VIA_DYLD_ADD, lo, sg->vmsize, (uint64_t)sg->initprot, id);
            }
        }
        p += lc->cmdsize;
    }
    os_unfair_lock_unlock(&g_lock);
}

/* dyld itself (/usr/lib/dyld) is outside the shared cache and never reported
 * through _dyld_register_func_for_add_image. Its r-x region lies just above the
 * main image. */
static void register_dyld(void)
{
    struct task_dyld_info di;
    mach_msg_type_number_t n = TASK_DYLD_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&di, &n) != KERN_SUCCESS || !di.all_image_info_addr)
        return;
    const struct dyld_all_image_infos *ai = (const struct dyld_all_image_infos *)(uintptr_t)di.all_image_info_addr;
    const struct mach_header_64 *h = (const struct mach_header_64 *)ai->dyldImageLoadAddress;
    if (!h || h->magic != MH_MAGIC_64) return;
    const uint8_t *p = (const uint8_t *)(h + 1);
    for (uint32_t i = 0; i < h->ncmds; i++) {
        const struct segment_command_64 *sg = (const struct segment_command_64 *)p;
        if (sg->cmd == LC_SEGMENT_64 && !strcmp(sg->segname, "__TEXT")) {
            on_add_image((const struct mach_header *)h, (intptr_t)((uint64_t)(uintptr_t)h - sg->vmaddr));
            return;
        }
        p += sg->cmdsize;
    }
}

/* -------------------------------------------------- dynamic mappings */

/* Record a new executable mapping (outside signals). */
static uint32_t note_exec(uint64_t lo, uint64_t len, unsigned prot, unsigned via, unsigned source, uint64_t base,
                          uint64_t fileoff)
{
    if (!g_st || !len) return 0xffffffffu;
    os_unfair_lock_lock(&g_lock);
    uint32_t id = 0xffffffffu;
    /* an existing live map covering the range is enough (mprotect toggles) */
    struct ipa_stats *st = g_st;
    for (unsigned i = IPA_STATS_STATIC; i < st->n_maps; i++) {
        struct ipa_stats_map *m = &st->maps[i];
        if ((m->flags & 1) && lo >= m->lo && lo + len <= m->hi && m->source == source) {
            id = (i << 16) | m->gen;
            break;
        }
    }
    if (id == 0xffffffffu) {
        id = map_add_locked(lo, lo + len, base ? base : lo, source, via, prot, fileoff, 0);
        rej(IPA_REJ_EXEC_MAPS);
    }
    os_unfair_lock_unlock(&g_lock);
    return id;
}

static void note_unmap(uint64_t lo, uint64_t len)
{
    if (!g_st || !len) return;
    os_unfair_lock_lock(&g_lock);
    struct ipa_stats *st = g_st;
    for (unsigned i = IPA_STATS_STATIC; i < st->n_maps; i++) {
        struct ipa_stats_map *m = &st->maps[i];
        if ((m->flags & 1) && m->source != IPA_SRC_FOREIGN && m->lo >= lo && m->hi <= lo + len) {
            map_kill_locked(i);
            ipa_ev(IPA_EV_MUNMAP, m->lo, m->hi - m->lo, 0, (i << 16) | m->gen);
        }
    }
    os_unfair_lock_unlock(&g_lock);
}

/* Publication (cache flush) of [start, start+len): attribute and sample. */
void ipa_rt_note_publish(const void *start, size_t len, unsigned via)
{
    struct ipa_stats *st = g_st;
    if (!st || !len) return;
    int saved = errno;
    uint64_t lo = (uint64_t)(uintptr_t)start;
    rej(IPA_REJ_PUBLISH);
    uint32_t id = 0xffffffffu;
    struct ipa_hit h;
    os_unfair_lock_lock(&g_lock);
    int cov = covered_locked(lo, lo + len);
    os_unfair_lock_unlock(&g_lock);
    if (!cov) {
        rej(IPA_REJ_PUBLISH_UNMAPPED);
        /* Code the program publishes itself is generated code. Attribute the
         * containing 16 KiB pages as JIT so faults there are generation tagged. */
        uint64_t plo = lo & ~0x3fffull, phi = (lo + len + 0x3fff) & ~0x3fffull;
        id = note_exec(plo, phi - plo, VM_PROT_READ | VM_PROT_EXECUTE, via, IPA_SRC_JIT, 0, 0);
    } else if (ipa_map_lookup(lo, &h)) {
        id = (h.slot << 16) | h.gen;
    }
    ipa_ev(via, lo, len, (uint64_t)cov, id);
    /* bounded sample: classify words in the first 64 KiB */
    uint64_t si = __atomic_fetch_add(&st->samples_head, 1, __ATOMIC_RELAXED);
    struct ipa_stats_sample *s = &st->samples[si % IPA_STATS_SAMPLES];
    memset(s, 0, sizeof *s);
    s->mach = mach_absolute_time();
    s->lo = lo; s->len = len;
    s->map_slot = id >> 16; s->map_gen = id & 0xffff;
    size_t hb = len < 4096 ? len : 4096;
    s->hash = ipa_fnv64((const uint8_t *)start, hb);
    if ((lo & 3) == 0) {
        size_t nw = (len < 65536 ? len : 65536) / 4;
        const uint32_t *w = (const uint32_t *)start;
        for (size_t i = 0; i < nw; i++) {
            int f = ipa_classify(w[i]);
            if (f == IPA_FAM_UNKNOWN) continue;
            inc(&st->published[f]);
            if (s->nunsup < 4) { s->off[s->nunsup] = (uint32_t)(i * 4); s->word[s->nunsup] = w[i]; }
            s->nunsup++;
        }
    }
    errno = saved;
}

static unsigned classify_file(int fd, uint64_t off, uint64_t len, uint64_t addr, uint64_t *base)
{
    struct stat sb;
    *base = 0;
    if (fd < 0 || fstat(fd, &sb) != 0) return IPA_SRC_JIT;
    if (sb.st_dev == g_exe_dev && sb.st_ino == g_exe_ino) {
        if (g_bun_code_filesize && off >= g_bun_code_fileoff && off + len <= g_bun_code_fileoff + g_bun_code_filesize) {
            uint64_t img_off = g_bun_code_vmaddr + (off - g_bun_code_fileoff) - g_st->image_vmbase;
            *base = addr - img_off;
        }
        return IPA_SRC_AOT_COPY;
    }
    return IPA_SRC_FOREIGN;
}

/* --------------------------------------------------------- interposers */

static void *ipa_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
    void *r = mmap(addr, len, prot, flags, fd, off);
    if (r != MAP_FAILED && g_st && ((prot & PROT_EXEC) || (flags & MAP_JIT))) {
        int saved = errno;
        ipa_interpose_seen();
        uint64_t base = 0;
        unsigned src = (flags & MAP_ANON) ? IPA_SRC_JIT
                                          : classify_file(fd, (uint64_t)off, len, (uint64_t)(uintptr_t)r, &base);
        uint32_t id = 0xffffffffu;
        if (prot & PROT_EXEC)
            id = note_exec((uint64_t)(uintptr_t)r, len, (unsigned)prot, IPA_VIA_MMAP, src, base,
                           (flags & MAP_ANON) ? 0 : (uint64_t)off);
        ipa_ev(IPA_VIA_MMAP, (uint64_t)(uintptr_t)r, len, ((uint64_t)(unsigned)flags << 32) | (unsigned)prot,
           ((uint64_t)id << 32) | (uint32_t)fd);
        errno = saved;
    }
    return r;
}
IPA_INTERPOSE(ipa_mmap, mmap);

static int ipa_mprotect(void *addr, size_t len, int prot)
{
    int r = mprotect(addr, len, prot);
    if (r == 0 && g_st && (prot & PROT_EXEC)) {
        int saved = errno;
        ipa_interpose_seen();
        uint64_t a = (uint64_t)(uintptr_t)addr;
        uint32_t id = 0xffffffffu;
        if (!ipa_in_main_image(a)) id = note_exec(a, len, (unsigned)prot, IPA_VIA_MPROTECT, IPA_SRC_JIT, 0, 0);
        ipa_ev(IPA_VIA_MPROTECT, a, len, (unsigned)prot, id);
        errno = saved;
    }
    return r;
}
IPA_INTERPOSE(ipa_mprotect, mprotect);

static int ipa_munmap(void *addr, size_t len)
{
    int r = munmap(addr, len);
    if (r == 0 && g_st) {
        int saved = errno;
        note_unmap((uint64_t)(uintptr_t)addr, len);
        errno = saved;
    }
    return r;
}
IPA_INTERPOSE(ipa_munmap, munmap);

static kern_return_t ipa_mach_vm_protect(vm_map_t t, mach_vm_address_t a, mach_vm_size_t n, boolean_t setmax,
                                         vm_prot_t prot)
{
    kern_return_t kr = mach_vm_protect(t, a, n, setmax, prot);
    if (kr == KERN_SUCCESS && g_st && !setmax && (prot & VM_PROT_EXECUTE) && t == mach_task_self()) {
        ipa_interpose_seen();
        uint32_t id = 0xffffffffu;
        if (!ipa_in_main_image(a)) id = note_exec(a, n, (unsigned)prot, IPA_VIA_VM_PROTECT, IPA_SRC_JIT, 0, 0);
        ipa_ev(IPA_VIA_VM_PROTECT, a, n, (unsigned)prot, id);
    }
    return kr;
}
IPA_INTERPOSE(ipa_mach_vm_protect, mach_vm_protect);

static kern_return_t ipa_mach_vm_map(vm_map_t t, mach_vm_address_t *a, mach_vm_size_t n, mach_vm_offset_t mask,
                                     int flags, mem_entry_name_port_t obj, memory_object_offset_t off, boolean_t copy,
                                     vm_prot_t cur, vm_prot_t max, vm_inherit_t inh)
{
    kern_return_t kr = mach_vm_map(t, a, n, mask, flags, obj, off, copy, cur, max, inh);
    if (kr == KERN_SUCCESS && g_st && a && t == mach_task_self() && ((cur | max) & VM_PROT_EXECUTE)) {
        ipa_interpose_seen();
        uint32_t id = 0xffffffffu;
        if (cur & VM_PROT_EXECUTE) id = note_exec(*a, n, (unsigned)cur, IPA_VIA_VM_MAP, IPA_SRC_JIT, 0, 0);
        ipa_ev(IPA_VIA_VM_MAP, *a, n, ((uint64_t)(unsigned)flags << 32) | ((unsigned)max << 8) | (unsigned)cur, id);
    }
    return kr;
}
IPA_INTERPOSE(ipa_mach_vm_map, mach_vm_map);

static kern_return_t ipa_mach_vm_remap(vm_map_t t, mach_vm_address_t *a, mach_vm_size_t n, mach_vm_offset_t mask,
                                       int flags, vm_map_t src, mach_vm_address_t sa, boolean_t copy, vm_prot_t *cur,
                                       vm_prot_t *max, vm_inherit_t inh)
{
    kern_return_t kr = mach_vm_remap(t, a, n, mask, flags, src, sa, copy, cur, max, inh);
    if (kr == KERN_SUCCESS && g_st && a && t == mach_task_self()) {
        ipa_interpose_seen();
        vm_prot_t c = cur ? *cur : 0;
        uint32_t id = 0xffffffffu;
        if (c & VM_PROT_EXECUTE) {
            uint64_t base = 0;
            unsigned source = IPA_SRC_JIT;
            if (ipa_in_main_image(sa)) {
                source = IPA_SRC_AOT_COPY;
                base = *a - (sa - g_img_rt_base);
            }
            id = note_exec(*a, n, (unsigned)c, IPA_VIA_VM_REMAP, source, base, 0);
        }
        ipa_ev(IPA_VIA_VM_REMAP, *a, n, ((uint64_t)sa << 8) | (unsigned)c, id);
    }
    return kr;
}
IPA_INTERPOSE(ipa_mach_vm_remap, mach_vm_remap);

static void ipa_sys_icache_invalidate(void *start, size_t len)
{
    sys_icache_invalidate(start, len);
    ipa_interpose_seen();
    ipa_rt_note_publish(start, len, IPA_VIA_ICACHE);
}
IPA_INTERPOSE(ipa_sys_icache_invalidate, sys_icache_invalidate);

/* ------------------------------------------------------------ VM scan */

void ipa_vmscan(void)
{
    struct ipa_stats *st = g_st;
    vm_address_t addr = 0;
    natural_t depth = 0;
    rej(IPA_REJ_VMSCANS);
    for (int guard = 0; guard < 100000; guard++) {
        vm_size_t size = 0;
        vm_region_submap_info_data_64_t info;
        mach_msg_type_number_t cnt = VM_REGION_SUBMAP_INFO_COUNT_64;
        if (vm_region_recurse_64(mach_task_self(), &addr, &size, &depth, (vm_region_recurse_info_t)&info, &cnt) !=
            KERN_SUCCESS)
            break;
        if (info.is_submap) { depth++; continue; }
        if (info.protection & VM_PROT_EXECUTE) {
            uint64_t lo = addr, hi = (uint64_t)addr + size;
            os_unfair_lock_lock(&g_lock);
            int cov = covered_locked(lo, hi);
            if (!cov) {
                int known = 0;
                for (uint64_t i = 0; i < st->unattr_n && i < IPA_STATS_UNATTR; i++)
                    if (st->unattr[i].lo == lo && st->unattr[i].hi == hi) { known = 1; break; }
                if (!known) {
                    rej(IPA_REJ_UNATTR_EXEC);
                    if (st->unattr_n < IPA_STATS_UNATTR) {
                        struct ipa_stats_unattr *u = &st->unattr[st->unattr_n];
                        u->lo = lo; u->hi = hi; u->prot = (uint32_t)info.protection;
                        u->tag = info.user_tag; u->first_mach = mach_absolute_time();
                        st->unattr_n++;
                    }
                    uint32_t id = map_add_locked(lo, hi, lo, IPA_SRC_UNKNOWN, IPA_VIA_VMSCAN,
                                                 (unsigned)info.protection, 0, 0);
                    ipa_ev(IPA_VIA_VMSCAN, lo, hi - lo, (uint64_t)(unsigned)info.protection, id);
                }
            }
            os_unfair_lock_unlock(&g_lock);
        }
        addr += size;
    }
}

/* ------------------------------------------------------------ startup */

void ipa_maps_init(void)
{
    size_t clen = 0;
    const void *cache = _dyld_get_shared_cache_range(&clen);
    if (cache && clen) {
        g_cache_lo = (uint64_t)(uintptr_t)cache;
        g_cache_hi = g_cache_lo + clen;
    }
    scan_main_image();
    {
        char path[1024];
        uint32_t n = sizeof path;
        struct stat sb;
        if (_NSGetExecutablePath(path, &n) == 0 && stat(path, &sb) == 0) { g_exe_dev = sb.st_dev; g_exe_ino = sb.st_ino; }
    }
    if (g_cache_hi) {
        os_unfair_lock_lock(&g_lock);
        uint32_t id = map_add_locked(g_cache_lo, g_cache_hi, g_cache_lo, IPA_SRC_FOREIGN, IPA_VIA_SHARED_CACHE,
                                     VM_PROT_READ | VM_PROT_EXECUTE, 0, 0);
        os_unfair_lock_unlock(&g_lock);
        ipa_ev(IPA_VIA_SHARED_CACHE, g_cache_lo, clen, 0, id);
    }
    _dyld_register_func_for_add_image(on_add_image);
    register_dyld();
}
