/* Shared stats file layout v1. Read offline by tools/memory/report.py.
 *
 * The runtime maps this structure MAP_SHARED from the private file named by
 * IPADCC_STATS (absolute path; created 0600 with O_EXCL; if the path already
 * exists, "<path>.<pid>" is used so self-spawned children never clobber the
 * parent). Without IPADCC_STATS the same structure lives in anonymous memory.
 * All fields are little-endian, naturally aligned, written only with plain or
 * ARMv8.0 exclusive atomics. The signal handler only touches: counters, rejects,
 * site table, first_* records, map table reads.
 *
 * Any change here bumps IPA_STATS_VERSION and tools/memory/layout.py.
 */
#ifndef IPADCC_STATS_H
#define IPADCC_STATS_H
#include <stdint.h>
#include "ipa_classify.h"

#define IPA_STATS_MAGIC   0x3154415453415049ull /* "IPASTAT1" little-endian */
#define IPA_STATS_VERSION 1u

enum ipa_source {
    IPA_SRC_TEXT = 0,     /* main image native text (__TEXT, __TEXT.n except jsc sections) */
    IPA_SRC_JSC = 1,      /* main image __jsc_int, __jsc_bytecode, __jsc_wasm */
    IPA_SRC_AOT = 2,      /* main image __BUN_CODE executed in place */
    IPA_SRC_AOT_COPY = 3, /* exec mapping backed by the main image file or remapped from it */
    IPA_SRC_JIT = 4,      /* anonymous/MAP_JIT exec memory, or published via cache flush */
    IPA_SRC_FOREIGN = 5,  /* shared cache, other images, other files */
    IPA_SRC_UNKNOWN = 6,  /* no attributable mapping */
    IPA_NSRC = 7
};

/* rejects[] indices */
enum ipa_reject {
    IPA_REJ_ENTRIES = 0,      /* handler entries (all) */
    IPA_REJ_ASYNC,            /* SIGILL not caused by an instruction fault (kill/raise) */
    IPA_REJ_BAD_PC,           /* misaligned pc */
    IPA_REJ_FOREIGN,          /* fault pc in foreign code */
    IPA_REJ_UNKNOWN_SRC,      /* fault pc in no known mapping */
    IPA_REJ_UNRECOGNIZED,     /* family handlers returned 0 */
    IPA_REJ_UNSAFE,           /* a family handler returned -1 */
    IPA_REJ_FORWARDED,        /* passed to the prior handler */
    IPA_REJ_DEFAULTED,        /* default disposition restored and re-faulted */
    IPA_REJ_MAP_RACE,         /* mapping table read retried out */
    IPA_REJ_HANDLED,          /* emulated and advanced */
    IPA_REJ_OWNER_CHECKS,     /* watchdog ownership checks */
    IPA_REJ_OWNER_LOST,       /* SIGILL disposition found replaced outside the interposer */
    IPA_REJ_OWNER_REASSERT,   /* ownership reasserted (IPADCC_REASSERT=1) */
    IPA_REJ_PRIOR_SETS,       /* program installed SIGILL dispositions (virtualized) */
    IPA_REJ_EXC_BADINSN,      /* exception port registrations covering EXC_BAD_INSTRUCTION */
    IPA_REJ_PUBLISH,          /* cache publications seen */
    IPA_REJ_PUBLISH_UNMAPPED, /* publications outside every known exec mapping */
    IPA_REJ_EXEC_MAPS,        /* exec mappings learned dynamically */
    IPA_REJ_UNATTR_EXEC,      /* vmscan exec regions not covered by any mapping */
    IPA_REJ_VMSCANS,          /* vmscan passes */
    IPA_REJ_INTERPOSE_HITS,   /* calls observed through dyld interposing */
    IPA_REJ_MASK_STRIPS,      /* SIGILL removed from a program signal mask (blocked SIGILL spins on Darwin) */
    IPA_REJ_NESTED_FORWARD,   /* forward while already inside the prior handler on this thread: defaulted */
    IPA_REJ_DLOPEN_FLAT,      /* macOS Versions/X framework dlopen failed, iOS flat path loaded */
    IPA_REJ_DLOPEN_FAIL,      /* macOS Versions/X framework dlopen failed on both paths */
    IPA_REJ_SPAWN_SCRIPT,     /* #! script refused with EPERM, run through its interpreter */
    IPA_REJ_SPAWN_SCRIPT_FAIL,/* #! script fallback: interpreter spawn failed too */
    IPA_REJ_SPAWN_ROOTLESS,   /* missing absolute path (/bin/sh ...) spawned from /var/jb instead */
    IPA_REJ_PASTEBOARD,       /* NSPasteboard stand-in calls (clipboard image through ipaclip) */
    IPA_NREJ = 32
};

enum ipa_status {
    IPA_ST_INIT = 0,
    IPA_ST_RUNNING = 1,
    IPA_ST_EXITED = 2,        /* atexit ran */
    IPA_ST_STOP_UNKNOWN = 3,  /* stopped on unrecognized word */
    IPA_ST_STOP_UNSAFE = 4,   /* stopped on unsafe operand */
    IPA_ST_STOP_SOURCE = 5,   /* stopped on unattributed pc */
    IPA_ST_STOP_FOREIGN = 6   /* forwarded a foreign/async SIGILL */
};

/* how a mapping was learned (map.via, event.kind share the low values) */
enum ipa_via {
    IPA_VIA_IMAGE = 1, IPA_VIA_SHARED_CACHE, IPA_VIA_DYLD_ADD, IPA_VIA_MMAP, IPA_VIA_MPROTECT,
    IPA_VIA_VM_MAP, IPA_VIA_VM_PROTECT, IPA_VIA_VM_REMAP, IPA_VIA_ICACHE, IPA_VIA_CLEAR_CACHE,
    IPA_VIA_VMSCAN,
    /* event-only kinds */
    IPA_EV_MUNMAP = 32, IPA_EV_SIGACTION_ILL, IPA_EV_SIGNAL_ILL, IPA_EV_EXC_THREAD, IPA_EV_EXC_TASK,
    IPA_EV_OWNER_LOST, IPA_EV_OWNER_REASSERT, IPA_EV_STOP, IPA_EV_START, IPA_EV_EXIT,
    IPA_EV_HANDLER_INSTALLED, IPA_EV_MARK, IPA_EV_DLOPEN, IPA_EV_SPAWN_SCRIPT, IPA_EV_SPAWN_ROOTLESS
};

#define IPA_STATS_SITES   16384u   /* power of two */
#define IPA_STATS_PROBE   32u
#define IPA_STATS_MAPS    256u
#define IPA_STATS_HIST    600u     /* one-second snapshots (ring) */
#define IPA_STATS_EVENTS  4096u    /* ring */
#define IPA_STATS_SAMPLES 512u     /* ring */
#define IPA_STATS_UNATTR  64u
#define IPA_STATS_STATIC  16u      /* first map slots hold the immutable main image ranges */

/* key: bit 63 valid | slot (12) << 48 | gen (12) << 36 | offset (36) */
#define IPA_SITE_KEY(slot, gen, off) \
    ((1ull << 63) | ((uint64_t)((slot) & 0xfff) << 48) | ((uint64_t)((gen) & 0xfff) << 36) | ((uint64_t)(off) & 0xfffffffffull))

struct ipa_stats_site {        /* 32 bytes */
    uint64_t key;
    uint64_t count;
    uint32_t word;
    uint8_t family, source;
    uint16_t pad;
    uint64_t first_mach;
};

struct ipa_stats_map {         /* 64 bytes */
    uint32_t seq;              /* odd while being written */
    uint16_t gen;
    uint8_t source;
    uint8_t flags;             /* bit0 live, bit1 static */
    uint32_t via;
    uint32_t prot;
    uint64_t lo, hi;           /* runtime half-open interval */
    uint64_t base;             /* offset = pc - base (image-relative for main-image derived maps) */
    uint64_t created_mach;
    uint64_t order;            /* creation order, newest wins on overlap */
    uint64_t fileoff;          /* file offset for file-backed maps, else 0 */
};

struct ipa_stats_event {       /* 48 bytes */
    uint64_t mach;
    uint32_t kind;
    uint32_t tid;
    uint64_t a, b;             /* address, length (or kind specific) */
    uint64_t c;                /* prot/flags/mask */
    uint64_t d;                /* result / map slot<<16|gen / handler */
};

struct ipa_stats_hist {        /* one-second snapshot */
    uint64_t mach;
    uint64_t phys_footprint;
    uint64_t resident;
    uint64_t user_us, system_us;
    uint64_t counts[IPA_NSRC][IPA_NFAM];
    uint64_t rejects[IPA_NREJ];
};

struct ipa_stats_sample {      /* bounded publication sample */
    uint64_t mach;
    uint64_t lo;
    uint64_t len;
    uint64_t hash;             /* FNV-1a 64 over the first min(len, 4096) bytes */
    uint32_t map_slot, map_gen;
    uint32_t nunsup;           /* words classified as unsupported (first 64 KiB) */
    uint32_t pad;
    uint32_t off[4];
    uint32_t word[4];
};

struct ipa_stats_unattr {
    uint64_t lo, hi;
    uint32_t prot, tag;
    uint64_t first_mach;
};

struct ipa_stats_first {       /* first unknown / first unsafe evidence */
    uint64_t set;              /* 0 = none */
    uint64_t pc;
    uint64_t offset;
    uint64_t value;            /* unsafe: operand value or effective base; else 0 */
    uint32_t word;
    uint16_t slot, gen;
    uint8_t source, family, reason, pad;
    uint32_t tid;
};

struct ipa_stats {
    /* header: 256 bytes */
    uint64_t magic;
    uint32_t version;
    uint32_t header_size;      /* offsetof(struct ipa_stats, counts) */
    uint64_t total_size;
    uint32_t n_src, n_fam, n_rej, n_sites, n_maps_cap, n_hist, n_events, n_samples, n_unattr, n_static;
    int32_t pid;
    uint32_t status;           /* enum ipa_status */
    int32_t exit_code;
    uint32_t flags;            /* bit0 handler installed, bit1 interposing observed, bit2 reassert, bit3 sampler */
    uint64_t start_unix_ns;
    uint64_t start_mach;
    uint32_t tb_numer, tb_denom;
    uint64_t last_update_mach;
    uint64_t image_slide;
    uint64_t image_vmbase;     /* unslid __TEXT vmaddr (0x100000000) */
    uint8_t image_uuid[16];
    char mode[16];             /* IPADCC_MODE copy */
    uint64_t handler_addr;     /* runtime address of ipa_sigill (for evidence) */
    uint64_t n_maps;           /* map high-water mark */
    uint64_t events_head, events_dropped;
    uint64_t samples_head;
    uint64_t hist_head;
    uint64_t unattr_n;
    uint64_t sites_used;
    uint8_t reserved[256 - 224];

    uint64_t counts[IPA_NSRC][IPA_NFAM];   /* cumulative traps by source x family */
    uint64_t lost[IPA_NSRC][IPA_NFAM];     /* site-table inserts dropped (count still exact) */
    uint64_t published[IPA_NFAM];          /* unsupported words seen in published ranges */
    uint64_t rejects[IPA_NREJ];
    struct ipa_stats_first first_unknown;
    struct ipa_stats_first first_unsafe;
    struct ipa_stats_first first_foreign;
    struct ipa_stats_map maps[IPA_STATS_MAPS];
    struct ipa_stats_site sites[IPA_STATS_SITES];
    struct ipa_stats_hist hist[IPA_STATS_HIST];
    struct ipa_stats_event events[IPA_STATS_EVENTS];
    struct ipa_stats_sample samples[IPA_STATS_SAMPLES];
    struct ipa_stats_unattr unattr[IPA_STATS_UNATTR];
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#include <stddef.h>
_Static_assert(offsetof(struct ipa_stats, counts) == 256, "stats header is 256 bytes");
_Static_assert(sizeof(struct ipa_stats_site) == 32, "site");
_Static_assert(sizeof(struct ipa_stats_map) == 64, "map");
_Static_assert(sizeof(struct ipa_stats_event) == 48, "event");
_Static_assert(sizeof(struct ipa_stats_sample) == 80, "sample");
_Static_assert(sizeof(struct ipa_stats_first) == 48, "first");
#endif

#endif
