"""Stats file layout v1, mirror of shim/runtime/ipa_stats.h.

tests/memory/test_report.py compiles tests/memory/layout_dump.c and checks every
offset below against the C compiler, so a header change without a matching
change here fails the host tests.
"""
import struct

MAGIC = 0x3154415453415049
VERSION = 1
NSRC, NFAM, NREJ = 7, 12, 32
NSITES, NMAPS, NHIST, NEVENTS, NSAMPLES, NUNATTR, NSTATIC = 16384, 256, 600, 4096, 512, 64, 16

# struct ipa_stats field offsets
OFF = {
    "magic": 0, "version": 8, "header_size": 12, "total_size": 16, "n_src": 24,
    "pid": 64, "status": 68, "exit_code": 72, "flags": 76,
    "start_unix_ns": 80, "start_mach": 88, "tb_numer": 96, "tb_denom": 100,
    "last_update_mach": 104, "image_slide": 112, "image_vmbase": 120, "image_uuid": 128,
    "mode": 144, "handler_addr": 160, "n_maps": 168, "events_head": 176, "events_dropped": 184,
    "samples_head": 192, "hist_head": 200, "unattr_n": 208, "sites_used": 216,
    "counts": 256, "lost": 928, "published": 1600, "rejects": 1696,
    "first_unknown": 1952, "first_unsafe": 2000, "first_foreign": 2048,
    "maps": 2096, "sites": 18480, "hist": 542768, "events": 1123568, "samples": 1320176,
    "unattr": 1361136,
}
TOTAL_SIZE = 1363184

SITE = struct.Struct("<QQIBBHQ")            # key count word family source pad first_mach
MAP = struct.Struct("<IHBBIIQQQQQQ")        # seq gen source flags via prot lo hi base created order fileoff
EVENT = struct.Struct("<QIIQQQQ")           # mach kind tid a b c d
HIST_HEAD = struct.Struct("<QQQQQ")         # mach footprint resident user_us system_us
HIST_SIZE = 40 + NSRC * NFAM * 8 + NREJ * 8
SAMPLE = struct.Struct("<QQQQIIII4I4I")     # mach lo len hash slot gen nunsup pad off[4] word[4]
UNATTR = struct.Struct("<QQIIQ")
FIRST = struct.Struct("<QQQQIHHBBBBI")      # set pc offset value word slot gen source family reason pad tid

assert SITE.size == 32 and MAP.size == 64 and EVENT.size == 48 and SAMPLE.size == 80
assert UNATTR.size == 32 and FIRST.size == 48

REJECTS = [
    "entries", "async", "bad_pc", "foreign", "unknown_src", "unrecognized", "unsafe", "forwarded",
    "defaulted", "map_race", "handled", "owner_checks", "owner_lost", "owner_reassert", "prior_sets",
    "exc_badinsn", "publish", "publish_unmapped", "exec_maps", "unattr_exec", "vmscans", "interpose_hits",
    "mask_strips", "nested_forward", "dlopen_flat", "dlopen_fail", "spawn_script", "spawn_script_fail", "spawn_rootless", "pasteboard",
]
STATUS = ["init", "running", "exited", "stop_unknown", "stop_unsafe", "stop_source", "stop_foreign"]
VIA = {1: "image", 2: "shared_cache", 3: "dyld_add", 4: "mmap", 5: "mprotect", 6: "vm_map", 7: "vm_protect",
       8: "vm_remap", 9: "icache", 10: "clear_cache", 11: "vmscan", 32: "munmap", 33: "sigaction_ill",
       34: "signal_ill", 35: "exc_thread", 36: "exc_task", 37: "owner_lost", 38: "owner_reassert", 39: "stop",
       40: "start", 41: "exit", 42: "handler_installed", 43: "mark", 44: "dlopen", 45: "spawn_script", 46: "spawn_rootless"}
FIRST_REASON = ["unrecognized", "unsafe", "unattributed", "async", "bad_pc"]
