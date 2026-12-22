// ccshim: exports the 4 libSystem symbols the macOS Bun build imports that iOS 16 lacks.
// The SIGILL runtime (shim/runtime/) is linked into the same dylib; its
// constructor runs before the main image initializers.
#include <stddef.h>
#include <spawn.h>
#include "runtime/ipa_rt.h"
#include "runtime/ipa_stats.h"

extern void sys_icache_invalidate(void *start, size_t len);
// Header marks it unavailable on iOS, but libsystem_kernel exports it (present in the 16.5 .tbd).
extern int ccshim_real_addfchdir_np(posix_spawn_file_actions_t *, int) __asm__("_posix_spawn_file_actions_addfchdir_np");

void ccshim_clear_cache(void *start, void *end) __asm__("___clear_cache");
void ccshim_clear_cache(void *start, void *end) {
    sys_icache_invalidate(start, (size_t)((char *)end - (char *)start));
    // Publication record for the mapping trace (outside signals).
    ipa_rt_note_publish(start, (size_t)((char *)end - (char *)start), IPA_VIA_CLEAR_CACHE);
}

// A9X has no APRR/SPRR: no per-thread JIT W^X toggle. Report it as unsupported so JSC does not rely on it.
int pthread_jit_write_protect_supported_np(void) { return 0; }
void pthread_jit_write_protect_np(int enabled) { (void)enabled; }

int ccshim_addfchdir(posix_spawn_file_actions_t *fa, int fd) __asm__("_posix_spawn_file_actions_addfchdir");
int ccshim_addfchdir(posix_spawn_file_actions_t *fa, int fd) {
    return ccshim_real_addfchdir_np(fa, fd);
}
