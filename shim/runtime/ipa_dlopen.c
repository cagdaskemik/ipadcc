/* macOS framework paths for dlopen. */
#include <dlfcn.h>
#include <string.h>

#include "ipa_internal.h"

/* Bun loads CoreFoundation/CoreServices (fs.watch FSEvents) and other system
 * frameworks by their macOS install names, /System/Library/Frameworks/N.framework/
 * Versions/X/N, and panics ("Cannot Load CoreFoundation") when dlopen returns
 * NULL. iOS install names are flat (N.framework/N). Retry only after the
 * original path fails. Every other path is a tail call so dyld still sees the
 * original caller for @loader_path/@rpath resolution. */
static int fw_flat(const char *path, char *out, size_t cap)
{
    static const char pre[] = "/System/Library/Frameworks/";
    if (strncmp(path, pre, sizeof pre - 1)) return 0;
    const char *n = path + sizeof pre - 1;
    const char *dot = strstr(n, ".framework/Versions/");
    if (!dot || dot == n) return 0;
    size_t nl = (size_t)(dot - n);
    const char *v = dot + sizeof ".framework/Versions/" - 1;
    const char *sl = strchr(v, '/');
    if (!sl || sl == v || strlen(sl + 1) != nl || strncmp(sl + 1, n, nl)) return 0;
    size_t need = (size_t)(dot - path) + sizeof ".framework/" - 1 + nl + 1;
    if (need > cap) return 0;
    memcpy(out, path, (size_t)(dot - path));
    memcpy(out + (dot - path), ".framework/", sizeof ".framework/" - 1);
    memcpy(out + (dot - path) + sizeof ".framework/" - 1, n, nl);
    out[need - 1] = 0;
    return 1;
}

__attribute__((noinline)) static void *dlopen_versioned(const char *path, int mode)
{
    void *h = dlopen(path, mode);
    if (h) return h;
    char flat[1024];
    if (!fw_flat(path, flat, sizeof flat)) return 0;
    ipa_interpose_seen();
    h = dlopen(flat, mode);
    if (g_st) {
        rej(h ? IPA_REJ_DLOPEN_FLAT : IPA_REJ_DLOPEN_FAIL);
        ipa_ev(IPA_EV_DLOPEN, h ? 1 : 0, ipa_fnv64((const uint8_t *)path, strlen(path)), 0, 0);
    }
    return h;
}

static void *ipa_dlopen(const char *path, int mode)
{
    if (path && path[0] == '/' && strstr(path, ".framework/Versions/")) return dlopen_versioned(path, mode);
    return dlopen(path, mode);
}
IPA_INTERPOSE(ipa_dlopen, dlopen);
