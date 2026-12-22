/* dlsym interposer: stubs for macOS-only symbols Bun dereferences without a
 * NULL check.
 *
 * Bun's macOS system-CA loader (bun-usockets root_certs.cpp; claude
 * 2.1.353 loader 0x10658b750) stores dlsym("SecTrustSettingsCopyTrustSettings")
 * unchecked and calls it for every keychain certificate in each trust domain
 * (0x10658bed8 blr). iOS has no such function, so the call jumps to 0.
 * The stub answers errSecItemNotFound ("no trust settings in this domain")
 * and clears *settings; the caller then moves to the next domain and falls
 * back to SecTrustEvaluateWithError, which iOS has.
 *
 * Rules
 *  - Substitute only when the real dlsym returned NULL, and only for a name in
 *    the table: a real definition always wins.
 *  - RTLD_NEXT, RTLD_SELF and RTLD_MAIN_ONLY are resolved relative to the
 *    calling image (dyld uses the return address). Those, and a NULL name,
 *    are a pure tail branch to dlsym with LR untouched (asm below; clang 11
 *    has no musttail), and are never substituted.
 *  - Explicit handles and RTLD_DEFAULT do not depend on the caller; they go
 *    through ipa_dlsym_slow. The shim's own dlsym call is not interposed.
 *  - After a substitution the pending dlerror() message is cleared, as for a
 *    successful lookup.
 */
#include <dlfcn.h>
#include <stdint.h>
#include <string.h>

#define IPA_ERRSEC_ITEM_NOT_FOUND (-25300)

#define IPA_HIDDEN __attribute__((visibility("hidden")))

static unsigned long g_dlsym_stub_hits;

/* OSStatus SecTrustSettingsCopyTrustSettings(SecCertificateRef, SecTrustSettingsDomain, CFArrayRef *) */
IPA_HIDDEN int32_t ipa_stub_SecTrustSettingsCopyTrustSettings(const void *cert, uint32_t domain,
                                                              const void **settings)
{
    (void)cert;
    (void)domain;
    if (settings) *settings = 0;
    return IPA_ERRSEC_ITEM_NOT_FOUND;
}

/* Name -> stub, or NULL. Compare inline: no relocated data, no extra imports. */
IPA_HIDDEN void *ipa_dlsym_stub_for(const char *name)
{
    if (name && !strcmp(name, "SecTrustSettingsCopyTrustSettings"))
        return (void *)(uintptr_t)&ipa_stub_SecTrustSettingsCopyTrustSettings;
    return 0;
}

/* 1 for handles dyld resolves relative to the caller. */
IPA_HIDDEN int ipa_dlsym_caller_relative(const void *h)
{
    return h == (const void *)-1 /* RTLD_NEXT */ || h == (const void *)-3 /* RTLD_SELF */ ||
           h == (const void *)-5 /* RTLD_MAIN_ONLY */;
}

IPA_HIDDEN unsigned long ipa_dlsym_stub_hits(void)
{
    return __atomic_load_n(&g_dlsym_stub_hits, __ATOMIC_RELAXED);
}

/* Non-caller-relative path (explicit handle or RTLD_DEFAULT, name != NULL). */
void ipa_pb_install(void); /* ipa_pasteboard.c: NSPasteboard stand-in, before Bun can look it up */

IPA_HIDDEN __attribute__((used)) void *ipa_dlsym_slow(void *h, const char *name)
{
    void *p = dlsym(h, name);
    if (p) {
        if (name[0] == 'o' && !strcmp(name, "objc_getClass")) ipa_pb_install();
        return p;
    }
    p = ipa_dlsym_stub_for(name);
    if (p) {
        (void)dlerror();
        __atomic_fetch_add(&g_dlsym_stub_hits, 1, __ATOMIC_RELAXED);
    }
    return p;
}

#if defined(__APPLE__) && defined(__aarch64__)
/* void *ipa_dlsym(void *handle, const char *name): routing mirrors
 * ipa_dlsym_caller_relative(); tests/numeric/test_dlsym.py runs it. */
IPA_HIDDEN void *ipa_dlsym(void *h, const char *name);
__asm__(".text\n"
        ".p2align 2\n"
        ".private_extern _ipa_dlsym\n"
        "_ipa_dlsym:\n"
        "    cmn  x0, #1\n" /* RTLD_NEXT */
        "    b.eq 1f\n"
        "    cmn  x0, #3\n" /* RTLD_SELF */
        "    b.eq 1f\n"
        "    cmn  x0, #5\n" /* RTLD_MAIN_ONLY */
        "    b.eq 1f\n"
        "    cbz  x1, 1f\n"
        "    b    _ipa_dlsym_slow\n"
        "1:  b    _dlsym\n");

typedef struct { const void *replacement; const void *replacee; } ipa_dlsym_interpose_t;
__attribute__((used)) static const ipa_dlsym_interpose_t ipa_ip_dlsym
    __attribute__((section("__DATA,__interpose"))) = {(const void *)(uintptr_t)&ipa_dlsym,
                                                      (const void *)(uintptr_t)&dlsym};
#endif
