/* Clipboard images for Claude Code on iOS.
 *
 * Ctrl+V image paste in claude 2.1.353 does not run osascript on darwin: it calls Bun.Image's
 * native clipboard reader (claude 0x1060d97d8). That code, through function pointers Bun got
 * with dlopen/dlsym (libobjc, CoreFoundation), does
 *     cls = objc_getClass("NSPasteboard")       (nil: dlopen AppKit once, look again; nil: no image)
 *     pb  = [cls generalPasteboard]
 *     for uti in public.png, public.jpeg, ... public.heic, public.tiff:
 *         d = [pb dataForType:CFStringCreateWithCString(uti)]; if CFDataGetLength(d) > 0: decode d
 * and [pb changeCount] for the change counter. iOS has no AppKit and no NSPasteboard, so the
 * result is always "no image".
 *
 * Fix: when Bun resolves objc_getClass (ipa_dlsym.c calls ipa_pb_install), register a class named
 * NSPasteboard with exactly those three methods. It reads the iOS pasteboard through the helper
 * /var/jb/usr/libexec/claude-code/ipaclip (UIPasteboard, signed with the pasteboard entitlements
 * claude itself does not have), so claude's binary and signature stay unchanged. Bun decodes the
 * bytes with ImageIO, which handles HEIC, so no conversion is needed here.
 *   IPADCC_PASTEBOARD=0  disables; IPADCC_IPACLIP=<path> overrides the helper path.
 * Nothing is registered if the helper is missing or a real NSPasteboard class exists.
 */
#include <crt_externs.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "ipa_internal.h"

#define IPA_HIDDEN __attribute__((visibility("hidden")))
#define IPA_PB_HELPER "/var/jb/usr/libexec/claude-code/ipaclip"
#define IPA_PB_MAX (64u << 20) /* largest clipboard payload read */
#define IPA_PB_TIMEOUT_MS 8000
#define IPA_PB_TYPES_TTL_MS 1500 /* one "types" answer serves Bun's whole UTI loop */

typedef void *id_t_;
typedef void *SEL_t;
typedef void *Class_t;

static struct {
    Class_t (*getClass)(const char *);
    Class_t (*allocateClassPair)(Class_t, const char *, size_t);
    void (*registerClassPair)(Class_t);
    int (*addMethod)(Class_t, SEL_t, void *, const char *);
    Class_t (*objectGetClass)(id_t_);
    SEL_t (*selRegister)(const char *);
    id_t_ (*createInstance)(Class_t, size_t);
    const void *(*dataCreate)(const void *, const uint8_t *, long);
    int (*stringGetCString)(const void *, char *, long, uint32_t);
    const void *(*autorelease)(const void *);
} g_pb;

static char g_pb_helper[512];
static id_t_ g_pb_shared;
static int g_pb_once;

/* types cache (guarded by g_pb_lock) */
static volatile int g_pb_lock;
static char g_pb_types[4096];
static uint64_t g_pb_types_at;
static int g_pb_types_ok;

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void pb_lock(void)
{
    while (__atomic_exchange_n(&g_pb_lock, 1, __ATOMIC_ACQUIRE)) usleep(100);
}

static void pb_unlock(void)
{
    __atomic_store_n(&g_pb_lock, 0, __ATOMIC_RELEASE);
}

/* Run "ipaclip <a1> [a2]" and collect stdout (malloc'd, *n bytes). Returns the exit status
 * (0 = success), or -1 if the helper could not run or timed out (it is killed then). */
static int pb_run(const char *a1, const char *a2, uint8_t **outp, size_t *n)
{
    *outp = 0;
    *n = 0;
    int fd[2];
    if (pipe(fd)) return -1;
    fcntl(fd[0], F_SETFD, FD_CLOEXEC);
    fcntl(fd[1], F_SETFD, FD_CLOEXEC); /* a child of another thread must not hold the write end open */
    posix_spawn_file_actions_t fa;
    posix_spawnattr_t at;
    posix_spawn_file_actions_init(&fa);
    posix_spawnattr_init(&at);
    posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_adddup2(&fa, fd[1], 1);
    posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
    sigset_t none, def;
    sigemptyset(&none);
    sigemptyset(&def);
    sigaddset(&def, SIGPIPE);
    posix_spawnattr_setsigmask(&at, &none);
    posix_spawnattr_setsigdefault(&at, &def);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF | 0x4000 /* CLOEXEC_DEFAULT */);
    char *argv[] = {g_pb_helper, (char *)a1, (char *)a2, 0};
    pid_t pid;
    int r = posix_spawn(&pid, g_pb_helper, &fa, &at, argv, *_NSGetEnviron());
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&at);
    close(fd[1]);
    if (r) {
        close(fd[0]);
        return -1;
    }
    size_t cap = 0, len = 0;
    uint8_t *buf = 0;
    int failed = 0;
    uint64_t deadline = now_ms() + IPA_PB_TIMEOUT_MS;
    for (;;) {
        uint64_t t = now_ms();
        if (t >= deadline) { failed = 1; break; }
        struct pollfd p = {fd[0], POLLIN, 0};
        int k = poll(&p, 1, (int)(deadline - t));
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) { failed = 1; break; }
        if (len == cap) {
            size_t nc = cap ? cap * 2 : 65536;
            if (nc > IPA_PB_MAX) nc = IPA_PB_MAX;
            if (nc == cap) { failed = 1; break; } /* over IPA_PB_MAX */
            uint8_t *nb = realloc(buf, nc);
            if (!nb) { failed = 1; break; }
            buf = nb;
            cap = nc;
        }
        ssize_t got = read(fd[0], buf + len, cap - len);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) break;
        len += (size_t)got;
    }
    close(fd[0]);
    if (failed) kill(pid, SIGKILL);
    int st = 0, w;
    do w = waitpid(pid, &st, 0); while (w < 0 && errno == EINTR);
    /* someone else may have reaped it (ECHILD): trust the data then */
    int rc = w < 0 ? (len ? 0 : -1) : WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    if (failed || rc != 0) {
        free(buf);
        return rc ? rc : -1;
    }
    *outp = buf;
    *n = len;
    return 0;
}

/* 1 if uti is (or may be) on the pasteboard, 0 if the recent "types" answer says it is not. */
static int pb_maybe_has(const char *uti)
{
    pb_lock();
    if (!g_pb_types_ok || now_ms() - g_pb_types_at > IPA_PB_TYPES_TTL_MS) {
        uint8_t *o;
        size_t n;
        int rc = pb_run("types", 0, &o, &n);
        g_pb_types_ok = rc == 0;
        if (g_pb_types_ok) {
            if (n > sizeof g_pb_types - 2) n = sizeof g_pb_types - 2;
            g_pb_types[0] = '\n';
            memcpy(g_pb_types + 1, o, n);
            g_pb_types[n + 1] = 0;
            free(o);
        }
        g_pb_types_at = now_ms();
    }
    int has = 1;
    if (g_pb_types_ok) {
        char key[160];
        size_t l = strlen(uti);
        if (l + 3 <= sizeof key) {
            key[0] = '\n';
            memcpy(key + 1, uti, l);
            key[l + 1] = '\n';
            key[l + 2] = 0;
            has = strstr(g_pb_types, key) != 0;
        }
    }
    pb_unlock();
    return has;
}

static id_t_ pb_general(id_t_ self, SEL_t cmd)
{
    (void)self;
    (void)cmd;
    return g_pb_shared;
}

static id_t_ pb_data_for_type(id_t_ self, SEL_t cmd, const void *type)
{
    (void)self;
    (void)cmd;
    char uti[128];
    if (!type || !g_pb.stringGetCString(type, uti, sizeof uti, 0x08000100 /* UTF-8 */)) return 0;
    if (g_st) rej(IPA_REJ_PASTEBOARD);
    if (!pb_maybe_has(uti)) return 0;
    uint8_t *o;
    size_t n;
    if (pb_run("data", uti, &o, &n) != 0 || !n) {
        free(o);
        return 0;
    }
    const void *d = g_pb.dataCreate(0, o, (long)n);
    free(o);
    if (d && g_pb.autorelease) g_pb.autorelease(d); /* Bun pushes a pool around the read */
    return (id_t_)d;
}

static long pb_change_count(id_t_ self, SEL_t cmd)
{
    (void)self;
    (void)cmd;
    if (g_st) rej(IPA_REJ_PASTEBOARD);
    uint8_t *o;
    size_t n;
    long c = 0;
    if (pb_run("count", 0, &o, &n) == 0) {
        for (size_t i = 0; i < n && o[i] >= '0' && o[i] <= '9'; i++) c = c * 10 + (o[i] - '0');
        free(o);
    }
    return c;
}

#define PB_SYM(field, lib, name) (*(void **)&g_pb.field = dlsym(lib, name))

IPA_HIDDEN void ipa_pb_install(void)
{
    if (__atomic_exchange_n(&g_pb_once, 1, __ATOMIC_ACQ_REL)) return;
    const char *e = getenv("IPADCC_PASTEBOARD");
    if (e && e[0] == '0') return;
    const char *h = getenv("IPADCC_IPACLIP");
    if (!h || !*h) h = IPA_PB_HELPER;
    if (strlen(h) >= sizeof g_pb_helper) return;
    strcpy(g_pb_helper, h);
    int saved = errno;
    if (access(g_pb_helper, X_OK) != 0) { errno = saved; return; }
    void *objc = dlopen("/usr/lib/libobjc.A.dylib", RTLD_LAZY | RTLD_NOLOAD);
    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY);
    if (!objc || !cf) { errno = saved; return; }
    PB_SYM(getClass, objc, "objc_getClass");
    PB_SYM(allocateClassPair, objc, "objc_allocateClassPair");
    PB_SYM(registerClassPair, objc, "objc_registerClassPair");
    PB_SYM(addMethod, objc, "class_addMethod");
    PB_SYM(objectGetClass, objc, "object_getClass");
    PB_SYM(selRegister, objc, "sel_registerName");
    PB_SYM(createInstance, objc, "class_createInstance");
    PB_SYM(dataCreate, cf, "CFDataCreate");
    PB_SYM(stringGetCString, cf, "CFStringGetCString");
    PB_SYM(autorelease, cf, "CFAutorelease");
    errno = saved;
    if (!g_pb.getClass || !g_pb.allocateClassPair || !g_pb.registerClassPair || !g_pb.addMethod ||
        !g_pb.objectGetClass || !g_pb.selRegister || !g_pb.createInstance || !g_pb.dataCreate ||
        !g_pb.stringGetCString)
        return;
    if (g_pb.getClass("NSPasteboard")) return; /* a real one wins */
    Class_t base = g_pb.getClass("NSObject");
    if (!base) return;
    Class_t cls = g_pb.allocateClassPair(base, "NSPasteboard", 0);
    if (!cls) return;
    g_pb.addMethod(g_pb.objectGetClass(cls), g_pb.selRegister("generalPasteboard"),
                   (void *)(uintptr_t)&pb_general, "@@:");
    g_pb.addMethod(cls, g_pb.selRegister("dataForType:"), (void *)(uintptr_t)&pb_data_for_type, "@@:@");
    g_pb.addMethod(cls, g_pb.selRegister("changeCount"), (void *)(uintptr_t)&pb_change_count, "q@:");
    g_pb.registerClassPair(cls);
    g_pb_shared = g_pb.createInstance(cls, 0);
}
