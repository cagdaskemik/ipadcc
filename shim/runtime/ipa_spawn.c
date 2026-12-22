/* Process launching: #! scripts and rootless system paths. */
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ipa_internal.h"

/* #! scripts. On this iOS 16 + Dopamine device, posix_spawn and execve of any
 * interpreter script fail with EPERM from our process (device probe, every
 * spawn flag and entitlement set), while spawning the interpreter itself works.
 * Bun runs tools by path (claude's `open` is a #!/var/jb/bin/sh wrapper), so
 * after an EPERM, and only then, do what the kernel's interpreter activator
 * would: argv = [interpreter, optional single argument (rest of the #! line),
 * script path, argv[1..]], same file actions, attributes and environment.
 * Rootless: an absolute interpreter that does not exist is looked up under
 * /var/jb (#!/usr/bin/env -> /var/jb/usr/bin/env); the native call fails with
 * ENOENT in that case, so ENOENT is retried only when this remap applies.
 * Anything else returns the original error. Calls from inside this image are not interposed, so a nested script
 * interpreter fails as it would natively. */
#define IPA_SHEBANG_MAX 512
#define IPA_ROOTLESS "/var/jb"

struct ipa_shebang {
    char interp[IPA_SHEBANG_MAX];   /* as written: argv[0] */
    char path[IPA_SHEBANG_MAX + 8]; /* executable path (maybe under /var/jb) */
    char arg[IPA_SHEBANG_MAX];      /* "" when absent */
    int remapped;                   /* path is the rootless form of a missing interp */
};

static int read_shebang(const char *script, struct ipa_shebang *sb)
{
    int saved = errno;
    char buf[IPA_SHEBANG_MAX];
    int fd = open(script, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { errno = saved; return 0; }
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    errno = saved;
    if (n < 3 || buf[0] != '#' || buf[1] != '!') return 0;
    buf[n] = 0;
    char *nl = memchr(buf, '\n', (size_t)n);
    if (!nl) return 0;                      /* the kernel requires the line to end within the limit */
    *nl = 0;
    char *p = buf + 2;
    while (*p == ' ' || *p == '\t') p++;
    char *q = p;
    while (*q && *q != ' ' && *q != '\t') q++;
    size_t il = (size_t)(q - p);
    if (!il || il >= sizeof sb->interp) return 0;
    memcpy(sb->interp, p, il);
    sb->interp[il] = 0;
    while (*q == ' ' || *q == '\t') q++;
    size_t al = strlen(q);
    while (al && (q[al - 1] == ' ' || q[al - 1] == '\t' || q[al - 1] == '\r')) al--;
    memcpy(sb->arg, q, al);
    sb->arg[al] = 0;
    memcpy(sb->path, sb->interp, il + 1);
    sb->remapped = 0;
    if (sb->interp[0] == '/' && access(sb->interp, X_OK) != 0 &&
        strncmp(sb->interp, IPA_ROOTLESS "/", sizeof IPA_ROOTLESS)) {
        memcpy(sb->path, IPA_ROOTLESS, sizeof IPA_ROOTLESS - 1);
        memcpy(sb->path + sizeof IPA_ROOTLESS - 1, sb->interp, il + 1);
        if (access(sb->path, X_OK) == 0) sb->remapped = 1;
        else memcpy(sb->path, sb->interp, il + 1);
    }
    errno = saved;
    return 1;
}

/* argv for the interpreter into av[cap]; returns 0 if it does not fit. */
static int script_argv(const struct ipa_shebang *sb, const char *script, char *const argv[], char **av, size_t cap)
{
    size_t k = 0, argc = 0;
    while (argv && argv[argc]) argc++;
    if (argc + 4 > cap) return 0;
    av[k++] = (char *)sb->interp;
    if (sb->arg[0]) av[k++] = (char *)sb->arg;
    av[k++] = (char *)script;
    for (size_t i = 1; i < argc; i++) av[k++] = argv[i];
    av[k] = 0;
    return 1;
}

/* posix_spawnp search: the caller's PATH (Libc uses getenv, not envp). */
static int spawnp_resolve(const char *file, char *out, size_t cap)
{
    if (strchr(file, '/')) {
        if (strlen(file) >= cap) return 0;
        strcpy(out, file);
        return 1;
    }
    const char *path = getenv("PATH");
    if (!path) path = "/usr/bin:/bin";
    size_t fl = strlen(file);
    for (const char *d = path;; ) {
        const char *e = strchr(d, ':');
        size_t dl = e ? (size_t)(e - d) : strlen(d);
        const char *dir = dl ? d : ".";
        size_t use = dl ? dl : 1;
        if (use + 1 + fl < cap) {
            memcpy(out, dir, use);
            out[use] = '/';
            memcpy(out + use + 1, file, fl + 1);
            struct stat st;
            int saved = errno;
            int ok = stat(out, &st) == 0 && S_ISREG(st.st_mode) && access(out, X_OK) == 0;
            errno = saved;
            if (ok) return 1;
        }
        if (!e) return 0;
        d = e + 1;
    }
}

/* Rootless system paths. Claude Code runs statusline, hook and clipboard commands through
 * /bin/sh, and some tools by absolute path (/usr/bin/env, /bin/ls ...). The read-only system
 * volume has none of them; Procursus installs the same tools under /var/jb. When a spawn or
 * exec of an absolute path fails with ENOENT, the path does not exist and /var/jb<path> is an
 * executable, run that instead (argv unchanged, so argv[0] stays "/bin/sh"). Paths already
 * under /var/jb and relative paths are left alone. */
static int rootless_path(const char *path, char *out, size_t cap)
{
    if (!path || path[0] != '/' || !strncmp(path, IPA_ROOTLESS "/", sizeof IPA_ROOTLESS)) return 0;
    size_t l = strlen(path);
    if (sizeof IPA_ROOTLESS + l > cap) return 0;
    int saved = errno;
    int ok = access(path, F_OK) != 0;
    if (ok) {
        memcpy(out, IPA_ROOTLESS, sizeof IPA_ROOTLESS - 1);
        memcpy(out + sizeof IPA_ROOTLESS - 1, path, l + 1);
        ok = access(out, X_OK) == 0;
    }
    errno = saved;
    return ok;
}

static int spawn_script(pid_t *pid, const char *script, const posix_spawn_file_actions_t *fa,
                        const posix_spawnattr_t *at, char *const argv[], char *const envp[], int err);

/* ENOENT on an absolute path: spawn its /var/jb twin (and its #! fallback). -1 = not applicable. */
static int spawn_rootless(pid_t *pid, const char *path, const posix_spawn_file_actions_t *fa,
                          const posix_spawnattr_t *at, char *const argv[], char *const envp[])
{
    char alt[1024];
    if (!rootless_path(path, alt, sizeof alt)) return -1;
    int r = posix_spawn(pid, alt, fa, at, argv, envp);
    if (r == EPERM) r = spawn_script(pid, alt, fa, at, argv, envp, r);
    if (g_st) {
        ipa_interpose_seen();
        rej(IPA_REJ_SPAWN_ROOTLESS);
        ipa_ev(IPA_EV_SPAWN_ROOTLESS, (uint64_t)(unsigned)r, ipa_fnv64((const uint8_t *)path, strlen(path)), 0, 0);
    }
    return r;
}

static int spawn_script(pid_t *pid, const char *script, const posix_spawn_file_actions_t *fa,
                        const posix_spawnattr_t *at, char *const argv[], char *const envp[], int err)
{
    struct ipa_shebang sb;
    if (!read_shebang(script, &sb) || (err == ENOENT && !sb.remapped)) return err;
    size_t argc = 0;
    while (argv && argv[argc]) argc++;
    char **av = malloc((argc + 4) * sizeof *av);
    if (!av) return err;
    script_argv(&sb, script, argv, av, argc + 4);
    int r = posix_spawn(pid, sb.path, fa, at, av, envp);
    free(av);
    if (g_st) {
        ipa_interpose_seen();
        rej(r == 0 ? IPA_REJ_SPAWN_SCRIPT : IPA_REJ_SPAWN_SCRIPT_FAIL);
        ipa_ev(IPA_EV_SPAWN_SCRIPT, (uint64_t)(unsigned)r, ipa_fnv64((const uint8_t *)script, strlen(script)),
           ipa_fnv64((const uint8_t *)sb.path, strlen(sb.path)), (uint64_t)argc);
    }
    return r;
}

static int ipa_posix_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *fa,
                           const posix_spawnattr_t *at, char *const argv[], char *const envp[])
{
    int r = posix_spawn(pid, path, fa, at, argv, envp);
    if (r == ENOENT && path) {
        int rr = spawn_rootless(pid, path, fa, at, argv, envp);
        if (rr >= 0) return rr;
    }
    if ((r == EPERM || r == ENOENT) && path) r = spawn_script(pid, path, fa, at, argv, envp, r);
    return r;
}
IPA_INTERPOSE(ipa_posix_spawn, posix_spawn);

static int ipa_posix_spawnp(pid_t *pid, const char *file, const posix_spawn_file_actions_t *fa,
                            const posix_spawnattr_t *at, char *const argv[], char *const envp[])
{
    int r = posix_spawnp(pid, file, fa, at, argv, envp);
    if (r == ENOENT && file && file[0] == '/') {
        int rr = spawn_rootless(pid, file, fa, at, argv, envp);
        if (rr >= 0) return rr;
    }
    if ((r == EPERM || r == ENOENT) && file && *file) {
        char full[1024];
        if (spawnp_resolve(file, full, sizeof full)) r = spawn_script(pid, full, fa, at, argv, envp, r);
    }
    return r;
}
IPA_INTERPOSE(ipa_posix_spawnp, posix_spawnp);

/* execve may run in a forked child of a threaded parent: no allocation, no stats. */
#define IPA_EXEC_ARGV_MAX 1024
static int ipa_execve(const char *path, char *const argv[], char *const envp[])
{
    execve(path, argv, envp);
    int e = errno;
    char alt[1024];
    if (e == ENOENT && rootless_path(path, alt, sizeof alt)) {
        execve(alt, argv, envp);
        e = errno;
        path = alt; /* a #! script there: fall through to the interpreter retry */
    }
    if ((e == EPERM || e == ENOENT) && path) {
        struct ipa_shebang sb;
        char *av[IPA_EXEC_ARGV_MAX];
        if (read_shebang(path, &sb) && (e == EPERM || sb.remapped) &&
            script_argv(&sb, path, argv, av, IPA_EXEC_ARGV_MAX)) {
            execve(sb.path, av, envp);
            e = errno;
        }
    }
    errno = e;
    return -1;
}
IPA_INTERPOSE(ipa_execve, execve);
