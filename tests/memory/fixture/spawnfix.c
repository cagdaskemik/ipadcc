/* Device fixture for the #! script spawn fallback in shim/runtime/ipa_spawn.c.
 * On iOS 16 + Dopamine, posix_spawn/execve of an interpreter script fails with
 * EPERM from a claude-like process; the runtime retries through the interpreter.
 *   spawnfix <scratch-dir>      JSONL on stdout, exit 0 iff every case passes
 * Link with libccshim.dylib first (as claude does).
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
extern int posix_spawn_file_actions_addinherit_np(posix_spawn_file_actions_t *, int);
#ifndef POSIX_SPAWN_CLOEXEC_DEFAULT
#define POSIX_SPAWN_CLOEXEC_DEFAULT 0x4000
#endif

static int fails;
static char dir[512];

static void put(const char *id, int pass, int rc, int st, const char *out, const char *want)
{
    if (!pass) fails++;
    printf("{\"id\":\"%s\",\"pass\":%s,\"rc\":%d,\"err\":\"%s\",\"status\":%d,\"out\":\"%.200s\",\"want\":\"%.200s\"}\n",
           id, pass ? "true" : "false", rc, rc ? strerror(rc) : "", st, out, want ? want : "");
    fflush(stdout);
}

static void mkscript(const char *name, const char *text)
{
    char p[700];
    snprintf(p, sizeof p, "%s/%s", dir, name);
    FILE *f = fopen(p, "w");
    if (!f) { perror(p); exit(2); }
    fputs(text, f);
    fclose(f);
    chmod(p, 0755);
}

/* spawn (p: posix_spawnp) with stdout captured; bun: Bun's macOS attributes */
static int run(const char *path, char *const argv[], int p, int bun, char *out, size_t cap, int *st)
{
    int fd[2];
    if (pipe(fd)) return errno;
    posix_spawn_file_actions_t fa;
    posix_spawnattr_t at;
    posix_spawn_file_actions_init(&fa);
    posix_spawnattr_init(&at);
    posix_spawn_file_actions_adddup2(&fa, fd[1], 1);
    posix_spawn_file_actions_adddup2(&fa, fd[1], 2);
    if (bun) {
        sigset_t none, all;
        sigemptyset(&none);
        sigfillset(&all);
        posix_spawnattr_setsigmask(&at, &none);
        posix_spawnattr_setsigdefault(&at, &all);
        posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_CLOEXEC_DEFAULT);
        posix_spawn_file_actions_addinherit_np(&fa, 0);
    }
    pid_t pid;
    int r = p ? posix_spawnp(&pid, path, &fa, &at, argv, environ) : posix_spawn(&pid, path, &fa, &at, argv, environ);
    close(fd[1]);
    size_t n = 0;
    ssize_t k;
    while (n + 1 < cap && (k = read(fd[0], out + n, cap - 1 - n)) > 0) n += (size_t)k;
    out[n] = 0;
    while (n && (out[n - 1] == '\n')) out[--n] = 0;
    for (size_t i = 0; i < n; i++) if (out[i] == '"' || out[i] == '\\' || out[i] == '\n') out[i] = '_';
    close(fd[0]);
    *st = -1;
    if (r == 0) waitpid(pid, st, 0);
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&at);
    return r;
}

static void expect(const char *id, const char *path, char *const argv[], int p, int bun, const char *want)
{
    char out[1024];
    int st, r = run(path, argv, p, bun, out, sizeof out, &st);
    put(id, r == 0 && st == 0 && !strcmp(out, want), r, st, out, want);
}

int main(int argc, char **argv)
{
    snprintf(dir, sizeof dir, "%s", argc > 1 ? argv[1] : "/var/tmp/ipadcc-spawnfix");
    mkdir(dir, 0700);
    char s1[700], s2[700], s3[700], s4[700], s5[700], s6[700], want[1400];
    mkscript("s1.sh", "#!/var/jb/bin/sh\necho \"s1:$1:$2\"\n");
    mkscript("s2.sh", "#!/var/jb/usr/bin/env sh\necho \"s2:$1\"\n");
    mkscript("s3.sh", "#!/usr/bin/env sh\necho \"s3:$1\"\n");
    mkscript("s4.sh", "#!/nonexistent/interp\necho never\n");
    mkscript("s5.txt", "echo no-shebang\n");
    mkscript("s6.sh", "#!/var/jb/bin/sh -e\necho \"s6:$0\"\n");
    snprintf(s1, sizeof s1, "%s/s1.sh", dir);
    snprintf(s2, sizeof s2, "%s/s2.sh", dir);
    snprintf(s3, sizeof s3, "%s/s3.sh", dir);
    snprintf(s4, sizeof s4, "%s/s4.sh", dir);
    snprintf(s5, sizeof s5, "%s/s5.txt", dir);
    snprintf(s6, sizeof s6, "%s/s6.sh", dir);

    char *a_sh[] = {"sh", "-c", "echo ok", 0};
    expect("macho.sh", "/var/jb/bin/sh", a_sh, 0, 0, "ok");
    expect("macho.sh.bunflags", "/var/jb/bin/sh", a_sh, 0, 1, "ok");
    char *a_rg[] = {"rg", "--version", 0};
    char out[1024];
    int st, r = run("rg", a_rg, 1, 1, out, sizeof out, &st);
    put("macho.rg.spawnp", r == 0 && st == 0 && !strncmp(out, "ripgrep", 7), r, st, out, "ripgrep ...");

    char *a1[] = {s1, "a b", "c", 0};
    expect("script.path", s1, a1, 0, 0, "s1:a b:c");
    expect("script.path.bunflags", s1, a1, 0, 1, "s1:a b:c");
    char path[1200];
    snprintf(path, sizeof path, "%s:%s", dir, getenv("PATH") ? getenv("PATH") : "/var/jb/usr/bin:/var/jb/bin");
    setenv("PATH", path, 1);
    char *a1p[] = {"s1.sh", "x", "y", 0};
    expect("script.spawnp", "s1.sh", a1p, 1, 1, "s1:x:y");
    char *a2[] = {s2, "arg", 0};
    expect("script.env-arg", s2, a2, 0, 1, "s2:arg");
    char *a3[] = {s3, "rl", 0};
    expect("script.rootless-env", s3, a3, 0, 1, "s3:rl");
    char *a6[] = {s6, 0};
    snprintf(want, sizeof want, "s6:%s", s6);
    expect("script.sh-opt.argv0", s6, a6, 0, 1, want);

    char *a4[] = {s4, 0};
    r = run(s4, a4, 0, 0, out, sizeof out, &st);
    put("script.missing-interp.fails", r != 0, r, st, out, "rc != 0");
    char *a5[] = {s5, 0};
    r = run(s5, a5, 0, 0, out, sizeof out, &st);
    put("noshebang.unchanged", r != 0 || st != 0, r, st, out, "native failure");

    /* rootless remap: absolute system paths that only exist under /var/jb */
    char *a_bsh[] = {"/bin/sh", "-c", "echo \"rl:$0\"", 0};
    expect("rootless.bin-sh", "/bin/sh", a_bsh, 0, 1, "rl:/bin/sh");
    expect("rootless.bin-sh.spawnp", "/bin/sh", a_bsh, 1, 1, "rl:/bin/sh");
    char *a_bash[] = {"/bin/bash", "-c", "echo bash:$BASH_VERSINFO", 0};
    r = run("/bin/bash", a_bash, 0, 1, out, sizeof out, &st);
    put("rootless.bin-bash", r == 0 && st == 0 && !strncmp(out, "bash:", 5) && out[5], r, st, out, "bash:<major>");
    char *a_env[] = {"/usr/bin/env", "sh", "-c", "echo env-ok", 0};
    expect("rootless.usr-bin-env", "/usr/bin/env", a_env, 0, 1, "env-ok");
    char *a_ls[] = {"/bin/ls", "-d", "/var/jb", 0};
    expect("rootless.bin-ls", "/bin/ls", a_ls, 0, 1, "/var/jb");
    char *a_no[] = {"/bin/ipadcc-no-such-tool", 0};
    r = run("/bin/ipadcc-no-such-tool", a_no, 0, 1, out, sizeof out, &st);
    put("rootless.missing.enoent", r == ENOENT, r, st, out, "ENOENT");
    char *a_rel[] = {"bin/sh", "-c", "echo no", 0};
    r = run("bin/sh", a_rel, 0, 1, out, sizeof out, &st);
    put("rootless.relative.unchanged", r == ENOENT, r, st, out, "ENOENT");

    pid_t pid = fork();
    if (pid == 0) {
        int fd = open("/dev/null", O_WRONLY);
        if (fd >= 0) dup2(fd, 1);
        char *ae[] = {s1, "fork", "exec", 0};
        execve(s1, ae, environ);
        _exit(100 + (errno & 0x7f));
    }
    waitpid(pid, &st, 0);
    put("script.fork-execve", WIFEXITED(st) && WEXITSTATUS(st) == 0, 0, st, "", "exit 0");

    pid = fork();
    if (pid == 0) {
        char *ae[] = {"/bin/sh", "-c", "exit 7", 0};
        execve("/bin/sh", ae, environ);
        _exit(100 + (errno & 0x7f));
    }
    waitpid(pid, &st, 0);
    put("rootless.fork-execve", WIFEXITED(st) && WEXITSTATUS(st) == 7, 0, st, "", "exit 7");

    printf("{\"id\":\"summary\",\"fails\":%d}\n", fails);
    return fails != 0;
}
