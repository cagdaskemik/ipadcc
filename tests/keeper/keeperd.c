// keep.c on Linux: the same calls as in cu/src/keeper.c. It wakes only for an event or when keep_look asked for it, and counts that.
// SIGUSR1 = the notification of a new session. $KEEP_ROOT/do/dark = the screen is off.
#define _GNU_SOURCE
#include "../../cu/src/keep.h"
#include "../../cu/src/proc.h"
#include <dirent.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static bool stat_of(pid_t pid, char *comm, char *state, int *parent, int *tty, unsigned long long *start) {
    char path[64], b[1024], *e;
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    FILE *f = fopen(path, "r");
    size_t n = f ? fread(b, 1, sizeof b - 1, f) : 0;
    if (f) fclose(f);
    b[n] = 0;
    if (!n || !(e = strrchr(b, ')'))) return false;
    *e = 0;
    snprintf(comm, 32, "%s", strchr(b, '(') + 1);
    return sscanf(e + 2, "%c %d %*d %*d %d %*d %*u %*u %*u %*u %*u %*u %*u %*d %*d %*d %*d %*d %*d %llu", state, parent, tty, start) == 4;
}
bool cu_path(pid_t pid, char *out, size_t size) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/exe", pid);
    ssize_t n = readlink(path, out, size - 1);
    if (n > 0) out[n] = 0;
    return n > 0;
}
int cu_find(const char *name, bool (*want)(pid_t, pid_t, dev_t), pid_t *out, int max) {   // only ours: this computer has a real claude too
    char comm[32], s, exe[PATH_MAX];
    const char *root = getenv("KEEP_ROOT");
    int n = 0, parent, tty;
    unsigned long long t;
    DIR *d = opendir("/proc");
    for (struct dirent *e; n < max && (e = readdir(d));) {
        pid_t pid = atoi(e->d_name);
        if (pid > 0 && stat_of(pid, comm, &s, &parent, &tty, &t) && s != 'Z' && !strcmp(comm, name) && cu_path(pid, exe, sizeof exe) &&
            !strncmp(exe, root, strlen(root)) && (!want || want(pid, parent, tty ? (dev_t)tty : (dev_t)-1))) out[n++] = pid;
    }
    closedir(d);
    return n;
}
bool cu_is(pid_t pid, const char *name) {
    char comm[32], s; int a, b; unsigned long long t;
    return pid > 0 && stat_of(pid, comm, &s, &a, &b, &t) && s != 'Z' && !strcmp(comm, name);
}
double cu_age(pid_t pid) {
    char comm[32], s; int a, b; unsigned long long t; double up = 0;
    if (!stat_of(pid, comm, &s, &a, &b, &t) || s == 'Z') return -1;
    FILE *f = fopen("/proc/uptime", "r");
    if (fscanf(f, "%lf", &up) != 1) up = 0;
    fclose(f);
    return up - (double)t / (double)sysconf(_SC_CLK_TCK);
}

static struct pollfd g_fd[256];
static pid_t g_pid[256];
static int g_n;
static void drop(int i) { close(g_fd[i].fd); g_n--; g_fd[i] = g_fd[g_n]; g_pid[i] = g_pid[g_n]; }
static void watch(pid_t pid) {
    for (int i = 0; i < g_n; i++) if (g_pid[i] == pid) return;
    int fd = (int)syscall(SYS_pidfd_open, pid, 0);
    if (fd >= 0) { g_fd[g_n] = (struct pollfd){fd, POLLIN, 0}; g_pid[g_n++] = pid; }
}
static int g_hear = -1;
static void hear(int fd) { g_hear = fd; }
static void say(const char *s) { printf("%s\n", s); fflush(stdout); }
static volatile sig_atomic_t g_woken;
static void woken(int s) { (void)s; g_woken = 1; }

int main(void) {
    static char program[600], claude[600], state[600], lock[600], dark[600], looks[600];
    const char *root = getenv("KEEP_ROOT");
#define AT(v, n) snprintf(v, sizeof v, "%s/" n, root)
    AT(program, "bin/ipadcu"); AT(claude, "bin/claude"); AT(state, "button.state"); AT(lock, "button.lock"); AT(dark, "do/dark"); AT(looks, "looks");
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa = {.sa_handler = woken};
    sigaction(SIGUSR1, &sa, NULL);
    keep_init(&(keep_conf){program, claude, state, lock, say, watch, hear});
    for (long n = 1;; n++) {
        struct timespec t;
        clock_gettime(CLOCK_MONOTONIC, &t);
        if (g_woken) { g_woken = 0; keep_wake(true); }
        double wait = keep_look((double)t.tv_sec + (double)t.tv_nsec / 1e9, !access(dark, F_OK));
        FILE *f = fopen(looks, "w"); fprintf(f, "%ld\n", n); fclose(f);
        struct pollfd p[257];
        memcpy(p, g_fd, sizeof *p * (size_t)g_n);
        p[g_n] = (struct pollfd){g_hear, POLLIN, 0};
        int r = poll(p, (nfds_t)g_n + 1, (int)(wait * 1000) + 1);
        if (r <= 0) continue;
        if (p[g_n].revents & (POLLHUP | POLLNVAL | POLLERR) && !(p[g_n].revents & POLLIN)) g_hear = -1;   // an edge, as with EV_CLEAR
        for (int i = g_n; i-- > 0;) if (p[i].revents) { drop(i); keep_wake(false); }
    }
}
