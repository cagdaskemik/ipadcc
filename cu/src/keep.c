#ifndef __APPLE__
#define _GNU_SOURCE
#endif
#include "keep.h"
#include "proc.h"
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

#ifndef EVERY
#define EVERY 20.0   // the slow check, while the screen is on
#endif
#define YOUNG 2.0       // younger processes do not count, for example "claude --version"
#define LINGER 3.0      // from the last session's end to the button's
#define BOARD_AGE 1.0   // a younger SpringBoard does not accept an overlay
#ifndef ANSWER
#define ANSWER 12.0   // a button that is silent for longer hangs. Includes its start, which is slow under load.
#endif
#define LONGEST 600.0   // between two attempts after repeated failures

extern char **environ;
static keep_conf C;
static pid_t g_board, g_button, g_leaving;
static int g_in = -1, g_out = -1, g_sessions, g_fails;
static double g_scan_at, g_alone, g_started, g_asked, g_ask_at, g_next, g_kill_at;
static bool g_scan = true, g_fresh, g_off, g_ready, g_seen;
static char g_line[256], g_said[256];
static size_t g_len;

void keep_init(const keep_conf *c) { C = *c; }
void keep_wake(bool fresh) {
    g_scan = true;
    g_fresh = g_fresh || fresh;
}

static void state(const char *s) {   // written only when it changed
    static char last[300];
    if (!strcmp(s, last)) return;
    char tmp[1100];
    snprintf(tmp, sizeof tmp, "%s.new", C.state);
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    fprintf(f, "%s\n", s);
    if (!fclose(f) && !rename(tmp, C.state)) snprintf(last, sizeof last, "%s", s);
}

static bool inTerminal(pid_t pid, pid_t parent, dev_t tty) {
    (void)pid;
    (void)parent;
    return tty != (dev_t)-1;
}

static void scan(double now) {
    pid_t p[64], board = 0;
    char path[4096], real[4096];
    g_scan = false;
    g_scan_at = now + (g_sessions ? EVERY : 3 * EVERY);
    g_sessions = 0;
    for (int n = cu_find("claude", inTerminal, p, 64); n-- > 0;) {
        if (!cu_path(p[n], path, sizeof path) || !realpath(path, real) || strcmp(real, C.claude)) continue;
        double age = cu_age(p[n]);
        if (age < 0) continue;
        if (age < YOUNG) {
            if (now + YOUNG - age + 0.05 < g_scan_at) g_scan_at = now + YOUNG - age + 0.05;
            continue;
        }
        g_sessions++;
        C.watch(p[n]);
    }
    cu_find("SpringBoard", NULL, &board, 1);
    if (board != g_board) {
        g_board = board;
        g_fails = 0;
        g_next = 0;
        if (board) C.watch(board);
    }
    if (!board && now + 0.3 < g_scan_at) g_scan_at = now + 0.3;
}

// Closes the button's stdin. It then has one second to close the microphone and exit.
static void drop(double now, const char *why) {
    if (!g_button) return;
    char s[300];
    snprintf(s, sizeof s, "button %d ends: %s", (int)g_button, why);
    C.log(s);
    close(g_in);
    close(g_out);
    g_in = g_out = -1;
    g_leaving = g_button;
    g_kill_at = now + 1;
    g_button = 0;
}

static void failed(double now, const char *why) {
    double wait = 0.5;
    for (int i = 0; i < g_fails && wait < LONGEST; i++) wait *= 2;
    g_next = now + (wait < LONGEST ? wait : LONGEST);
    g_fails++;
    char s[300];
    snprintf(s, sizeof s, "button: %s, again in %.1f s", why, g_next - now);
    C.log(s);
}

// Kills a button that holds the lock but was started by an earlier keeper.
static void evict(void) {
    char b[16] = "";
    int fd = open(C.lock, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    pid_t old = read(fd, b, sizeof b - 1) > 0 ? atoi(b) : 0;
    close(fd);
    if (old > 1 && cu_is(old, "ipadcu")) kill(old, SIGKILL);
}

static void ended(double now, int st) {
    double lived = now - g_started;
    close(g_in);
    close(g_out);
    g_in = g_out = -1;
    g_button = 0;
    if (WIFEXITED(st) && WEXITSTATUS(st) == BUTTON_OFF) {
        g_off = true;
        C.log("button: turned off");
        return;
    }
    if (g_seen && lived > 10) g_fails = 0;
    if (WIFEXITED(st) && WEXITSTATUS(st) == BUTTON_SECOND && g_fails >= 2) evict();
    char why[300];
    if (WIFSIGNALED(st))
        snprintf(why, sizeof why, "killed by signal %d", WTERMSIG(st));
    else if (WEXITSTATUS(st) == BUTTON_SECOND)
        snprintf(why, sizeof why, "another one still runs");
    else if (WEXITSTATUS(st) == BUTTON_LOST)
        snprintf(why, sizeof why, "%s", !strncmp(g_said, "lost ", 5) ? g_said + 5 : "not on the screen");
    else
        snprintf(why, sizeof why, "ended with %d", WEXITSTATUS(st));
    failed(now, why);
}

static void hear(double now) {
    char b[256];
    ssize_t n;
    while (g_out >= 0 && (n = read(g_out, b, sizeof b)) > 0)
        for (ssize_t i = 0; i < n; i++) {
            if (b[i] != '\n') {
                if (g_len < sizeof g_line - 1) g_line[g_len++] = b[i];
                continue;
            }
            g_line[g_len] = 0;
            g_len = 0;
            g_ready = true;
            g_asked = 0;
            snprintf(g_said, sizeof g_said, "%s", g_line);
            if (!strcmp(g_line, "visible")) g_seen = true;
        }
    (void)now;
}

static void start(double now) {
    int in[2], out[2];
    if (pipe(in)) {
        failed(now, "no pipe");
        return;
    }
    if (pipe(out)) {
        close(in[0]);
        close(in[1]);
        failed(now, "no pipe");
        return;
    }
    for (int i = 0; i < 2; i++) {
        fcntl(in[i], F_SETFD, FD_CLOEXEC);
        fcntl(out[i], F_SETFD, FD_CLOEXEC);
    }
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, in[0], 0);
    posix_spawn_file_actions_adddup2(&fa, out[1], 1);
    posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
    posix_spawnattr_t at;
    posix_spawnattr_init(&at);
    sigset_t all, none;
    sigfillset(&all);
    sigemptyset(&none);
    posix_spawnattr_setsigdefault(&at, &all);
    posix_spawnattr_setsigmask(&at, &none);
    short flags = POSIX_SPAWN_SETSID | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK;
#ifdef __APPLE__
    flags |= POSIX_SPAWN_CLOEXEC_DEFAULT;
#endif
    posix_spawnattr_setflags(&at, flags);
    char *argv[] = {"ipadcu", "button", NULL};
    int rc = posix_spawn(&g_button, C.program, &fa, &at, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&at);
    close(in[0]);
    close(out[1]);
    if (rc) {
        close(in[1]);
        close(out[0]);
        g_button = 0;
        failed(now, "can't be started");
        return;
    }
    g_in = in[1];
    g_out = out[0];
    fcntl(g_in, F_SETFL, O_NONBLOCK);
    fcntl(g_out, F_SETFL, O_NONBLOCK);
    g_started = g_asked = now;   // its first report is due
    g_ask_at = now + EVERY;
    g_ready = g_seen = false;
    g_len = 0;
    g_said[0] = 0;
    C.watch(g_button);
    C.hear(g_out);
}

double keep_look(double now, bool dark) {
    static bool wasDark;
    static pid_t made_for;   // the SpringBoard the button was made for
    int st;
    if (g_fresh) {
        g_fresh = g_off = false;
        g_fails = 0;
        g_next = 0;
    }
    if (wasDark && !dark) {
        g_asked = g_asked ? now : 0;
        g_ask_at = now + 1;
        g_scan = true;
    }
    wasDark = dark;
    if (g_board && !cu_is(g_board, "SpringBoard")) g_scan = true;
    if (g_scan || now >= g_scan_at) scan(now);

    if (g_leaving) {
        if (now >= g_kill_at) kill(g_leaving, SIGKILL);
        pid_t r = waitpid(g_leaving, &st, WNOHANG);
        if (r == g_leaving || (r < 0 && errno == ECHILD)) g_leaving = 0;
    }
    hear(now);
    if (g_button && waitpid(g_button, &st, WNOHANG) == g_button) {
        hear(now);
        ended(now, st);
    }

    if (g_sessions)
        g_alone = 0;
    else if (!g_alone)
        g_alone = now;
    bool wanted = !g_off && (g_sessions || now - g_alone < LINGER);
    if (g_button && !wanted)
        drop(now, "no session");
    else if (g_button && g_board != made_for)
        drop(now, "SpringBoard is new");   // the overlay is gone with the old one
    else if (g_button && g_asked && !dark && now - g_asked > ANSWER) {
        drop(now, "it hangs");
        g_kill_at = now;
        failed(now, "no answer");
    } else if (g_button && g_ready && !g_asked && !dark && now >= g_ask_at) {
        g_ask_at = now + EVERY;
        if (write(g_in, "?\n", 2) == 2) g_asked = now;
    }
    double age = g_board ? cu_age(g_board) : -1;
    if (!g_button && !g_leaving && !g_off && g_sessions && age >= BOARD_AGE && now >= g_next) {
        made_for = g_board;
        start(now);
    }

    char s[300];
    if (g_off)
        snprintf(s, sizeof s, "off");
    else if (!g_sessions)
        snprintf(s, sizeof s, "none");
    else if (!g_board)
        snprintf(s, sizeof s, "waiting SpringBoard is starting");
    else if (!g_button && g_fails)
        snprintf(s, sizeof s, "failing %d", g_fails);
    else
        snprintf(s, sizeof s, "%s", g_said[0] ? g_said : "starting");
    state(s);

    double next = g_scan_at;
#define SOONER(t)                 \
    do {                          \
        double t_ = (t);          \
        if (t_ < next) next = t_; \
    } while (0)
    if (g_leaving) SOONER(now + 0.1);
    if (!g_sessions && g_button) SOONER(g_alone + LINGER);
    if (g_sessions && !g_off && !g_button && g_board) SOONER(age < BOARD_AGE ? now + BOARD_AGE - age + 0.02 : g_next);
    if (g_button && !dark) SOONER(g_asked ? g_asked + ANSWER + 0.05 : g_ask_at);
    if (dark && g_board && !g_leaving && (g_button || !g_sessions || g_off)) return 3600;   // an event comes earlier
    return next > now + 0.02 ? next - now : 0.02;
}
