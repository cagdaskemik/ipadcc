// ipadcc-keeper, started by launchd as mobile. It keeps the microphone button on the screen (keep.c) and shows the gold
// border while the chosen computer has an SSH session here (server.c). It links only libSystem.
//
// It reads the kernel's lists of processes and connections. Claude Code and logins never wait for it, and it does not
// touch sshd or any process that it did not start, except a button that hangs. Button and border are processes of their
// own ("ipadcu button", "ipadcu serversign") that exit when their stdin closes, so also when this one dies.
//
// It sleeps until an event arrives. Once a second it checks the connections, if a server is set and the screen is on.
#include "keep.h"
#include "proc.h"
#include "server.h"
#include "state.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <notify.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;
static srv_addr g_who[SRV_ADDRS];
static int g_nwho, g_kq, g_ping = -1;
static char g_name[64], g_text[256];
static srv_state g_s;
static bool g_dark, g_list_ok = true;
static int g_note_fd = -1, g_t_config, g_t_screen, g_t_control, g_t_rec, g_t_join, g_t_prefs;
static char g_ipadcu[1200], g_claude[4096];

// Continues while the iPad sleeps.
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static void note(const char *what) {
    struct stat sb;
    if (!stat(CU_SERVER_LOG, &sb) && sb.st_size > 256 * 1024) rename(CU_SERVER_LOG, CU_SERVER_LOG ".1");
    FILE *f = fopen(CU_SERVER_LOG, "a");
    if (!f) return;
    char t[32];
    time_t s = time(NULL);
    strftime(t, sizeof t, "%F %T", localtime(&s));
    fprintf(f, "%s %s\n", t, what);
    fclose(f);
}

#pragma mark - settings

static void readConfig(void) {
    char line[128];
    g_nwho = 0;
    g_name[0] = 0;
    FILE *f = fopen(CU_SERVER_CONF, "r");
    while (f && fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = 0;
        if (!strncmp(line, "name ", 5))
            snprintf(g_name, sizeof g_name, "%s", line + 5);
        else if (g_nwho < SRV_ADDRS && srv_addr_parse(line, &g_who[g_nwho]))
            g_nwho++;
    }
    if (f) fclose(f);
    srv_clean(g_name);
}

// First line: time() until which the border is shown without a session, 0 = only with one. Second line: the text.
static void readText(void) {
    char line[256] = "";
    long long until = 0;
    g_text[0] = 0;
    FILE *f = fopen(CU_SERVER_TEXT, "r");
    if (f && fgets(line, sizeof line, f)) until = atoll(line);
    if (f && fgets(g_text, sizeof g_text, f)) srv_clean(g_text);
    if (f) fclose(f);
    long long left = until - (long long)time(NULL);
    g_s.hold = left > 0 ? now() + (double)(left < SRV_MAX_HOLD ? left : SRV_MAX_HOLD) : 0;
}

#pragma mark - the border

static int g_pipe = -1, g_fails;
static pid_t g_sign, g_leaving;
static double g_kill_at, g_retry_at;
static char g_drawn[512];

static void watch(pid_t pid, uint32_t what) {
    struct kevent e;
    EV_SET(&e, (uintptr_t)pid, EVFILT_PROC, EV_ADD | EV_CLEAR, what, 0, NULL);
    kevent(g_kq, &e, 1, NULL, 0, NULL);
}

static void signOff(void) {
    if (g_pipe >= 0) close(g_pipe);
    g_pipe = -1;
    g_drawn[0] = 0;
    if (g_sign && !g_leaving) {
        g_leaving = g_sign;
        g_kill_at = now() + 1;
    }
    g_sign = 0;
}

static void reap(void) {
    if (g_leaving) {
        if (now() >= g_kill_at) kill(g_leaving, SIGKILL);
        if (waitpid(g_leaving, NULL, WNOHANG)) g_leaving = 0;
    }
    if (g_sign && waitpid(g_sign, NULL, WNOHANG)) {   // it failed: retry after 2, 4, 8 ... 60 seconds
        g_sign = 0;
        signOff();
        g_fails++;
        g_retry_at = now() + (g_fails > 5 ? 60 : 1 << g_fails);
        note("the border ended by itself");
    }
}

static bool signOn(void) {
    if (g_sign) return true;
    if (g_leaving || now() < g_retry_at) return false;
    int in[2];
    if (pipe(in)) return false;
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, in[0], 0);
    posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
    posix_spawnattr_t at;
    posix_spawnattr_init(&at);
    sigset_t all, none;
    sigfillset(&all);
    sigemptyset(&none);
    posix_spawnattr_setsigdefault(&at, &all);
    posix_spawnattr_setsigmask(&at, &none);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK);
    char *argv[] = {g_ipadcu, "serversign", NULL};
    int rc = posix_spawn(&g_sign, g_ipadcu, &fa, &at, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&at);
    close(in[0]);
    if (rc) {
        close(in[1]);
        g_sign = 0;
        g_fails++;
        g_retry_at = now() + (g_fails > 5 ? 60 : 1 << g_fails);
        note("the border could not be started");
        return false;
    }
    fcntl(in[1], F_SETFD, FD_CLOEXEC);
    fcntl(in[1], F_SETFL, O_NONBLOCK);
    g_pipe = in[1];
    watch(g_sign, NOTE_EXIT);
    return true;
}

// Whether the ipadcu or rec whose pid is the notification's state is alive and shows its own sign at the top.
static bool busy(int token) {
    uint64_t p = 0;
    return !notify_get_state(token, &p) && p &&
           (cu_is((pid_t)p, "ipadcu") || cu_is((pid_t)p, "rec") || cu_is((pid_t)p, "sox"));
}

static void draw(void) {
    if (!signOn()) return;
    bool below = busy(g_t_control) || busy(g_t_rec);
    char label[400], line[512];
    srv_label(label, sizeof label, g_name,
              below ? "" : g_text);   // no text while Claude operates an app, to cover less
    snprintf(line, sizeof line, "row %d\nserver %s\n", below ? 2 : 1, label);
    const char *say = strcmp(line, g_drawn) ? line : "beat\n";
    if (write(g_pipe, say, strlen(say)) != (ssize_t)strlen(say)) {
        signOff();
        return;
    }
    snprintf(g_drawn, sizeof g_drawn, "%s", line);
}

#pragma mark - looking

static bool isListener(pid_t pid, pid_t parent, dev_t tty) {
    (void)pid;
    (void)tty;
    return parent == 1;
}

// Watches sshd, or launchd where that starts one sshd per connection.
static void watchLogins(void) {
    pid_t p[8];
    watch(1, NOTE_FORK);
    for (int n = cu_find("sshd", isListener, p, 8); n-- > 0;) watch(p[n], NOTE_FORK | NOTE_EXIT);
}

static void look(void) {
    static char *buf;
    static size_t cap;
    srv_conn c[SRV_CONNS];
    int n = -1;
    for (int i = 0; i < 3 && n < 0; i++) {
        size_t len = cap;
        if (buf && !sysctlbyname("net.inet.tcp.pcblist_n", buf, &len, NULL, 0)) {
            n = srv_connections(buf, len, g_who, g_nwho, c, SRV_CONNS);
            break;
        }
        if (buf && errno != ENOMEM) break;
        if (sysctlbyname("net.inet.tcp.pcblist_n", NULL, &len, NULL, 0) || len > 8 << 20) break;
        free(buf);
        cap = len + len / 4;
        if (!(buf = malloc(cap))) cap = 0;
    }
    if ((n >= 0) != g_list_ok)
        note((g_list_ok = n >= 0) ? "connections can be read again" : "the list of connections can't be read");
    srv_step(&g_s, now(), c, n < 0 ? 0 : n);
}

// iOS keeps a dead connection for hours, so the server is pinged while one is open.
static void ping(void) {
    if (g_ping < 0 && (g_ping = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)) >= 0) {
        fcntl(g_ping, F_SETFD, FD_CLOEXEC);
        fcntl(g_ping, F_SETFL, O_NONBLOCK);
        struct kevent e;
        EV_SET(&e, (uintptr_t)g_ping, EVFILT_READ, EV_ADD, 0, 0, NULL);
        kevent(g_kq, &e, 1, NULL, 0, NULL);
    }
    static uint16_t seq;
    uint16_t m[4] = {htons(ICMP_ECHO << 8), 0, htons((uint16_t)getpid()), htons(++seq)};
    uint32_t sum = (uint32_t)m[0] + m[2] + m[3];
    sum = (sum & 0xffff) + (sum >> 16);
    m[1] = (uint16_t) ~(sum + (sum >> 16));
    for (int i = 0; i < g_nwho; i++) {
        if (!srv_is_v4(&g_who[i])) continue;
        struct sockaddr_in to = {.sin_len = sizeof to, .sin_family = AF_INET};
        memcpy(&to.sin_addr, g_who[i].b + 12, 4);
        if (g_ping >= 0) sendto(g_ping, m, sizeof m, 0, (struct sockaddr *)&to, sizeof to);
    }
}

static void answers(void) {
    uint8_t b[256];
    struct sockaddr_in from;
    socklen_t l = sizeof from;
    ssize_t n;
    while ((n = recvfrom(g_ping, b, sizeof b, 0, (struct sockaddr *)&from, &l)) > 0) {
        ssize_t at = b[0] >> 4 == 4 ? (b[0] & 15) * 4 : 0;   // iOS leaves the IP header in front
        if (at < n && b[at] == ICMP_ECHOREPLY)
            for (int i = 0; i < g_nwho; i++)
                if (srv_is_v4(&g_who[i]) && !memcmp(g_who[i].b + 12, &from.sin_addr, 4)) g_s.pong = now();
        l = sizeof from;
    }
}

// Writes the state for "ipadcu gold state", only when it changed.
static void report(void) {
    static char last[200];
    char s[200];
    snprintf(s, sizeof s, "on %d\nsessions %d\nsilent %d\nping %d\nborder %d\nlist %d\nscreen %d\n", g_s.on, g_s.open,
             g_s.n - g_s.open, g_s.pong > 0, g_s.on && !g_dark ? g_sign != 0 : -1, g_list_ok, !g_dark);
    if (!strcmp(s, last)) return;
    static int wasOn = -1;
    if (wasOn != g_s.on) {
        if (wasOn >= 0) note(g_s.on ? "on" : "off");
        wasOn = g_s.on;
    }
    FILE *f = fopen(CU_SERVER_STATE ".new", "w");
    if (!f) return;
    fputs(s, f);
    if (!fclose(f) && !rename(CU_SERVER_STATE ".new", CU_SERVER_STATE)) strcpy(last, s);
}

#pragma mark - process

static void listen_to(const char *name, int *token) {
    notify_register_file_descriptor(name, &g_note_fd, g_note_fd < 0 ? 0 : NOTIFY_REUSE, token);
}

static void watchPid(pid_t pid) { watch(pid, NOTE_EXIT); }

static void hearFd(int fd) {
    struct kevent e;
    EV_SET(&e, (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
    kevent(g_kq, &e, 1, NULL, 0, NULL);
}

// Takes the lock, so that only one keeper runs. The one started by launchd replaces one started by a session. Retries,
// because ipadcu takes the lock for a moment to see whether a keeper runs.
static bool alone(bool first) {
    int lock = open(CU_SERVER_LOCK, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    for (int i = 0; lock >= 0 && flock(lock, LOCK_EX | LOCK_NB); i++) {
        if (i == 30) return false;
        char b[16] = "";
        pid_t old = first && i >= 5 && pread(lock, b, sizeof b - 1, 0) > 0 ? atoi(b) : 0;
        if (old > 1 && old != getpid() && cu_is(old, "ipadcc-keeper")) kill(old, i < 15 ? SIGTERM : SIGKILL);
        usleep(100000);
    }
    if (lock < 0) return false;
    ftruncate(lock, 0);
    dprintf(lock, "%d\n", getpid());
    return true;   // the descriptor stays open until exit
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    umask(077);
    if (!geteuid()) return 0;   // must not run as root
    bool first = argc > 1 && !strcmp(argv[1], "launchd");
    char self[1024], path[1200];
    uint32_t size = sizeof self;
    char *slash;
    if (_NSGetExecutablePath(self, &size) || !(slash = strrchr(self, '/'))) return 0;
    *slash = 0;
    snprintf(g_ipadcu, sizeof g_ipadcu, "%s/../../../bin/ipadcu", self);
    snprintf(path, sizeof path, "%s/../claude", self);
    if (!realpath(path, g_claude)) return 0;   // the package is not there
    mkdir(CU_STATE_DIR, 0700);
    if (!alone(first)) return first;   // nonzero: launchd starts it again
    if ((g_kq = kqueue()) < 0) return 1;
    listen_to(CU_SERVER_NOTE, &g_t_config);
    listen_to("com.apple.springboard.hasBlankedScreen", &g_t_screen);
    listen_to(CU_CONTROL_NOTE, &g_t_control);
    listen_to(CU_REC_NOTE, &g_t_rec);
    listen_to(CU_JOIN_NOTE, &g_t_join);
    listen_to(CU_PREFS_NOTE, &g_t_prefs);
    if (g_note_fd >= 0) {
        fcntl(g_note_fd, F_SETFL, O_NONBLOCK);
        struct kevent e;
        EV_SET(&e, (uintptr_t)g_note_fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
        kevent(g_kq, &e, 1, NULL, 0, NULL);
    }
    keep_init(&(keep_conf){g_ipadcu, g_claude, CU_BUTTON_STATE, CU_BUTTON_LOCK, note, watchPid, hearFd});
    readConfig();
    readText();
    if (g_s.hold <= 0) g_text[0] = 0;   // left from before this start
    note("keeper starts");
    double looked = 0, pinged = 0, listed = 0;
    for (;;) {
        uint64_t blank = 0;
        bool dark = !notify_get_state(g_t_screen, &blank) && blank;
        double t = now();
        if (dark != g_dark) {
            g_dark = dark;
            if (dark)
                signOff();
            else
                srv_resume(&g_s, t);
        }
        if (!dark && g_nwho) {
            if (t - listed > 60) {
                listed = t;
                watchLogins();
            }
            if (t - looked < 0.05) {
                usleep(50000);
                t = now();
            }
            looked = t;
            bool was = g_s.on;
            look();
            if (g_s.alive && t - pinged >= 0.9) {
                pinged = t;
                ping();
            }
            if (g_s.on)
                draw();
            else if (was || g_sign)
                signOff();
            if (g_s.on && !was) g_fails = 0;
            if (*g_text && !g_s.on && t - g_s.off > SRV_FORGET_TEXT && g_s.off > 0) {
                g_text[0] = 0;
                unlink(CU_SERVER_TEXT);
            }
        }
        reap();
        report();
        double wait = keep_look(now(), dark), border = g_leaving || (g_s.on && !dark) ? 0.5
                                                       : g_nwho && !dark              ? 1
                                                                                      : 3600;
        if (border < wait) wait = border;
        struct timespec w = {(time_t)wait, (long)((wait - (double)(time_t)wait) * 1e9)};
        struct kevent e[8];
        int n = kevent(g_kq, NULL, 0, e, 8, &w);
        for (int i = 0; i < n; i++) {
            if (e[i].filter == EVFILT_READ && (int)e[i].ident == g_note_fd) {
                int token;
                bool changed = false;
                while (read(g_note_fd, &token, sizeof token) == sizeof token) {
                    token = (int)ntohl((uint32_t)token);
                    if (token == g_t_config) changed = true;
                    if (token == g_t_join || token == g_t_prefs) keep_wake(true);
                }
                if (changed) {
                    readConfig();
                    readText();
                    listed = 0;
                    if (!g_nwho) {
                        signOff();
                        g_s = (srv_state){0};
                    }
                }
            } else if (e[i].filter == EVFILT_READ && (int)e[i].ident == g_ping)
                answers();
            else if (e[i].filter == EVFILT_PROC && (e[i].fflags & NOTE_EXIT)) {
                listed = 0;
                keep_wake(false);
            }
        }
    }
}
