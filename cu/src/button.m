// The microphone button: a round overlay over NewTerm. Tap to listen, tap again to stop, drag to move.
//
// Claude Code's own /voice records, in hold mode with meta+k as its key. While the button is red, this process holds
// that key down in the tmux pane in front. When it stops or dies, Claude Code closes the microphone.
//
// The keeper (keep.c) starts and restarts this process. Protocol: stdin closed = exit, "?" = report. The report is one
// line on stdout, also sent whenever it changes: visible | hidden WHY | drawing | lost WHY.
//
// SpringBoard hosts the overlay and can drop it without an error, so "visible" is reported only after the button was
// found in a capture of its own square of the screen. If it stays missing, this process exits and is started again.
#import "hud.h"
#import "cu.h"
#include "iohid.h"
#include "keep.h"
#include "proc.h"
#import <QuartzCore/QuartzCore.h>
#include <fcntl.h>
#include <limits.h>
#include <notify.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define SIDE 52.0
#define REPEAT_MS 70   // Claude Code takes a gap of about 200 ms for a released key
extern char **environ;

@interface CAContext : NSObject
+ (CAContext *)remoteContextWithOptions:(NSDictionary *)o;
@property (strong) CALayer *layer;
@property (readonly) uint32_t contextId;
@end
@interface SBSAccessibilityWindowHostingController : NSObject
- (void)registerWindowWithContextID:(unsigned)cid atLevel:(double)level;
@end
@interface FBSDisplayLayoutElement : NSObject
@property (readonly) NSString *bundleIdentifier, *identifier;
@end
@interface FBSDisplayLayout : NSObject
@property (readonly) NSArray<FBSDisplayLayoutElement *> *elements;
@property (readonly) NSInteger interfaceOrientation;
@end
@interface FBSDisplayLayoutMonitorConfiguration : NSObject
+ (instancetype)configurationForDefaultMainDisplayMonitor;
@property (copy) void (^transitionHandler)(id monitor, FBSDisplayLayout *layout, id context);
@end
@interface FBSDisplayLayoutMonitor : NSObject
+ (instancetype)monitorWithConfiguration:(id)c;
- (FBSDisplayLayout *)currentLayout;
@end
extern void BKSHIDEventRegisterEventCallback(void (*cb)(void *target, void *refcon, void *service, IOHIDEventRef e));
extern CFArrayRef IOHIDEventGetChildren(IOHIDEventRef e);
extern double IOHIDEventGetFloatValue(IOHIDEventRef e, uint32_t field);

#pragma mark - session side

// Taken from the session, because a process started by launchd has neither its tmux nor its settings.
// The last two are for tests.
static const char *const kEnv[] = {"HOME", "CLAUDE_CONFIG_DIR", "TMUX", "IPADCU_TMUX", "IPADCU_DEBUG"};

static void saveEnv(void) {
    char tmp[64];
    snprintf(tmp, sizeof tmp, CU_STATE_DIR "/button.env.%d", getpid());
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    for (size_t i = 0; i < sizeof kEnv / sizeof *kEnv; i++) {
        const char *v = getenv(kEnv[i]);
        if (v && *v && !strchr(v, '\n')) fprintf(f, "%s=%s\n", kEnv[i], v);
    }
    if (fclose(f) || rename(tmp, CU_BUTTON_ENV)) unlink(tmp);
}

static void loadEnv(void) {
    char line[2048];
    FILE *f = fopen(CU_BUTTON_ENV, "r");
    if (!f) return;
    for (size_t i = 1; i < sizeof kEnv / sizeof *kEnv; i++) unsetenv(kEnv[i]);
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = 0;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = 0;
        for (size_t i = 0; i < sizeof kEnv / sizeof *kEnv; i++)
            if (!strcmp(line, kEnv[i])) setenv(line, eq + 1, 1);
    }
    fclose(f);
}

BOOL cu_keeper_runs(void) {
    int fd = open(CU_SERVER_LOCK, O_RDWR | O_CLOEXEC);
    BOOL held = fd >= 0 && flock(fd, LOCK_EX | LOCK_NB);
    if (fd >= 0) close(fd);
    return held;
}

// launchd normally runs the keeper. If it does not, the start of a session does.
static BOOL wakeKeeper(void) {
    if (!cu_keeper_runs()) {
        NSString *path = [cu_self().stringByDeletingLastPathComponent
            stringByAppendingPathComponent:@"../libexec/claude-code/bin/ipadcc-keeper"];
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        for (int i = 0; i < 3; i++) posix_spawn_file_actions_addopen(&fa, i, "/dev/null", O_RDWR, 0);
        posix_spawnattr_t at;
        posix_spawnattr_init(&at);
        posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT);
        pid_t pid;
        char *argv[] = {"ipadcc-keeper", NULL};
        if (path) posix_spawn(&pid, path.fileSystemRepresentation, &fa, &at, argv, environ);
        posix_spawn_file_actions_destroy(&fa);
        posix_spawnattr_destroy(&at);
        for (int i = 0; i < 20 && !cu_keeper_runs(); i++) usleep(100000);
    }
    notify_post(CU_JOIN_NOTE);
    return cu_keeper_runs();
}

int cu_button_join(pid_t session) {
    sleep(2);   // skips short runs such as "claude --version"
    if (session <= 1 || kill(session, 0)) return 0;
    saveEnv();
    return wakeKeeper() ? 0 : 1;
}

#pragma mark - tmux

// With `out`, waits for the end: *out is what it printed, errors too, and the result is 0 only if it exited with 0.
static int run(NSArray<NSString *> *args, int *in, NSString **out, pid_t *pid) {
    char *argv[16];
    int n = 0;
    for (NSString *a in args)
        if (n < 15) argv[n++] = (char *)a.UTF8String;
    argv[n] = NULL;
    int pi[2] = {-1, -1}, po[2] = {-1, -1};
    if (in && pipe(pi)) return -1;
    if (out && pipe(po)) {
        if (in) {
            close(pi[0]);
            close(pi[1]);
        }
        return -1;
    }
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    if (in)
        posix_spawn_file_actions_adddup2(&fa, pi[0], 0);
    else
        posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
    for (int fd = 1; fd <= 2; fd++)
        if (out)
            posix_spawn_file_actions_adddup2(&fa, po[1], fd);
        else
            posix_spawn_file_actions_addopen(&fa, fd, "/dev/null", O_WRONLY, 0);
    posix_spawnattr_t at;
    posix_spawnattr_init(&at);
    sigset_t all, none;
    sigfillset(&all);
    sigemptyset(&none);
    posix_spawnattr_setsigdefault(&at, &all);
    posix_spawnattr_setsigmask(&at, &none);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK);
    int rc = posix_spawn(pid, "/var/jb/usr/bin/tmux", &fa, &at, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&at);
    if (in) {
        close(pi[0]);
        *in = pi[1];
        fcntl(pi[1], F_SETFD, FD_CLOEXEC);
        fcntl(pi[1], F_SETFL, O_NONBLOCK);
    }
    if (out) {
        close(po[1]);
        NSMutableData *d = [NSMutableData data];
        char b[4096];
        ssize_t r;
        struct pollfd p = {po[0], POLLIN, 0};
        while (rc == 0 && poll(&p, 1, 2000) == 1 && (r = read(po[0], b, sizeof b)) > 0)
            [d appendBytes:b length:(NSUInteger)r];
        close(po[0]);
        *out = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] ?: @"";
        if (rc == 0) {
            int st = 0;
            pid_t ended = 0;
            for (int i = 0; i < 50 && !(ended = waitpid(*pid, &st, WNOHANG)); i++) usleep(10000);
            if (!ended) {
                kill(*pid, SIGTERM);
                waitpid(*pid, &st, 0);
            }
            rc = ended > 0 && WIFEXITED(st) ? WEXITSTATUS(st) : -1;
        }
    }
    return rc;
}

static NSArray *tmux(NSArray *args) {
    loadEnv();   // the newest session may be in another tmux
    // tmux exits without a UTF-8 locale, and launchd sets none. This is the only name for it that iOS accepts.
    setenv("LC_CTYPE", "UTF-8", 1);
    unsetenv("LC_ALL");
    const char *e = getenv("IPADCU_TMUX") ?: getenv("TMUX");
    NSString *t = e ? [@(e) componentsSeparatedByString:@","].firstObject : nil;
    NSString *sock = t.length ? t : @"/var/tmp/tmux-501/default";
    return [@[@"tmux", @"-S", sock] arrayByAddingObjectsFromArray:args];
}

// The active tmux pane of the client that was used last, nil if Claude Code is not in it.
static NSString *claudePane(NSString **session, BOOL *failed) {
    NSString *o = nil, *best = nil;
    pid_t pid;
    int rc = run(tmux(@[
                     @"list-clients", @"-F",
                     @"#{client_control_mode} #{client_activity} #{session_id} #{pane_id} #{pane_current_command}"
                 ]),
                 NULL, &o, &pid);
    *failed = rc != 0;
    if (rc) {
        cu_log(@"button: tmux list-clients failed (%d): %@", rc, [o componentsSeparatedByString:@"\n"].firstObject);
        return nil;
    }
    long long top = -1;
    for (NSString *l in [o componentsSeparatedByString:@"\n"]) {
        NSArray<NSString *> *f = [l componentsSeparatedByString:@" "];
        if (f.count < 5 || f[0].intValue || f[1].longLongValue <= top) continue;
        top = f[1].longLongValue;
        best = [f[4] hasPrefix:@"claude"] ? f[3] : nil;
        *session = f[2];
    }
    return best;
}

#pragma mark - button

typedef enum { IDLE, STARTING, LISTENING, STOPPING } state_t_;
static state_t_ g_state;
static CALayer *g_root;
static CAShapeLayer *g_disc, *g_mic, *g_ring;
static NSInteger g_o = 1;
static BOOL g_shown, g_everywhere, g_seen;   // seen: found in a capture since it was shown
static double g_changed;                     // when the button was shown or hidden
static pid_t g_controller;
static CGPoint g_center;   // UI points
static int g_keys = -1;    // stdin of the tmux connection that holds the key
static pid_t g_tmuxPid, g_rec;
static double g_recSince;
static NSString *g_pane;
static dispatch_source_t g_timer, g_recWatch;
static uint64_t g_gen;   // a delayed action is valid only for the state it was scheduled in

static CGColorRef rgb(double r, double g, double b, double a) {
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    CGColorRef c = CGColorCreate(cs, (CGFloat[]){r, g, b, a});
    CGColorSpaceRelease(cs);
    return (CGColorRef)CFAutorelease(c);
}

static void later(double s, void (^b)(void)) {
    uint64_t gen = g_gen;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(s * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (gen == g_gen) b();
    });
}

// Shows one line at the top of the screen for two seconds.
static void say(NSString *s) {
    cu_log(@"button: %@", s);
    cu_hud_send(@"note", s);
    static uint64_t n;
    uint64_t mine = ++n;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2500 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
        if (mine == n) cu_hud_off();
    });
}

static CGPathRef glyph(BOOL stop) {
    CGMutablePathRef p = CGPathCreateMutable();
    if (stop)
        CGPathAddRoundedRect(p, NULL, CGRectMake(18, 18, 16, 16), 3, 3);
    else {
        CGPathAddRoundedRect(p, NULL, CGRectMake(21.5, 12, 9, 17), 4.5, 4.5);
        CGMutablePathRef l = CGPathCreateMutable();
        CGPathAddArc(l, NULL, 26, 24.5, 9.5, 0, M_PI, false);
        CGPathMoveToPoint(l, NULL, 26, 34);
        CGPathAddLineToPoint(l, NULL, 26, 39);
        CGPathMoveToPoint(l, NULL, 21, 39);
        CGPathAddLineToPoint(l, NULL, 31, 39);
        CGPathRef s = CGPathCreateCopyByStrokingPath(l, NULL, 2.2, kCGLineCapRound, kCGLineJoinRound, 1);
        CGPathAddPath(p, NULL, s);
        CGPathRelease(s);
        CGPathRelease(l);
    }
    return (CGPathRef)CFAutorelease(p);
}

static void draw(void) {
    BOOL red = g_state == LISTENING;
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    g_disc.fillColor = red               ? rgb(0.87, 0.16, 0.16, 1)
                       : g_state == IDLE ? rgb(0.2, 0.2, 0.22, 1)
                                         : rgb(0.85, 0.47, 0.34, 1);
    g_mic.path = glyph(red);
    g_root.opacity = g_state == IDLE ? 0.75 : 1;
    g_ring.hidden = !red;
    if (red && ![g_ring animationForKey:@"pulse"]) {
        CABasicAnimation *a = [CABasicAnimation animationWithKeyPath:@"opacity"];
        a.fromValue = @0.9;
        a.toValue = @0.15;
        a.duration = 0.8;
        a.autoreverses = YES;
        a.repeatCount = HUGE_VALF;
        [g_ring addAnimation:a forKey:@"pulse"];
    } else if (!red)
        [g_ring removeAllAnimations];
    [CATransaction commit];
    [CATransaction flush];
}

static void setState(state_t_ s) {
    g_state = s;
    g_gen++;
    draw();
    g_changed = CFAbsoluteTimeGetCurrent();
}

// Keeps the button between NewTerm's tab bar and the prompt, with the on-screen keyboard counted as open.
static CGPoint allowed(CGPoint c) {
    CGSize u = cu_ui_size(g_o);
    double r = SIDE / 2, bottom = u.height - (g_o >= 3 ? CU_KEYS_LANDSCAPE : CU_KEYS_PORTRAIT) - CU_PROMPT;
    return CGPointMake(MIN(MAX(c.x, r + 2), u.width - r - 2), MIN(MAX(c.y, 56 + r), bottom - r));
}

static void place(void) {
    CGSize n = cu_native_size();
    CGPoint k = cu_ui_to_unit(g_center, g_o);
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    g_root.position = CGPointMake(k.x * n.width, k.y * n.height);
    g_root.transform = CATransform3DMakeRotation(g_o == 2 ? M_PI : g_o == 3 ? M_PI_2 : g_o == 4 ? -M_PI_2 : 0, 0, 0, 1);
    g_root.hidden = !g_shown;
    [CATransaction commit];
    [CATransaction flush];
}

static NSString *placeKey(void) { return g_o >= 3 ? @"landscape" : @"portrait"; }

static void restorePlace(void) {
    CGSize u = cu_ui_size(g_o);
    NSArray *p = cu_prefs()[placeKey()];
    BOOL ok = [p isKindOfClass:NSArray.class] && p.count == 2;
    g_center = allowed(ok ? CGPointMake([p[0] doubleValue] * u.width, [p[1] doubleValue] * u.height)
                          : CGPointMake(u.width, u.height));
}

#pragma mark - what the keeper hears

static NSString *g_why = @"starting";   // why it is hidden

static void tell(NSString *s) {
    printf("%s\n", s.UTF8String);
    fflush(stdout);
}

static void report(BOOL asked) {
    static NSString *last;
    NSString *s = !g_shown ? [@"hidden " stringByAppendingString:g_why] : g_seen ? @"visible" : @"drawing";
    if (!asked && [s isEqualToString:last]) return;
    last = s;
    tell(s);
}

static void letGo(void);

// Exits, so that the keeper starts a new button.
static void lost(NSString *why) {
    cu_log(@"button: %@", why);
    letGo();
    if (g_rec) kill(g_rec, SIGTERM);
    cu_hud_off();
    tell([@"lost " stringByAppendingString:why]);
    exit(BUTTON_LOST);
}

// Whether the button is on the screen: in a capture of its own square, the icon is much brighter than the disc.
// YES when the capture is inconclusive.
static BOOL drawn(void) {
    CGRect r = CGRectMake(round(g_center.x - SIDE / 2), round(g_center.y - SIDE / 2), SIDE, SIDE);
    size_t w, h;
    uint32_t *px = cu_capture(r, 1, &w, &h, NULL);
    if (!px) return YES;
    int (^light)(size_t, size_t) = ^(size_t x, size_t y) {
        int sum = 0;
        for (size_t j = y; j < y + 3; j++)
            for (size_t i = x; i < x + 3; i++) {
                uint32_t p = px[j * w + i];
                sum += (p & 255) + (p >> 8 & 255) + (p >> 16 & 255);
            }
        return sum / 27;
    };
    BOOL ok = w != (size_t)SIDE || h != (size_t)SIDE || light(24, 19) - MAX(light(9, 24), light(39, 24)) > 60;
    free(px);
    return ok;
}

#pragma mark - listening

static void letGo(void) {
    if (g_timer) {
        dispatch_source_cancel(g_timer);
        g_timer = nil;
    }
    if (g_keys >= 0) {
        close(g_keys);   // ends the tmux connection
        g_keys = -1;
    }
    if (g_tmuxPid > 0) {
        pid_t p = g_tmuxPid;
        g_tmuxPid = 0;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            usleep(500000);
            kill(p, SIGTERM);
            waitpid(p, NULL, 0);
        });
    }
}

static void stopListening(NSString *why) {
    if (g_state == IDLE || g_state == STOPPING) return;
    cu_log(@"button: stop (%@)", why);
    letGo();
    if (!g_rec) {
        setState(IDLE);
        return;
    }
    setState(STOPPING);
    // Claude Code normally ends the recorder within half a second.
    later(1.5, ^{
        if (g_rec) kill(g_rec, SIGTERM);
    });
}

static void sayTmuxFailed(void) {
    say(cu_tr(@"tmux did not answer. Is Claude Code running inside tmux?",
              @"tmux yanıt vermedi. Claude Code tmux içinde mi çalışıyor?"));
}

static void startListening(void) {
    loadEnv();
    NSString *mode = cu_voice_mode(NULL);
    if (![mode isEqualToString:@"hold"]) {   // in tap mode each key repeat would toggle the recording
        say(mode ? cu_tr(@"Voice is in tap mode. Type /voice hold in Claude Code",
                         @"Ses tap modunda. Claude Code'a /voice hold yaz")
                 : cu_tr(@"Voice is off. Type /voice hold in Claude Code",
                         @"Ses kapalı. Claude Code'a /voice hold yaz"));
        return;
    }
    setState(STARTING);
    BOOL failed;
    NSString *session = nil, *pane = claudePane(&session, &failed);
    if (!pane) {
        setState(IDLE);
        if (failed)
            sayTmuxFailed();
        else
            say(cu_tr(@"No Claude Code in front in NewTerm", @"NewTerm'de önde Claude Code yok"));
        return;
    }
    if (run(tmux(@[@"-C", @"attach-session", @"-t", session, @"-f", @"ignore-size,no-output"]), &g_keys, NULL,
            &g_tmuxPid)) {
        letGo();
        setState(IDLE);
        sayTmuxFailed();
        return;
    }
    g_pane = pane;
    cu_log(@"button: listen, pane %@", pane);
    g_timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, DISPATCH_TIMER_STRICT, dispatch_get_main_queue());
    dispatch_source_set_timer(g_timer, DISPATCH_TIME_NOW, REPEAT_MS * NSEC_PER_MSEC, 5 * NSEC_PER_MSEC);
    dispatch_source_set_event_handler(g_timer, ^{
        char b[64];
        int n = snprintf(b, sizeof b, "send-keys -t %s M-k\n", g_pane.UTF8String);
        if (write(g_keys, b, (size_t)n) < 0 && errno == EPIPE) {
            BOOL early = g_state == STARTING;
            stopListening(@"tmux ended");
            if (early) sayTmuxFailed();
        }
    });
    dispatch_resume(g_timer);
    later(4, ^{
        if (g_state != STARTING) return;
        stopListening(@"Claude Code did not start recording");
        say(cu_tr(@"Claude can't listen right now: a question is open, or /voice is off",
                  @"Claude şu an dinleyemiyor: açık bir soru var ya da /voice kapalı"));
    });
}

static void recorder(pid_t pid) {
    if (pid && kill(pid, 0)) pid = 0;
    if (pid == g_rec) return;
    if (g_recWatch) {
        dispatch_source_cancel(g_recWatch);
        g_recWatch = nil;
    }
    g_rec = pid;
    // The recorder ended at once: this session was started with another voice mode.
    if (!pid && g_keys >= 0 && CFAbsoluteTimeGetCurrent() - g_recSince < 1) {
        stopListening(@"recorder does not stay on");
        say(cu_tr(@"Type /voice hold in this Claude Code session", @"Bu Claude Code oturumunda /voice hold yaz"));
        return;
    }
    if (pid) {
        g_recSince = CFAbsoluteTimeGetCurrent();
        g_recWatch = dispatch_source_create(DISPATCH_SOURCE_TYPE_PROC, (uintptr_t)pid, DISPATCH_PROC_EXIT,
                                            dispatch_get_main_queue());
        dispatch_source_set_event_handler(g_recWatch, ^{
            if (g_rec == pid) recorder(0);
        });
        dispatch_resume(g_recWatch);
        if (g_state != STOPPING) setState(LISTENING);   // also when the key was pressed by hand
    } else if (g_keys >= 0) {
        // Ended while the key is held (time limit, connection lost). Claude Code may start a new recording.
        setState(STARTING);
        later(1.5, ^{ stopListening(@"recording ended"); });
    } else
        setState(IDLE);
}

static void tapped(void) {
    if (g_state == IDLE)
        startListening();
    else if (g_state == LISTENING && g_keys < 0 && g_rec) {
        cu_log(@"button: stop (started by key)");
        setState(STOPPING);
        kill(g_rec, SIGTERM);
    } else
        stopListening(@"tap");
}

#pragma mark - touch

static void onEvent(void *target, void *refcon, void *service, IOHIDEventRef e) {
    static CGPoint from, grab;
    static BOOL down, drag;
    if (IOHIDEventGetType(e) != kIOHIDEventTypeDigitizer) return;
    NSArray *kids = (__bridge NSArray *)IOHIDEventGetChildren(e);
    if (!kids.count) return;   // iOS adds events without a finger, also in the middle of a drag
    IOHIDEventRef f = (__bridge IOHIDEventRef)kids[0];
    BOOL touching = IOHIDEventGetIntegerValue(f, 0xB0009) != 0;
    double x = IOHIDEventGetFloatValue(f, 0xB0000), y = IOHIDEventGetFloatValue(f, 0xB0001);
    if (!touching && x == 0 && y == 0) return;
    if (getenv("IPADCU_DEBUG")) cu_log(@"button: event touch %d at %.0f %.0f", touching, x, y);
    CGPoint p = cu_native_to_ui(CGRectMake(x, y, 0, 0), g_o).origin;   // panel points
    if (touching && !down) {
        down = YES;
        drag = NO;
        from = p;
        grab = CGPointMake(p.x - g_center.x, p.y - g_center.y);
        return;
    }
    if (!down) return;
    if (touching) {
        if (!drag && hypot(p.x - from.x, p.y - from.y) < 10) return;
        drag = YES;
        g_center = allowed(CGPointMake(p.x - grab.x, p.y - grab.y));
        place();
        return;
    }
    down = NO;
    if (!drag) {
        tapped();
        return;
    }
    CGSize u = cu_ui_size(g_o);
    cu_set_pref(placeKey(), @[@(g_center.x / u.width), @(g_center.y / u.height)]);
}

#pragma mark - process

static FBSDisplayLayoutMonitor *g_mon;
static void checkSoon(double after);

static void layoutChanged(FBSDisplayLayout *l) {
    BOOL term = NO, cover = NO;
    NSMutableArray *ids = [NSMutableArray array];
    for (FBSDisplayLayoutElement *x in l.elements) {
        [ids addObject:x.identifier ?: @"?"];
        if ([x.bundleIdentifier isEqualToString:CU_TERMINAL_BID]) term = YES;
        if ([x.identifier hasPrefix:@"com.apple.springboard."] || [x.identifier hasPrefix:@"com.apple.control"])
            cover = cover || ![x.identifier hasSuffix:@"home-screen"];
    }
    // Hidden while Claude operates another app, so that it is not in the way and cannot be tapped by it.
    BOOL controlled = cu_is(g_controller, "ipadcu") && !getenv("IPADCU_DEBUG");
    g_why = !cu_screen_on()                       ? @"the screen is off"
            : cu_locked()                         ? @"the iPad is locked"
            : g_everywhere && controlled && !term ? @"Claude is using the screen"
            : !term && !g_everywhere              ? @"NewTerm is not in front"
            : cover                               ? @"something of iOS covers the screen"
                                                  : nil;
    BOOL show = !g_why;
    NSInteger o = l.interfaceOrientation >= 1 && l.interfaceOrientation <= 4 ? l.interfaceOrientation : 1;
    if (getenv("IPADCU_DEBUG"))
        cu_log(@"button: layout %@ orientation %ld show %d", [ids componentsJoinedByString:@","], (long)o, show);
    BOOL turned = o != g_o;
    if (turned || (show && !g_shown)) {
        g_o = o;
        restorePlace();
    }
    if (turned || show != g_shown || g_changed == 0) {
        g_changed = CFAbsoluteTimeGetCurrent();
        g_seen = NO;
        checkSoon(0.7);
    }
    g_shown = show;
    place();
    report(NO);
    if (!show) stopListening(@"button hidden");   // never a hot microphone without the button to stop it
}

static void lookAgain(void) {
    if (g_mon.currentLayout) layoutChanged(g_mon.currentLayout);
}

// Compares the expected state with what iOS shows, after every change and when the keeper asks. Three mismatches in a
// row mean the button is lost.
static void check(void) {
    static int wrong;
    NSString *why = nil;
    if (g_state != IDLE || cu_locked() || !cu_screen_on()) {
        wrong = 0;
        return;
    }
    lookAgain();
    if (!g_mon.currentLayout)
        why = @"iOS does not report what is on the screen";
    else {
        BOOL front = [cu_front_bid() isEqualToString:CU_TERMINAL_BID];   // a second source, independent of the layout
        BOOL listed = [[g_mon.currentLayout.elements valueForKey:@"bundleIdentifier"] containsObject:CU_TERMINAL_BID];
        if (front && !listed)
            why = @"NewTerm is in front, but iOS reports another app";
        else if (g_shown && !drawn())
            why = @"it should be on the screen and is not";
    }
    if (!why) {
        wrong = 0;
        g_seen = g_shown;
        report(NO);
        return;
    }
    if (++wrong >= 3) lost(why);
    checkSoon(0.7);
}

// A later call replaces an earlier one.
static void checkSoon(double after) {
    static uint64_t n;
    uint64_t mine = ++n;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(after * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (mine == n) check();
    });
}

// Reads commands from the keeper until stdin closes.
static void keeperSpeaks(void) {
    char b[64];
    ssize_t n;
    while ((n = read(0, b, sizeof b)) > 0 || (n < 0 && errno == EINTR))
        if (n > 0)
            dispatch_async(dispatch_get_main_queue(), ^{
                report(YES);
                checkSoon(0.1);
            });
    dispatch_async(dispatch_get_main_queue(), ^{
        letGo();
        if (g_rec) kill(g_rec, SIGTERM);
        cu_hud_off();
        exit(0);
    });
    sleep(1);
    _exit(0);   // works even if the main thread hangs
}

int cu_button_main(void) {
    signal(SIGINT, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    int lock = open(CU_BUTTON_LOCK, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if ([cu_prefs()[@"button"] isEqual:@NO]) return BUTTON_OFF;
    if (lock < 0 || flock(lock, LOCK_EX | LOCK_NB)) return BUTTON_SECOND;
    loadEnv();
    ftruncate(lock, 0);
    dprintf(lock, "%d\n", getpid());
    g_everywhere = [cu_prefs()[@"everywhere"] isEqual:@YES];

    CAContext *ctx = [NSClassFromString(@"CAContext") remoteContextWithOptions:@{@"displayable": @YES}];
    SBSAccessibilityWindowHostingController *host = [[NSClassFromString(@"SBSAccessibilityWindowHostingController")
        alloc] init];
    if (!ctx.contextId || !host) return 1;
    CGRect box = CGRectMake(0, 0, SIDE, SIDE);
    g_root = [CALayer layer];
    g_root.bounds = box;
    g_root.hidden = YES;
    g_ring = [CAShapeLayer layer];
    g_ring.path = (CGPathRef)CFAutorelease(CGPathCreateWithEllipseInRect(CGRectInset(box, 1.5, 1.5), NULL));
    g_ring.fillColor = NULL;
    g_ring.strokeColor = rgb(1, 1, 1, 1);
    g_ring.lineWidth = 3;
    g_disc = [CAShapeLayer layer];
    g_disc.path = (CGPathRef)CFAutorelease(CGPathCreateWithEllipseInRect(box, NULL));
    g_mic = [CAShapeLayer layer];
    g_mic.fillColor = rgb(1, 1, 1, 1);
    for (CAShapeLayer *l in @[g_disc, g_ring, g_mic]) {
        l.frame = box;
        l.contentsScale = 2;
        [g_root addSublayer:l];
    }
    ctx.layer = g_root;
    draw();
    BKSHIDEventRegisterEventCallback(onEvent);
    [host registerWindowWithContextID:ctx.contextId atLevel:10000005.0];   // below the control sign

    FBSDisplayLayoutMonitorConfiguration *c = [NSClassFromString(@"FBSDisplayLayoutMonitorConfiguration")
        configurationForDefaultMainDisplayMonitor];
    c.transitionHandler = ^(id m, FBSDisplayLayout *l, id ctx2) {
        dispatch_async(dispatch_get_main_queue(), ^{ layoutChanged(l); });
    };
    g_mon = [NSClassFromString(@"FBSDisplayLayoutMonitor") monitorWithConfiguration:c];
    if (!g_mon) return 1;
    lookAgain();

    int tok;
    notify_register_dispatch(CU_REC_NOTE, &tok, dispatch_get_main_queue(), ^(int t) {
        uint64_t p = 0;
        notify_get_state(t, &p);
        recorder((pid_t)p);
    });
    notify_register_dispatch(CU_PAUSE_NOTE, &tok, dispatch_get_main_queue(), ^(int t) {
        if (g_state != LISTENING || g_keys < 0) return;
        BOOL send = NO;
        if (cu_voice_mode(&send) && send) stopListening(@"quiet after speech");
    });
    notify_register_dispatch(CU_PREFS_NOTE, &tok, dispatch_get_main_queue(), ^(int t) {
        NSDictionary *p = cu_prefs();
        if ([p[@"button"] isEqual:@NO]) {
            letGo();
            if (g_rec) kill(g_rec, SIGTERM);
            exit(BUTTON_OFF);
        }
        g_everywhere = [p[@"everywhere"] isEqual:@YES];
        lookAgain();
    });
    // The last layout change can arrive before "unlocked" or "screen on", so both are watched too.
    for (NSString *n in @[@"com.apple.springboard.lockstate", @"com.apple.springboard.hasBlankedScreen"])
        notify_register_dispatch(n.UTF8String, &tok, dispatch_get_main_queue(), ^(int t) {
            lookAgain();
            checkSoon(1);
        });
    notify_register_dispatch(CU_CONTROL_NOTE, &tok, dispatch_get_main_queue(), ^(int t) {
        uint64_t p = 0;
        notify_get_state(t, &p);
        g_controller = (pid_t)p;
        lookAgain();
    });
    uint64_t controller = 0;   // screen control may already be active
    if (!notify_get_state(tok, &controller)) g_controller = (pid_t)controller;
    lookAgain();
    if (!g_mon.currentLayout) checkSoon(1);
    report(YES);   // tells the keeper that the button is ready
    [NSThread detachNewThreadWithBlock:^{ keeperSpeaks(); }];
    CFRunLoopRun();
    return 0;
}

// The pid of the button that holds the lock, or 0.
static pid_t running(void) {
    char b[16] = "";
    int fd = open(CU_BUTTON_LOCK, O_RDWR | O_CLOEXEC);
    pid_t pid = fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) && pread(fd, b, sizeof b - 1, 0) > 0 ? atoi(b) : 0;
    if (fd >= 0) close(fd);
    return pid;
}

// Ends the old button, which may hang. The keeper then starts a new one.
int cu_button_restart(void) {
    if ([cu_prefs()[@"button"] isEqual:@NO]) {
        puts("The button is off. Turn it on: ipadcu button on");
        return 1;
    }
    pid_t old = running(), new = 0;
    if (cu_is(old, "ipadcu")) {
        kill(old, SIGTERM);
        for (int i = 0; i < 20 && cu_is(old, "ipadcu"); i++) {
            usleep(100000);
            if (i == 10) kill(old, SIGKILL);
        }
    }
    if (!wakeKeeper()) {
        puts("The keeper of the button does not start. As root: launchctl kickstart -k system/dev.kemik.ipadcc.keeper");
        return 1;
    }
    for (int i = 0; i < 60 && (!(new = running()) || new == old); i++) usleep(100000);
    if (new && new != old) sleep(2);   // time for its first check
    return cu_button_status();
}

// Prints one line. Returns 1 if something is wrong.
int cu_button_status(void) {
    NSString *s = [[NSString stringWithContentsOfFile:@CU_BUTTON_STATE encoding:NSUTF8StringEncoding error:NULL]
        stringByTrimmingCharactersInSet:NSCharacterSet.newlineCharacterSet];
    NSRange sp = [s rangeOfString:@" "];
    NSString *what = sp.length ? [s substringToIndex:sp.location] : s,
             *why = sp.length ? [s substringFromIndex:NSMaxRange(sp)] : @"", *say;
    BOOL bad = NO;
    if ([cu_prefs()[@"button"] isEqual:@NO])
        say = @"off (turn it on: ipadcu button on)";
    else if (!cu_keeper_runs()) {
        bad = YES;
        say = @"NOT there: its keeper does not run. Start a new Claude Code session, or as root: launchctl kickstart "
              @"-k system/dev.kemik.ipadcc.keeper";
    } else if ([what isEqualToString:@"visible"])
        say = @"visible";
    else if ([what isEqualToString:@"hidden"])
        say = [@"not visible, because " stringByAppendingString:why];
    else if ([what isEqualToString:@"none"])
        say = @"not visible, because no Claude Code session runs in a terminal";
    else if ([what isEqualToString:@"waiting"])
        say = [@"not visible yet, because " stringByAppendingString:why];
    else if ([what isEqualToString:@"failing"] || [what isEqualToString:@"lost"]) {
        bad = YES;
        say = @"NOT visible although it should be. It is made anew by itself; the reason is in " CU_SERVER_LOG;
    } else
        say = @"not visible yet, it is just starting";
    puts([@"button: " stringByAppendingString:say].UTF8String);
    return bad;
}
