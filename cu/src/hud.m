// Overlay without UIKit: a remote CAContext that SpringBoard hosts above everything (the layer AssistiveTouch uses).
// The process ends when stdin closes, so a crashed or killed owner leaves neither the sign nor the accessibility flag
// behind.
#import "hud.h"
#import "cu.h"
#include "proc.h"
#import <QuartzCore/QuartzCore.h>
#import <CoreText/CoreText.h>
#include <mach-o/dyld.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

extern void _AXSSetAutomationEnabled(int);
extern char **environ;

@interface CAContext : NSObject
+ (CAContext *)remoteContextWithOptions:(NSDictionary *)o;
@property (strong) CALayer *layer;
@property (readonly) uint32_t contextId;
@end
@interface SBSAccessibilityWindowHostingController : NSObject
- (void)registerWindowWithContextID:(unsigned)cid atLevel:(double)level;
- (void)unregisterWindowWithContextID:(unsigned)cid;
@end

NSString *cu_tr(NSString *en, NSString *tr) {
    static BOOL turkish;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ turkish = [NSLocale.preferredLanguages.firstObject hasPrefix:@"tr"]; });
    return turkish ? tr : en;
}

#pragma mark - owner side

static int g_pipe = -1;
static pid_t g_pid;

// ipadcu is in usr/bin, rec in usr/libexec/claude-code/bin. The path has /var/jb resolved, and that target changes with
// the next jailbreak, so it must not be written to a settings file.
NSString *cu_self(void) {
    char self[1024];
    uint32_t n = sizeof self;
    if (_NSGetExecutablePath(self, &n)) return nil;
    NSString *dir = [@(self) stringByDeletingLastPathComponent];
    for (NSString *p in @[@"ipadcu", @"../../../bin/ipadcu"]) {
        NSString *path = [dir stringByAppendingPathComponent:p];
        if (!access(path.fileSystemRepresentation, X_OK)) return path;
    }
    return nil;
}

pid_t cu_spawn_self(const char *verb, int *stdinPipe, BOOL *isReady) {
    if (isReady) *isReady = NO;
    NSString *self = cu_self();
    if (!self) return 0;
    const char *path = self.fileSystemRepresentation;
    int in[2], out[2];
    if (pipe(in)) return 0;
    if (pipe(out)) {
        close(in[0]);
        close(in[1]);
        return 0;
    }
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, in[0], 0);
    posix_spawn_file_actions_adddup2(&fa, out[1], 1);
    posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
    posix_spawnattr_t at;
    posix_spawnattr_init(&at);
    // A session of its own, so that Ctrl+C in the terminal does not end it before its owner. Signal settings are reset
    // because ignored and blocked signals would be inherited, and SIGTERM has to work.
    sigset_t all, none;
    sigfillset(&all);
    sigemptyset(&none);
    posix_spawnattr_setsigdefault(&at, &all);
    posix_spawnattr_setsigmask(&at, &none);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF |
                                      POSIX_SPAWN_SETSIGMASK);
    char *argv[] = {(char *)path, (char *)verb, NULL};
    pid_t pid = 0;
    int rc = posix_spawn(&pid, path, &fa, &at, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&at);
    close(in[0]);
    close(out[1]);
    char c = 0;
    struct pollfd p = {out[0], POLLIN, 0};
    BOOL ready = rc == 0 && poll(&p, 1, 4000) == 1 && read(out[0], &c, 1) == 1 && c == 'R';
    close(out[0]);
    if (isReady) *isReady = ready;
    if (stdinPipe && ready) {
        fcntl(in[1], F_SETFD, FD_CLOEXEC);
        *stdinPipe = in[1];
    } else
        close(in[1]);
    return rc ? 0 : pid;
}

static BOOL hudStart(void) {
    BOOL ready;
    g_pid = cu_spawn_self("hud", &g_pipe, &ready);
    if (!ready && g_pid) {
        kill(g_pid, SIGTERM);
        waitpid(g_pid, NULL, 0);
    }
    return ready;
}

BOOL cu_hud_send(NSString *verb, NSString *text) {
    signal(SIGPIPE, SIG_IGN);
    NSString *flat = [[text ?: @"" componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]
        componentsJoinedByString:@" "];
    NSData *d = [[NSString stringWithFormat:@"%@ %@\n", verb, flat] dataUsingEncoding:NSUTF8StringEncoding];
    for (int attempt = 0; attempt < 2; attempt++) {
        if (g_pipe < 0 && !hudStart()) return NO;
        if (write(g_pipe, d.bytes, d.length) == (ssize_t)d.length) return YES;
        cu_hud_off();   // it died, start it once more
    }
    return NO;
}

void cu_hud_off(void) {
    if (g_pipe < 0) return;
    close(g_pipe);
    g_pipe = -1;
    waitpid(g_pid, NULL, 0);
}

#pragma mark - overlay process

static CALayer *g_root, *g_ui, *g_frame, *g_pill, *g_dot;
static CATextLayer *g_text;
static NSString *g_line = @"";
static NSInteger g_orient;
static BOOL g_restoreAX, g_server;
static int g_row = 1;
static double g_heard;

static CGColorRef rgb(double r, double g, double b, double a) {
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    CGColorRef c = CGColorCreate(cs, (CGFloat[]){r, g, b, a});
    CGColorSpaceRelease(cs);
    return (CGColorRef)CFAutorelease(c);
}

static void layout(void) {
    NSInteger o = g_orient = cu_orientation();
    CGSize n = cu_native_size(), u = cu_ui_size(o);
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    g_ui.bounds = CGRectMake(0, 0, u.width, u.height);
    g_ui.position = CGPointMake(n.width / 2, n.height / 2);
    double a = o == 2 ? M_PI : o == 3 ? M_PI_2 : o == 4 ? -M_PI_2 : 0;
    g_ui.transform = CATransform3DMakeRotation(a, 0, 0, 1);
    g_frame.frame = g_ui.bounds;
    CTFontRef f = CTFontCreateUIFontForLanguage(kCTFontUIFontEmphasizedSystem, 13, NULL);
    NSAttributedString *s = [[NSAttributedString alloc]
        initWithString:g_line
            attributes:@{
                (id)kCTFontAttributeName: (__bridge id)f,
                (id)kCTForegroundColorAttributeName: (__bridge id)(g_server ? rgb(0.1, 0.07, 0, 1) : rgb(1, 1, 1, 1))
            }];
    CFRelease(f);
    CTLineRef l = CTLineCreateWithAttributedString((__bridge CFAttributedStringRef)s);
    double w = MIN(ceil(CTLineGetTypographicBounds(l, NULL, NULL, NULL)) + 2, u.width - 120);
    CFRelease(l);
    double left = g_server ? 12 : 24;
    g_pill.frame = CGRectMake(round((u.width - w - left - 12) / 2), g_row == 2 ? 30 : 3, w + left + 12, 24);
    g_dot.frame = CGRectMake(10, 8, 8, 8);
    g_text.frame = CGRectMake(left, 4, w, 18);
    g_text.string = s;
    [CATransaction commit];
    [CATransaction flush];
}

static void command(NSString *line) {
    NSRange sp = [line rangeOfString:@" "];
    NSString *verb = sp.length ? [line substringToIndex:sp.location] : line,
             *text = sp.length ? [line substringFromIndex:NSMaxRange(sp)] : @"";
    g_heard = CACurrentMediaTime();
    if (g_server) {
        if ([verb isEqualToString:@"row"])
            g_row = text.intValue;   // 2 = below the sign of Claude or of the microphone
        else if ([verb isEqualToString:@"server"]) {
            g_line = text;
            g_pill.hidden = NO;
            layout();
        }
        return;
    }
    if ([verb isEqualToString:@"ax0"]) {
        g_restoreAX = YES;
        return;
    }
    CGColorRef c = [verb isEqualToString:@"mic"]                                         ? rgb(0.85, 0.15, 0.15, 1)
                   : [verb isEqualToString:@"stopped"] || [verb isEqualToString:@"note"] ? rgb(0.35, 0.35, 0.38, 1)
                                                                                         : rgb(0.85, 0.47, 0.34, 1);
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    g_frame.borderColor = c;
    g_frame.hidden = [verb isEqualToString:@"mic"] || [verb isEqualToString:@"note"];
    g_pill.backgroundColor = c;
    [CATransaction commit];
    g_line = text;
    layout();
}

// SpringBoard hosts the overlay. After it restarts, only a new process can show one.
static BOOL hostGone(void) {
    static pid_t host;
    if (!host && cu_find("SpringBoard", NULL, &host, 1) != 1) return YES;
    return !cu_is(host, "SpringBoard");
}

int cu_hud_main(BOOL server) {
    g_server = server;
    pid_t board = 0;
    if (server && (cu_find("SpringBoard", NULL, &board, 1) != 1 || cu_age(board) < 5 || hostGone()))
        return 1;   // SpringBoard is not ready, the keeper tries again
    signal(SIGINT, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    CAContext *ctx = [NSClassFromString(@"CAContext") remoteContextWithOptions:@{
        @"displayable": @YES,
        @"ignoresHitTest": @YES
    }];
    if (!ctx.contextId) return 1;
    CGSize n = cu_native_size();
    double k = [[NSProcessInfo.processInfo.environment objectForKey:@"IPADCU_HUD_SCALE"] doubleValue] ?: 1;
    g_root = [CALayer layer];
    g_root.anchorPoint = CGPointZero;
    g_root.bounds = CGRectMake(0, 0, n.width, n.height);
    g_root.transform = CATransform3DMakeScale(k, k, 1);
    g_ui = [CALayer layer];
    g_frame = [CALayer layer];
    g_frame.borderWidth = 3;
    g_pill = [CALayer layer];
    g_pill.cornerRadius = 12;
    if (server) {   // black on gold, square and still, so that it differs in more than colour
        g_frame.borderColor = g_pill.backgroundColor = rgb(1, 0.773, 0.239, 1);
        g_pill.cornerRadius = 4;
        g_pill.hidden = YES;   // until there is a text
    }
    g_dot = [CALayer layer];
    g_dot.cornerRadius = 4;
    g_dot.backgroundColor = rgb(1, 1, 1, 1);
    CABasicAnimation *blink = [CABasicAnimation animationWithKeyPath:@"opacity"];
    blink.fromValue = @1;
    blink.toValue = @0.25;
    blink.duration = 0.8;
    blink.autoreverses = YES;
    blink.repeatCount = HUGE_VALF;
    if (server)
        g_dot.hidden = YES;
    else
        [g_dot addAnimation:blink forKey:@"blink"];
    g_text = [CATextLayer layer];
    g_text.contentsScale = 2;
    g_text.truncationMode = kCATruncationEnd;
    [g_pill addSublayer:g_dot];
    [g_pill addSublayer:g_text];
    [g_ui addSublayer:g_frame];
    [g_ui addSublayer:g_pill];
    [g_root addSublayer:g_ui];
    ctx.layer = g_root;
    layout();
    SBSAccessibilityWindowHostingController *host = [[NSClassFromString(@"SBSAccessibilityWindowHostingController")
        alloc] init];
    if (!host) return 1;
    // One level below the orange frame and of the same size, so that the orange one covers it while both are on.
    [host registerWindowWithContextID:ctx.contextId atLevel:server ? 10000009.0 : 10000010.0];
    g_heard = CACurrentMediaTime();

    dispatch_source_t rot = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    dispatch_source_set_timer(rot, DISPATCH_TIME_NOW, 500 * NSEC_PER_MSEC, 100 * NSEC_PER_MSEC);
    dispatch_source_set_event_handler(rot, ^{
        if (cu_orientation() != g_orient) layout();
        if (server && (CACurrentMediaTime() - g_heard > 4 || hostGone()))
            exit(1);   // the keeper hangs or SpringBoard restarted
    });
    dispatch_resume(rot);

    [NSThread detachNewThreadWithBlock:^{
        char *line = NULL;
        size_t cap = 0;
        ssize_t len;
        while ((len = getline(&line, &cap, stdin)) > 0) {
            NSString *s = [[NSString alloc] initWithBytes:line
                                                   length:(NSUInteger)(line[len - 1] == '\n' ? len - 1 : len)
                                                 encoding:NSUTF8StringEncoding];
            if (s) dispatch_async(dispatch_get_main_queue(), ^{ command(s); });
        }
        dispatch_async(dispatch_get_main_queue(), ^{   // the owner closed the pipe
            if (g_restoreAX) _AXSSetAutomationEnabled(0);
            [host unregisterWindowWithContextID:ctx.contextId];
            ctx.layer = nil;
            [CATransaction flush];
            exit(0);
        });
    }];
    fputc('R', stdout);
    fflush(stdout);
    CFRunLoopRun();
    return 0;
}
