// ipadcu: command line of screen control, voice button and gold border. "ipadcu mcp" is the MCP server that Claude Code
// starts. The verbs below "setup" are for tests on the device.
#import "cu.h"
#import "hud.h"
#include <dlfcn.h>
#include <grp.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

@interface AXSpringBoardServer : NSObject
+ (instancetype)server;
- (BOOL)isOrientationLocked;
- (void)setOrientationLocked:(BOOL)on;
- (void)setOrientation:(NSInteger)o;
@end

static void put(NSString *s) {
    fputs(s.UTF8String, stdout);
    fputc('\n', stdout);
}

void cu_log(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    struct stat sb;
    if (stat(CU_LOG_FILE, &sb) == 0 && sb.st_size > 512 * 1024) rename(CU_LOG_FILE, CU_LOG_FILE ".1");
    FILE *f = fopen(CU_LOG_FILE, "a");
    if (!f) return;
    char t[32];
    struct timeval tv;
    gettimeofday(&tv, NULL);
    strftime(t, sizeof t, "%F %T", localtime(&tv.tv_sec));
    fprintf(f, "%s.%03d [%d] %s\n", t, (int)(tv.tv_usec / 1000), getpid(), s.UTF8String);
    fclose(f);
}

#define PREFS CU_STATE_DIR "/button.plist"
NSDictionary *cu_prefs(void) { return [NSDictionary dictionaryWithContentsOfFile:@PREFS] ?: @{}; }
void cu_set_pref(NSString *key, id value) {
    NSMutableDictionary *d = [cu_prefs() mutableCopy];
    d[key] = value;
    [d writeToFile:@PREFS atomically:YES];
}

int main(int argc, char **argv) {
    @autoreleasepool {
        umask(077);
        // Started as root (dpkg, sudo): continue as mobile, whose settings these are.
        if (!geteuid() &&
            (setgroups(0, NULL) || setgid(501) || setuid(501) || setenv("HOME", "/var/jb/var/mobile", 1))) {
            perror("ipadcu: mobile");
            return 1;
        }
        mkdir(CU_STATE_DIR, 0700);
        NSMutableArray<NSString *> *a = [NSMutableArray array];
        for (int i = 1; i < argc; i++) [a addObject:@(argv[i])];
        NSString *v = a.count ? a[0] : @"help", *err = nil;
        if ([v isEqualToString:@"mcp"]) return cu_mcp_main();
        if ([v isEqualToString:@"hud"]) return cu_hud_main(NO);
        if ([v isEqualToString:@"serversign"]) return cu_hud_main(YES);
        if ([v isEqualToString:@"gold"]) return cu_gold_main(a);
        if ([v isEqualToString:@"button"] && a.count == 1) return cu_button_main();
        if ([v isEqualToString:@"button"] && a.count > 1 && [a[1] isEqualToString:@"restart"])
            return cu_button_restart();
        if ([v isEqualToString:@"button"] && [a[1] isEqualToString:@"status"]) return cu_button_status();
        if ([v isEqualToString:@"join"] && a.count > 1) return cu_button_join(a[1].intValue);
        if ([@[@"on", @"off", @"status", @"button", @"autosend", @"everywhere", @"setup", @"unsetup"] containsObject:v])
            return cu_setup_main(a);
        if ([@[@"shot", @"tree", @"rotate"] containsObject:v] && !cu_control_on()) {
            put(kOffMsg);
            return 1;
        }
        if ([v isEqualToString:@"sign"]) {   // show the overlay for a moment
            if (!cu_hud_send(@"control", a.count > 2 ? a[2] : @"Test")) {
                put(@"overlay did not start");
                return 1;
            }
            sleep(a.count > 1 ? (unsigned)a[1].intValue : 3);
            cu_hud_off();
            return 0;
        }
        if ([v isEqualToString:@"device"]) {
            NSInteger o = cu_orientation();
            CGSize s = cu_ui_size(o);
            put([NSString
                stringWithFormat:@"version=%s locked=%d screen=%d front=%@ orientation=%ld size=%.0fx%.0f stopped=%d",
                                 CU_VERSION, cu_locked(), cu_screen_on(), cu_front_bid(), (long)o, s.width, s.height,
                                 cu_stopped()]);
            return 0;
        }
        if ([v isEqualToString:@"shot"] && a.count > 1) {
            CGSize px;
            double t = CFAbsoluteTimeGetCurrent();
            NSData *d = cu_capture_jpeg(
                a.count > 5 ? CGRectMake(a[2].doubleValue, a[3].doubleValue, a[4].doubleValue, a[5].doubleValue)
                            : CGRectNull,
                1, 0.6, &px, &err);
            if (!d) {
                put(err);
                return 1;
            }
            [d writeToFile:a[1] atomically:YES];
            put([NSString stringWithFormat:@"%.0fx%.0f %lu bytes %.0f ms", px.width, px.height, (unsigned long)d.length,
                                           (CFAbsoluteTimeGetCurrent() - t) * 1000]);
            return 0;
        }
        if ([v isEqualToString:@"tree"]) {
            BOOL kb, enable = [a containsObject:@"--enable"];
            if (enable) {
                cu_ax_enable(YES);
                usleep(1500000);
            }
            double t = CFAbsoluteTimeGetCurrent();
            NSArray *els = cu_ax_elements([a containsObject:@"--keys"], &kb, &err);
            double ms = (CFAbsoluteTimeGetCurrent() - t) * 1000;
            for (CUElement *e in els)
                put([NSString stringWithFormat:@"%d %@ \"%@\" value=%@ id=%@ (%.0f,%.0f %.0fx%.0f) %@", e.index, e.role,
                                               e.label, e.value, e.ident, e.frame.origin.x, e.frame.origin.y,
                                               e.frame.size.width, e.frame.size.height, e.app]);
            put([NSString
                stringWithFormat:@"%lu elements, keyboard=%d, %.0f ms, err=%@", (unsigned long)els.count, kb, ms, err]);
            if (enable) cu_ax_enable(NO);
            return 0;
        }
        if ([v isEqualToString:@"awake"]) {   // tests: no auto-lock for some seconds
            for (double end = CFAbsoluteTimeGetCurrent() + (a.count > 1 ? a[1].doubleValue : 60);
                 CFAbsoluteTimeGetCurrent() < end; sleep(10))
                cu_stay_awake();
            return 0;
        }
        // tests: rotate 1-4 turns the interface, rotate lock|unlock sets the rotation lock
        if ([v isEqualToString:@"rotate"]) {
            dlopen("/System/Library/PrivateFrameworks/AccessibilityUtilities.framework/AccessibilityUtilities",
                   RTLD_LAZY);
            AXSpringBoardServer *sb = [NSClassFromString(@"AXSpringBoardServer") server];
            NSString *w = a.count > 1 ? a[1] : @"";
            if ([w isEqualToString:@"lock"] || [w isEqualToString:@"unlock"])
                [sb setOrientationLocked:[w isEqualToString:@"lock"]];
            else if (w.intValue >= 1 && w.intValue <= 4)
                [sb setOrientation:w.intValue];
            sleep(2);
            put([NSString stringWithFormat:@"interface orientation %ld, rotation lock %d", (long)cu_orientation(),
                                           [sb isOrientationLocked]]);
            return 0;
        }
        if ([v isEqualToString:@"layout"]) {
            NSArray *b = cu_visible_bids();
            put([NSString stringWithFormat:@"visible=%@ terminal=%d",
                                           b ? [b componentsJoinedByString:@","] : @"unknown", cu_terminal_visible()]);
            return 0;
        }
        if ([v isEqualToString:@"apps"]) {
            for (NSDictionary *d in cu_apps()) put([NSString stringWithFormat:@"%@\t%@", d[@"bid"], d[@"name"]]);
            return 0;
        }
        if ([v isEqualToString:@"services"]) {
            put(cu_hid_services());
            return 0;
        }
        if ([v isEqualToString:@"watch"]) {
            BOOL ok = cu_killswitch_start(
                ^{
                    put(@"STOP");
                    fflush(stdout);
                },
                ^{
                    put(@"ALLOW");
                    fflush(stdout);
                });
            put([NSString stringWithFormat:@"kill switch %@", ok ? @"armed" : @"FAILED"]);
            fflush(stdout);
            sleep(a.count > 1 ? (unsigned)a[1].intValue : 5);
            return ok ? 0 : 1;
        }
        put(@"ipadcu on | off                 screen control: Claude can see the screen, tap and type in every app\n"
            @"ipadcu status                   what is on, and why the button is there or not\n"
            @"ipadcu button on | off | restart   the round microphone button\n"
            @"ipadcu autosend on | off        send the message when you stop talking\n"
            @"ipadcu everywhere on | off      show the button over other apps too\n"
            @"ipadcu gold server ADDRESS... [NAME] | none   gold border while that computer has an SSH session here\n"
            @"ipadcu gold show [--for SECONDS] TEXT | off | state\n"
            @"for tests: mcp | device | sign [S] [TEXT] | shot FILE [X Y W H] | tree [--enable] [--keys] | apps | "
            @"services | watch [S]");
        return 64;
    }
}
