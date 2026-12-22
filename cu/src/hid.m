// Touch, keys and hardware buttons through the HID event system, plus the kill switch that watches the volume buttons.
#import "cu.h"
#include "iohid.h"
#include <mach/mach_time.h>
#include <sys/stat.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>

enum { MON_TYPE = 1 };   // kIOHIDEventSystemClientTypeMonitor

atomic_bool g_cu_cancel;
static atomic_bool g_stopped;

BOOL cu_stopped(void) { return atomic_load(&g_stopped) || access(CU_STOP_FILE, F_OK) == 0; }

cu_result cu_input_gate(void) {
    if (cu_stopped()) return CU_STOPPED;
    if (atomic_load(&g_cu_cancel)) return CU_CANCELLED;
    if (cu_locked() || !cu_screen_on()) return CU_LOCKED;
    // Claude Code runs in NewTerm. Input there could answer its own permission prompts.
    // Next to another app in Split View or Slide Over counts too.
    if (cu_terminal_visible()) return CU_TERMINAL;
    return CU_OK;
}

static IOHIDEventSystemClientRef client(void) {
    static IOHIDEventSystemClientRef c;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ c = IOHIDEventSystemClientCreate(kCFAllocatorDefault); });
    return c;
}

// iOS drops touches that do not come from a known digitizer, so they carry the id of the built-in touchscreen.
static uint64_t touchscreen(void) {
    static uint64_t sid;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        IOHIDEventSystemClientRef c = IOHIDEventSystemClientCreateWithType(kCFAllocatorDefault, MON_TYPE, NULL);
        if (!c) return;
        IOHIDEventSystemClientSetMatching(
            c, (__bridge CFDictionaryRef)
                   @{@"PrimaryUsagePage": @0x0D,
                     @"PrimaryUsage": @4});
        for (id x in CFBridgingRelease(IOHIDEventSystemClientCopyServices(c))) {
            IOHIDServiceClientRef s = (__bridge IOHIDServiceClientRef)x;
            NSString *t = CFBridgingRelease(IOHIDServiceClientCopyProperty(s, CFSTR("Transport")));
            if ([t isEqual:@"druid"]) continue;   // the virtual drag-and-drop digitizer
            sid = [(__bridge NSNumber *)IOHIDServiceClientGetRegistryID(s) unsignedLongLongValue];
        }
        CFRelease(c);
    });
    return sid;
}

static void touch(CGPoint u, uint32_t mask, BOOL down) {
    uint64_t t = mach_absolute_time();
    IOHIDEventRef hand = IOHIDEventCreateDigitizerEvent(kCFAllocatorDefault, t, kDigitizerHand, 0, 0, mask, 0, 0, 0, 0,
                                                        0, 0, false, down, 0);
    IOHIDEventSetIntegerValue(hand, kFieldDigiDisplayIntegrated, 1);
    IOHIDEventSetIntegerValue(hand, kFieldIsBuiltIn, 1);
    IOHIDEventRef f = IOHIDEventCreateDigitizerFingerEvent(kCFAllocatorDefault, t, 1, 2, mask, u.x, u.y, 0,
                                                           down ? 0.3 : 0, 0, down, down, 0);
    IOHIDEventSetFloatValue(f, kFieldDigiMajorRadius, 0.04);
    IOHIDEventSetFloatValue(f, kFieldDigiMinorRadius, 0.04);
    IOHIDEventAppendEvent(hand, f, 0);
    IOHIDEventSetSenderID(hand, touchscreen());
    IOHIDEventSystemClientDispatchEvent(client(), hand);
    CFRelease(f);
    CFRelease(hand);
}

// Sleeps in 10 ms slices so a stop or a cancel is seen at once.
static cu_result nap(double ms) {
    double end = CFAbsoluteTimeGetCurrent() + ms / 1000;
    for (;;) {
        if (atomic_load(&g_stopped)) return CU_STOPPED;
        if (atomic_load(&g_cu_cancel)) return CU_CANCELLED;
        double left = end - CFAbsoluteTimeGetCurrent();
        if (left <= 0) return CU_OK;
        usleep((useconds_t)(MIN(left, 0.01) * 1e6));
    }
}

#define DOWN (kMaskRange | kMaskTouch)
cu_result cu_tap(CGPoint p, int count, double holdMs) {
    NSInteger o = cu_orientation();
    CGPoint u = cu_ui_to_unit(p, o);
    for (int i = 0; i < MAX(1, count); i++) {
        cu_result r = cu_input_gate();
        if (r) return r;
        touch(u, DOWN, YES);
        r = nap(holdMs > 0 ? holdMs : 60);
        touch(u, DOWN, NO);   // always lift, also when stopped
        if (r) return r;
        if (i + 1 < count && (r = nap(90))) return r;
    }
    return CU_OK;
}

cu_result cu_swipe(CGPoint a, CGPoint b, double ms, BOOL fling) {
    cu_result r = cu_input_gate();
    if (r) return r;
    NSInteger o = cu_orientation();
    int n = MAX(4, (int)(ms / 16));
    CGPoint u = cu_ui_to_unit(a, o);
    touch(u, DOWN, YES);
    r = nap(30);
    for (int i = 1; i <= n && !r; i++) {
        double k = (double)i / n;
        if (!fling) k = 1 - (1 - k) * (1 - k);   // slow down at the end
        u = cu_ui_to_unit(CGPointMake(a.x + (b.x - a.x) * k, a.y + (b.y - a.y) * k), o);
        touch(u, kMaskPosition, YES);
        r = nap(16);
    }
    if (!r && !fling) r = nap(120);   // rest before lifting: the content stays where the finger left it
    touch(u, DOWN, NO);
    if (r) cu_log(@"  swipe cut short, finger lifted");
    return r;
}

static void key(uint32_t page, uint32_t usage, BOOL down) {
    IOHIDEventRef e = IOHIDEventCreateKeyboardEvent(kCFAllocatorDefault, mach_absolute_time(), page, usage, down, 0);
    IOHIDEventSystemClientDispatchEvent(client(), e);
    CFRelease(e);
}

cu_result cu_key(uint32_t page, uint32_t usage, const uint32_t *mods, int nmods, double holdMs) {
    cu_result r = cu_input_gate();
    if (r == CU_TERMINAL && page == 0x0C && usage == 0x40) r = CU_OK;   // the home button only leaves NewTerm
    if (r) return r;
    for (int i = 0; i < nmods; i++) key(7, mods[i], YES);
    if (nmods) usleep(15000);
    key(page, usage, YES);
    r = nap(holdMs > 0 ? holdMs : 40);
    key(page, usage, NO);
    for (int i = nmods - 1; i >= 0; i--) key(7, mods[i], NO);
    return r;
}

cu_result cu_keys(NSString *combo, NSString **err) {
    static NSDictionary *named, *mod;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        mod = @{
            @"ctrl": @0xE0,
            @"control": @0xE0,
            @"shift": @0xE1,
            @"alt": @0xE2,
            @"option": @0xE2,
            @"opt": @0xE2,
            @"cmd": @0xE3,
            @"command": @0xE3
        };
        named = @{
            @"return": @0x28,
            @"enter": @0x28,
            @"escape": @0x29,
            @"esc": @0x29,
            @"backspace": @0x2A,
            @"delete": @0x2A,
            @"tab": @0x2B,
            @"space": @0x2C,
            @"right": @0x4F,
            @"left": @0x50,
            @"down": @0x51,
            @"up": @0x52,
            @"pageup": @0x4B,
            @"pagedown": @0x4E,
            @"forwarddelete": @0x4C,
            @"minus": @0x2D,
            @"equal": @0x2E,
            @"comma": @0x36,
            @"period": @0x37,
            @"slash": @0x38
        };
    });
    NSString *c = combo.lowercaseString;
    if ([c isEqualToString:@"home"]) return cu_key(0x0C, 0x40, NULL, 0, 60);
    if ([c isEqualToString:@"app_switcher"]) {
        cu_result r = cu_key(0x0C, 0x40, NULL, 0, 60);
        if (r || (r = nap(120))) return r;
        return cu_key(0x0C, 0x40, NULL, 0, 60);
    }
    uint32_t mods[4];
    int nm = 0;
    NSArray *parts = [c componentsSeparatedByString:@"+"];
    for (NSUInteger i = 0; i + 1 < parts.count; i++) {
        NSNumber *m = mod[parts[i]];
        if (!m || nm == 4) {
            if (err) *err = [NSString stringWithFormat:@"unknown modifier \"%@\"", parts[i]];
            return CU_FAILED;
        }
        mods[nm++] = m.unsignedIntValue;
    }
    NSString *k = parts.lastObject;
    uint32_t u = [named[k] unsignedIntValue];
    if (!u && k.length == 1) {
        unichar ch = [k characterAtIndex:0];
        if (ch >= 'a' && ch <= 'z')
            u = 4 + (ch - 'a');
        else if (ch >= '1' && ch <= '9')
            u = 0x1E + (ch - '1');
        else if (ch == '0')
            u = 0x27;
    }
    if (!u) {
        if (err) *err = [NSString stringWithFormat:@"unknown key \"%@\" (use the type tool for text)", k];
        return CU_FAILED;
    }
    return cu_key(7, u, mods, nm, 40);
}

#pragma mark - kill switch

static void (^g_onStop)(void), (^g_onAllow)(void);
static BOOL g_up, g_dn;
static CFRunLoopTimerRef g_hold;

static void allowTimer(CFRunLoopTimerRef t, void *info) {
    if (!(g_up && g_dn)) return;
    unlink(CU_STOP_FILE);
    atomic_store(&g_stopped, false);
    if (g_onAllow) g_onAllow();
}

static void onHID(void *target, void *refcon, void *service, IOHIDEventRef e) {
    if (IOHIDEventGetType(e) != kIOHIDEventTypeKeyboard) return;
    if (IOHIDEventGetIntegerValue(e, kFieldKeyPage) != 0x0C) return;
    long usage = IOHIDEventGetIntegerValue(e, kFieldKeyUsage);
    BOOL down = IOHIDEventGetIntegerValue(e, kFieldKeyDown) != 0;
    if (usage == 0xE9)
        g_up = down;
    else if (usage == 0xEA)
        g_dn = down;
    else
        return;
    if (g_up && g_dn && down) {
        // Every Claude session watches the buttons. A stop file younger than a second is this same press, seen first by
        // another session: it has to stop this one too, and must not count as "already stopped, hold to allow".
        struct stat sb;
        BOOL old = stat(CU_STOP_FILE, &sb) == 0 && time(NULL) - sb.st_mtime > 1;
        if (!old) {
            atomic_store(&g_stopped, true);   // first: every injection loop looks at this between events
            int fd = open(CU_STOP_FILE, O_CREAT | O_WRONLY, 0600);
            if (fd >= 0) close(fd);
            if (g_onStop) g_onStop();
        } else if (!g_hold) {
            g_hold = CFRunLoopTimerCreate(NULL, CFAbsoluteTimeGetCurrent() + 1.5, 0, 0, 0, allowTimer, NULL);
            CFRunLoopAddTimer(CFRunLoopGetCurrent(), g_hold, kCFRunLoopDefaultMode);
        }
    } else if (g_hold) {
        CFRunLoopTimerInvalidate(g_hold);
        CFRelease(g_hold);
        g_hold = NULL;
    }
}

BOOL cu_killswitch_start(void (^onStop)(void), void (^onAllow)(void)) {
    static BOOL started;
    if (started) return YES;
    g_onStop = [onStop copy];
    g_onAllow = [onAllow copy];
    mkdir(CU_STATE_DIR, 0700);
    dispatch_semaphore_t up = dispatch_semaphore_create(0);
    __block BOOL ok = NO;
    NSThread *th = [[NSThread alloc] initWithBlock:^{
        IOHIDEventSystemClientRef c = IOHIDEventSystemClientCreateWithType(kCFAllocatorDefault, MON_TYPE, NULL);
        if (c) {
            // Only the button services, so touches and sensors never wake this thread.
            IOHIDEventSystemClientSetMatching(
                c, (__bridge CFDictionaryRef)
                       @{@"PrimaryUsagePage": @0x0B,
                         @"PrimaryUsage": @1});
            IOHIDEventSystemClientRegisterEventCallback(c, onHID, NULL, NULL);
            IOHIDEventSystemClientScheduleWithRunLoop(c, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
            CFArrayRef sv = IOHIDEventSystemClientCopyServices(c);
            ok = sv && CFArrayGetCount(sv) > 0;
            if (sv) CFRelease(sv);
        }
        dispatch_semaphore_signal(up);
        if (c) CFRunLoopRun();
    }];
    th.name = @"cu-killswitch";
    th.qualityOfService = NSQualityOfServiceUserInteractive;
    [th start];
    dispatch_semaphore_wait(up, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC));
    started = ok;
    return ok;
}

NSString *cu_hid_services(void) {
    IOHIDEventSystemClientRef c = IOHIDEventSystemClientCreateWithType(kCFAllocatorDefault, MON_TYPE, NULL) ?: client();
    NSArray *sv = CFBridgingRelease(IOHIDEventSystemClientCopyServices(c));
    NSMutableString *s = [NSMutableString string];
    for (id x in sv) {
        IOHIDServiceClientRef r = (__bridge IOHIDServiceClientRef)x;
        // buttons (0x0B), digitizers (0x0D) and keyboards (0x01/0x07) only; the ~140 sensors are noise here
        int page = [CFBridgingRelease(IOHIDServiceClientCopyProperty(r, CFSTR("PrimaryUsagePage"))) intValue];
        if (page != 0x0B && page != 0x0D && page != 0x01 && page != 0x07) continue;
        NSMutableArray *f = [NSMutableArray array];
        for (NSString *k in @[@"PrimaryUsagePage", @"PrimaryUsage", @"Product", @"Transport", @"Built-In"])
            [f addObject:[NSString stringWithFormat:@"%@=%@", k,
                                                    CFBridgingRelease(
                                                        IOHIDServiceClientCopyProperty(r, (__bridge CFStringRef)k))]];
        [s appendFormat:@"%@ %@\n", (__bridge id)IOHIDServiceClientGetRegistryID(r), [f componentsJoinedByString:@" "]];
    }
    return s;
}
