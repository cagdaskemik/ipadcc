// "ipadcu gold": settings and label of the gold border, which the keeper (keeper.c) shows.
#import "cu.h"
#include "server.h"
#include <fcntl.h>
#include <notify.h>
#include <sys/file.h>
#include <unistd.h>

static void put(NSString *s) { puts(s.UTF8String); }

static NSString *file(const char *path) {
    return [NSString stringWithContentsOfFile:@(path) encoding:NSUTF8StringEncoding error:NULL] ?: @"";
}

static BOOL save(const char *path, NSString *s) {
    BOOL ok = [s writeToFile:@(path) atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    if (!ok) fprintf(stderr, "cannot write %s\n", path);
    notify_post(CU_SERVER_NOTE);
    return ok;
}

static int state(void) {
    NSString *conf = file(CU_SERVER_CONF);
    if (!conf.length) {
        put(@"off: no server is set (ipadcu gold server ADDRESS... [NAME])");
        return 1;
    }
    put([@"server: " stringByAppendingString:[[conf stringByTrimmingCharactersInSet:NSCharacterSet.newlineCharacterSet]
                                                 stringByReplacingOccurrencesOfString:@"\n"
                                                                           withString:@", "]]);
    if (!cu_keeper_runs()) {
        put(@"the keeper is NOT running, so no border comes. As root: launchctl kickstart "
            @"system/dev.kemik.ipadcc.keeper");
        return 1;
    }
    NSMutableDictionary<NSString *, NSNumber *> *s = [NSMutableDictionary dictionary];
    for (NSString *l in [file(CU_SERVER_STATE) componentsSeparatedByString:@"\n"]) {
        NSArray<NSString *> *f = [l componentsSeparatedByString:@" "];
        if (f.count == 2) s[f[0]] = @(f[1].intValue);
    }
    BOOL on = s[@"on"].boolValue, dark = s[@"screen"] && !s[@"screen"].boolValue;
    put([NSString stringWithFormat:@"border: %@", dark  ? @"waits, the screen is off"
                                                  : !on ? @"off"
                                                  : s[@"border"].intValue
                                                      ? @"on"
                                                      : @"SHOULD BE ON, but its process does not start"]);
    put([NSString
        stringWithFormat:@"sessions: %@ open, %@ without a sign of life", s[@"sessions"] ?: @0, s[@"silent"] ?: @0]);
    put([NSString stringWithFormat:@"server answers pings: %@", s[@"ping"].boolValue ? @"yes" : @"not so far"]);
    if (s[@"list"] && !s[@"list"].boolValue)
        put(@"the list of connections can NOT be read, so no border comes by itself");
    NSArray<NSString *> *t = [file(CU_SERVER_TEXT) componentsSeparatedByString:@"\n"];
    if (t.count > 1 && t[1].length) put([@"text: " stringByAppendingString:t[1]]);
    return (s[@"list"] && !s[@"list"].boolValue) || (on && !dark && !s[@"border"].intValue);
}

int cu_gold_main(NSArray<NSString *> *a) {
    NSString *v = a.count > 1 ? a[1] : @"";
    if ([v isEqualToString:@"state"]) return state();
    if ([v isEqualToString:@"off"])
        return save(CU_SERVER_TEXT, @"0\n\n") ? 0 : 1;   // a session that is open keeps its border
    if ([v isEqualToString:@"show"]) {
        NSUInteger i = 2;
        long long until = 0;
        if (a.count > 3 && [a[2] isEqualToString:@"--for"]) {
            int seconds = a[3].intValue;
            if (seconds < 1 || seconds > SRV_MAX_HOLD) {
                fprintf(stderr, "--for takes 1 to %d seconds\n", SRV_MAX_HOLD);
                return 64;
            }
            until = (long long)time(NULL) + seconds;
            i = 4;
        }
        if (a.count <= i) {
            fprintf(stderr, "usage: ipadcu gold show [--for SECONDS] TEXT\n");
            return 64;
        }
        char *t = strdup([[a subarrayWithRange:NSMakeRange(i, a.count - i)] componentsJoinedByString:@" "].UTF8String);
        srv_clean(t);
        NSString *s = [NSString stringWithFormat:@"%lld\n%@\n", until, @(t)];
        free(t);
        if (!save(CU_SERVER_TEXT, s)) return 1;
        if (!cu_keeper_runs()) {
            put(@"The keeper is not running: ipadcu gold state");
            return 1;
        }
        return 0;
    }
    if ([v isEqualToString:@"server"] && a.count > 2) {
        if (a.count == 3 && [a[2] isEqualToString:@"none"]) {
            unlink(CU_SERVER_CONF);
            unlink(CU_SERVER_TEXT);
            notify_post(CU_SERVER_NOTE);
            put(@"No border for a server any more.");
            return 0;
        }
        NSMutableString *conf = [NSMutableString string];
        NSString *name = nil;
        int n = 0;
        for (NSString *x in [a subarrayWithRange:NSMakeRange(2, a.count - 2)]) {
            srv_addr addr;
            if (srv_addr_parse(x.UTF8String, &addr)) {
                [conf appendFormat:@"%@\n", x];
                n++;
            } else if (!name && x == a.lastObject && n)
                name = x;
            else {
                fprintf(stderr, "%s is not an address\n", x.UTF8String);
                return 64;
            }
        }
        if (n < 1 || n > SRV_ADDRS) {
            fprintf(stderr, "one to %d addresses\n", SRV_ADDRS);
            return 64;
        }
        if (name) {
            char t[64];
            snprintf(t, sizeof t, "%s", name.UTF8String);
            srv_clean(t);
            [conf appendFormat:@"name %@\n", [NSString stringWithUTF8String:t] ?: @"Server"];
        }
        if (!save(CU_SERVER_CONF, conf)) return 1;
        usleep(700000);   // time for the keeper to react
        return state();
    }
    fprintf(stderr,
            "usage: ipadcu gold server ADDRESS... [NAME] | server none | show [--for SECONDS] TEXT | off | state\n");
    return 64;
}
