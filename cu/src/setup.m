// The owner's settings. Screen control is on when Claude Code's user config lists the MCP server "ipad"; `claude mcp`
// writes that file, this program only reads it. Voice needs /voice in hold mode with meta+k as its key. Only these keys
// are changed, SETUP_FILE keeps the previous values, and a file that is not plain JSON is left alone.
#import "cu.h"
#import "hud.h"
#include <limits.h>
#include <notify.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define KEY @"meta+k"
#define ACTION @"voice:pushToTalk"
#define SERVER @"ipad"
#define SETUP_FILE @"ipadcc-setup.json"   // next to the settings; deb/postinst looks for it too
extern char **environ;

NSString *const kOffMsg = @"Screen control is off. Only the owner of this iPad turns it on, by running \"ipadcu on\" "
                          @"in a terminal. Tell them; do not try to do it yourself.";

static NSString *env(const char *name) {
    const char *v = getenv(name);   // not NSProcessInfo, which keeps the old value after setenv
    return v && *v ? @(v) : nil;
}

static NSString *home(void) { return env("HOME") ?: @"/var/jb/var/mobile"; }

static NSString *claudeFile(NSString *name) {
    // $HOME like Claude Code does; NSHomeDirectory() is /var/mobile here, not the jailbreak's home
    NSString *dir = env("CLAUDE_CONFIG_DIR") ?: [home() stringByAppendingPathComponent:@".claude"];
    return [[dir stringByAppendingPathComponent:name] stringByResolvingSymlinksInPath];
}

// Empty if the file does not exist, nil if it cannot be read or is not plain JSON.
static NSMutableDictionary *load(NSString *path) {
    NSError *e = nil;
    NSData *d = [NSData dataWithContentsOfFile:path options:0 error:&e];
    if (!d && !(e.code == NSFileReadNoSuchFileError && [e.domain isEqualToString:NSCocoaErrorDomain])) return nil;
    if (!d.length) return [NSMutableDictionary dictionary];
    id j = [NSJSONSerialization JSONObjectWithData:d options:NSJSONReadingMutableContainers error:NULL];
    return [j isKindOfClass:NSMutableDictionary.class] ? j : nil;
}

static BOOL save(NSString *path, NSDictionary *j) {
    struct stat sb;
    mode_t mode = stat(path.fileSystemRepresentation, &sb) ? 0600 : sb.st_mode & 0777;
    [NSFileManager.defaultManager createDirectoryAtPath:path.stringByDeletingLastPathComponent
                            withIntermediateDirectories:YES
                                             attributes:@{
                                                 NSFilePosixPermissions: @0700
                                             }
                                                  error:NULL];
    NSMutableData *d = [[NSJSONSerialization
        dataWithJSONObject:j
                   options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys | NSJSONWritingWithoutEscapingSlashes
                     error:NULL] mutableCopy];
    [d appendBytes:"\n" length:1];
    BOOL ok = d && [d writeToFile:path atomically:YES] && !chmod(path.fileSystemRepresentation, mode);
    if (!ok) fprintf(stderr, "cannot write %s\n", path.UTF8String);
    return ok;
}

static void put(NSString *s) { puts(s.UTF8String); }

// Runs `PATH --version`, which does not open the microphone.
static BOOL runs(NSString *path) {
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    for (int i = 0; i < 3; i++) posix_spawn_file_actions_addopen(&fa, i, "/dev/null", O_RDWR, 0);
    char *argv[] = {"rec", "--version", NULL};
    pid_t pid;
    int st = -1, rc = posix_spawn(&pid, path.fileSystemRepresentation, &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    return !rc && waitpid(pid, &st, 0) == pid && st == 0;
}

#pragma mark - screen control

BOOL cu_control_on(void) {
    NSString *dir = env("CLAUDE_CONFIG_DIR") ?: home();
    NSDictionary *all = load([dir stringByAppendingPathComponent:@".claude.json"])[@"mcpServers"];
    NSDictionary *s = [all isKindOfClass:NSDictionary.class] ? all[SERVER] : nil;
    NSString *c = [s isKindOfClass:NSDictionary.class] ? s[@"command"] : nil;
    return [c isKindOfClass:NSString.class] && [c.lastPathComponent isEqualToString:@"ipadcu"];
}

// Through a shell, because iOS does not let a program with these entitlements start a #! script.
static BOOL claudeMcp(NSArray<NSString *> *args) {
    NSString *claude = [cu_self().stringByDeletingLastPathComponent stringByAppendingPathComponent:@"claude"];
    char *argv[16] = {"sh", (char *)claude.fileSystemRepresentation, "mcp"};
    int n = 3;
    for (NSString *a in args)
        if (n < 15) argv[n++] = (char *)a.UTF8String;
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
    pid_t pid;
    int st = -1, rc = posix_spawn(&pid, "/var/jb/bin/sh", &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    return !rc && waitpid(pid, &st, 0) == pid && st == 0;
}

static int turnOn(void) {
    if (getenv("CLAUDECODE")) {
        put(@"Only the owner turns screen control on. Run \"ipadcu on\" in a terminal, outside Claude Code.");
        return 1;
    }
    NSString *self = cu_self(), *fixed = @"/var/jb/usr/bin/ipadcu";
    char a[PATH_MAX], b[PATH_MAX];
    if (self && realpath(self.fileSystemRepresentation, a) && realpath(fixed.fileSystemRepresentation, b) &&
        !strcmp(a, b))
        self = fixed;
    if (!cu_control_on() &&
        (!self || !claudeMcp(@[@"add", @"--scope", @"user", SERVER, @"--", self, @"mcp"]) || !cu_control_on())) {
        put(@"Claude Code did not take the MCP server \"ipad\". Screen control is off.");
        return 1;
    }
    put(@"Screen control is on. New Claude Code sessions can see this screen, and tap and type in every app.\n"
        @"Stop it at any moment: press both volume buttons together. Turn it off: ipadcu off");
    return 0;
}

static int turnOff(void) {
    if (cu_control_on() && (!claudeMcp(@[@"remove", @"--scope", @"user", SERVER]) || cu_control_on())) {
        put(@"Claude Code did not remove the MCP server \"ipad\". Screen control is still on.");
        return 1;
    }
    notify_post(CU_OFF_NOTE);   // ends the running servers
    put(@"Screen control is off.");
    return 0;
}

#pragma mark - voice

static NSMutableDictionary *chat(NSMutableDictionary *root, BOOL make) {
    if (![root[@"bindings"] isKindOfClass:NSMutableArray.class]) {
        if (!make) return nil;
        root[@"bindings"] = [NSMutableArray array];
    }
    for (NSMutableDictionary *b in root[@"bindings"])
        if ([b isKindOfClass:NSDictionary.class] && [b[@"context"] isEqual:@"Chat"] &&
            [b[@"bindings"] isKindOfClass:NSMutableDictionary.class])
            return b[@"bindings"];
    if (!make) return nil;
    NSMutableDictionary *n = [NSMutableDictionary dictionary];
    [root[@"bindings"] addObject:[@{@"context": @"Chat", @"bindings": n} mutableCopy]];
    return n;
}

NSString *cu_voice_mode(BOOL *autoSend) {   // nil = off
    id v = load(claudeFile(@"settings.json"))[@"voice"];
    if (![v isKindOfClass:NSDictionary.class] || ![v[@"enabled"] isEqual:@YES]) return nil;
    if (autoSend) *autoSend = [v[@"autoSubmit"] isEqual:@YES];
    return [v[@"mode"] isKindOfClass:NSString.class] ? v[@"mode"] : @"hold";
}

static BOOL exists(NSString *path) { return !access(path.fileSystemRepresentation, F_OK); }

// Run by the first install. SETUP_FILE is written first, so that an interrupted setup can be undone.
static int voiceSetup(NSMutableDictionary *s, NSMutableDictionary *k, NSString *sf, NSString *kf) {
    NSString *file = claudeFile(SETUP_FILE);
    BOOL newKeys = !exists(kf);
    NSMutableDictionary *c = chat(k, YES);
    if (c[KEY] && ![c[KEY] isEqual:ACTION]) {
        put([NSString
            stringWithFormat:@"%@ already does %@ in %@; the microphone button needs that key", KEY, c[KEY], kf]);
        return 1;
    }
    if (!exists(file)) {
        NSMutableDictionary *was = [NSMutableDictionary dictionary];
        for (NSString *name in @[@"voice", @"voiceEnabled"])
            if (s[name]) was[name] = s[name];
        if (!c[KEY]) was[@"addedKey"] = @YES;
        if (newKeys) was[@"addedKeyFile"] = @YES;
        if (!exists(sf)) was[@"addedSettingsFile"] = @YES;
        if (!save(file, was)) return 1;
    }
    if (!c[KEY]) {
        c[KEY] = ACTION;
        if (newKeys) {
            k[@"$schema"] = @"https://www.schemastore.org/claude-code-keybindings.json";
            k[@"$docs"] = @"https://code.claude.com/docs/en/keybindings";
        }
        if (!save(kf, k)) return 1;
    }
    NSMutableDictionary *v = [s[@"voice"] isKindOfClass:NSMutableDictionary.class] ? [s[@"voice"] mutableCopy]
                                                                                   : [NSMutableDictionary dictionary];
    v[@"enabled"] = @YES;
    v[@"mode"] = @"hold";
    s[@"voice"] = v;
    s[@"voiceEnabled"] = @YES;
    return save(sf, s) ? 0 : 1;
}

// Run before the package is removed. /voice cannot work without the recorder, so its old settings are restored.
static int voiceUnsetup(NSMutableDictionary *s, NSMutableDictionary *k, NSString *sf, NSString *kf) {
    NSString *file = claudeFile(SETUP_FILE);
    if (!exists(file)) return 0;
    NSDictionary *was = load(file);
    if (!was) {
        put([NSString stringWithFormat:@"%@ cannot be read, nothing changed", file]);
        return 1;
    }
    NSMutableDictionary *c = chat(k, NO);
    if ([was[@"addedKey"] isEqual:@YES] && [c[KEY] isEqual:ACTION]) {
        [c removeObjectForKey:KEY];
        [k[@"bindings"] filterUsingPredicate:[NSPredicate predicateWithBlock:^BOOL(id b, id x) {
                            return ![b isKindOfClass:NSDictionary.class] || b[@"bindings"] != c || c.count;
                        }]];
        if ([was[@"addedKeyFile"] isEqual:@YES] && ![k[@"bindings"] count])
            unlink(kf.fileSystemRepresentation);
        else if (!save(kf, k))
            return 1;
    }
    BOOL had = s[@"voice"] || s[@"voiceEnabled"] || was[@"voice"] || was[@"voiceEnabled"];
    for (NSString *name in @[@"voice", @"voiceEnabled"]) s[name] = was[name];   // nil removes it
    if (had && !s.count && [was[@"addedSettingsFile"] isEqual:@YES])
        unlink(sf.fileSystemRepresentation);
    else if (had && !save(sf, s))
        return 1;
    return unlink(file.fileSystemRepresentation) ? 1 : 0;
}

#pragma mark - commands

// on | off | status | button on|off | everywhere on|off | autosend on|off | setup | unsetup
int cu_setup_main(NSArray<NSString *> *a) {
    NSString *what = a[0], *sf = claudeFile(@"settings.json"), *kf = claudeFile(@"keybindings.json");
    if ([what isEqualToString:@"on"]) return turnOn();
    if ([what isEqualToString:@"off"]) return turnOff();
    BOOL option = ![@[@"status", @"setup", @"unsetup"] containsObject:what],
         on = a.count > 1 && [a[1] isEqualToString:@"on"];
    if (option && !on && !(a.count > 1 && [a[1] isEqualToString:@"off"])) {
        fprintf(stderr, "usage: ipadcu %s on|off\n", what.UTF8String);
        return 64;
    }
    if (option && ![what isEqualToString:@"autosend"]) {
        cu_set_pref(what, @(on));
        notify_post(CU_PREFS_NOTE);
        if (on && [what isEqualToString:@"button"]) return cu_button_restart();
        return 0;
    }
    NSMutableDictionary *s = load(sf), *k = load(kf);
    if (!s || !k) {
        put([NSString stringWithFormat:@"%@ cannot be read or is not plain JSON, nothing changed", s ? kf : sf]);
        return 1;
    }
    if ([what isEqualToString:@"setup"]) return voiceSetup(s, k, sf, kf);
    if ([what isEqualToString:@"unsetup"]) return voiceUnsetup(s, k, sf, kf);
    if (option) {
        if (![s[@"voice"] isKindOfClass:NSMutableDictionary.class]) {
            put(@"/voice is off");
            return 1;
        }
        s[@"voice"][@"autoSubmit"] = @(on);
        return save(sf, s) ? 0 : 1;
    }
    BOOL send = NO;
    NSString *m = cu_voice_mode(&send);
    NSDictionary *p = cu_prefs();
    BOOL bad = NO;
    put([NSString stringWithFormat:@"screen control %@",
                                   cu_control_on() ? @"on (turn it off: ipadcu off)" : @"off (turn it on: ipadcu on)"]);
    bad = cu_button_status();
    NSString *rec = [cu_self().stringByDeletingLastPathComponent
        stringByAppendingPathComponent:@"../libexec/claude-code/bin/rec"];
    BOOL works = rec && runs(rec);
    put(works ? @"recorder: ok"
              : @"recorder: does NOT start, so /voice can't hear anything. Install the package again.");
    put([NSString stringWithFormat:@"voice %@, key %@, autosend %@, everywhere %@", m ?: @"off",
                                   [chat(k, NO)[KEY] isEqual:ACTION] ? KEY : @"space", send ? @"on" : @"off",
                                   [p[@"everywhere"] isEqual:@YES] ? @"on" : @"off"]);
    return bad || !works;
}
