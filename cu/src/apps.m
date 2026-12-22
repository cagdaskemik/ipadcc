// Installed apps and launching.
#import "cu.h"

@interface LSApplicationProxy : NSObject
- (NSString *)applicationIdentifier;
- (NSString *)localizedName;
- (NSString *)applicationType;
- (NSArray *)appTags;
- (BOOL)isLaunchProhibited;
@end
@interface LSApplicationWorkspace : NSObject
+ (instancetype)defaultWorkspace;
- (NSArray<LSApplicationProxy *> *)allInstalledApplications;
- (BOOL)openApplicationWithBundleID:(NSString *)bid;
- (BOOL)openSensitiveURL:(NSURL *)url withOptions:(id)opts;
- (BOOL)openURL:(NSURL *)url withOptions:(id)opts;
@end
@interface FBSSystemService : NSObject
+ (instancetype)sharedService;
- (void)openApplication:(NSString *)bid options:(NSDictionary *)o withResult:(void (^)(NSError *))r;
@end

static LSApplicationWorkspace *ws(void) { return [NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace]; }

NSArray<NSDictionary *> *cu_apps(void) {
    NSMutableArray *out = [NSMutableArray array];
    for (LSApplicationProxy *p in [ws() allInstalledApplications]) {
        NSString *bid = p.applicationIdentifier, *name = p.localizedName;
        if (!bid.length || !name.length) continue;
        if ([p respondsToSelector:@selector(isLaunchProhibited)] && p.isLaunchProhibited) continue;
        if ([p respondsToSelector:@selector(appTags)] && [p.appTags containsObject:@"hidden"]) continue;
        [out addObject:@{@"bid": bid, @"name": name, @"system": @([p.applicationType isEqualToString:@"System"])}];
    }
    [out sortUsingComparator:^(NSDictionary *a, NSDictionary *b) {
        return [a[@"name"] localizedCaseInsensitiveCompare:b[@"name"]];
    }];
    return out;
}

static NSString *fold(NSString *s) {
    return [s stringByFoldingWithOptions:NSCaseInsensitiveSearch | NSDiacriticInsensitiveSearch
                                  locale:[NSLocale localeWithLocaleIdentifier:@"en_US"]];
}

// Bundle id, exact name, or a unique partial name. English names of Apple apps work on a Turkish iPad too.
NSString *cu_resolve_app(NSString *q, NSArray<NSString *> **cands) {
    static NSDictionary *alias;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        alias = @{
            @"settings": @"com.apple.Preferences",
            @"notes": @"com.apple.mobilenotes",
            @"clock": @"com.apple.mobiletimer",
            @"safari": @"com.apple.mobilesafari",
            @"files": @"com.apple.DocumentsApp",
            @"app store": @"com.apple.AppStore",
            @"calendar": @"com.apple.mobilecal",
            @"reminders": @"com.apple.reminders",
            @"maps": @"com.apple.Maps",
            @"photos": @"com.apple.mobileslideshow",
            @"camera": @"com.apple.camera",
            @"mail": @"com.apple.mobilemail",
            @"messages": @"com.apple.MobileSMS",
            @"music": @"com.apple.Music",
            @"terminal": CU_TERMINAL_BID,
            @"newterm": CU_TERMINAL_BID
        };
    });
    NSString *f = fold([q stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet]);
    if (alias[f]) return alias[f];   // first: listing all apps takes a while
    NSArray *apps = cu_apps();
    for (NSDictionary *a in apps)
        if ([a[@"bid"] isEqualToString:q]) return q;
    for (NSDictionary *a in apps)
        if ([fold(a[@"name"]) isEqualToString:f]) return a[@"bid"];
    NSMutableArray *hits = [NSMutableArray array];
    for (NSDictionary *a in apps)
        if (f.length && ([fold(a[@"name"]) containsString:f] || [fold(a[@"bid"]) containsString:f])) [hits addObject:a];
    if (hits.count == 1) return hits[0][@"bid"];
    if (cands) *cands = [hits valueForKey:@"bid"];
    return nil;
}

BOOL cu_open_app(NSString *bid, NSString **err) {
    __block NSError *e = nil;
    dispatch_semaphore_t s = dispatch_semaphore_create(0);
    [[NSClassFromString(@"FBSSystemService") sharedService] openApplication:bid
        options:@{}
        withResult:^(NSError *x) {
            e = x;
            dispatch_semaphore_signal(s);
        }];
    if (dispatch_semaphore_wait(s, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC))) {
        if (err) *err = @"SpringBoard did not answer the launch request";
        return NO;
    }
    if (e && err) *err = e.localizedDescription;
    return e == nil;
}

BOOL cu_open_url(NSString *url, NSString **err) {
    NSURL *u = [NSURL URLWithString:url];
    NSString *scheme = u.scheme.lowercaseString;
    // Only web pages and Settings panes. tel:, sms:, mailto:, payment and app schemes can act on their own.
    if (![@[@"http", @"https", @"prefs", @"app-prefs"] containsObject:scheme ?: @""]) {
        if (err) *err = @"only http(s) and prefs: URLs are allowed; open the app instead";
        return NO;
    }
    BOOL ok = [scheme hasSuffix:@"prefs"] ? [ws() openSensitiveURL:u withOptions:nil]
                                          : [ws() openURL:u withOptions:nil];
    if (!ok && err) *err = @"the system refused to open the URL";
    return ok;
}
