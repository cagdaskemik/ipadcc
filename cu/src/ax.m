// UI element tree and text entry through the iOS accessibility runtime (what Voice Control uses).
#import "cu.h"
#include <dlfcn.h>

extern int _AXSAutomationEnabled(void);
extern void _AXSSetAutomationEnabled(int);
extern int _AXSApplicationAccessibilityEnabled(void);
extern const void *AXUIElementCreateSystemWide(void);
extern int AXUIElementSetMessagingTimeout(const void *el, float seconds);
extern void _AXSApplicationAccessibilitySetEnabled(int);

extern bool SBSProcessIDForDisplayIdentifier(CFStringRef bid, pid_t *pid);

@interface AXElement : NSObject
+ (AXElement *)elementWithAXUIElement:(const void *)e;
- (NSArray<AXElement *> *)visibleElements;
- (NSArray<AXElement *> *)explorerElements;
- (AXElement *)firstResponder;
- (AXElement *)elementForTextInsertionAndDeletion;
- (void)insertText:(NSString *)t;
- (NSString *)bundleId;
- (NSString *)label;
- (id)value;
- (NSString *)identifier;
- (unsigned long long)traits;
- (CGRect)frame;
- (BOOL)isKeyboardKey;
- (BOOL)isVisible;
@end

@implementation CUElement
@end

static uint64_t trait(const char *name) {
    // The trait masks are exported as data; a missing one just never matches.
    uint64_t *p = dlsym(RTLD_DEFAULT, name);
    return p ? *p : 0;
}

static BOOL axLoad(void) {
    static BOOL ok;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        for (NSString *f in @[@"AXRuntime", @"AccessibilityUtilities", @"AccessibilityUIUtilities"])
            dlopen([NSString stringWithFormat:@"/System/Library/PrivateFrameworks/%@.framework/%@", f, f].UTF8String,
                   RTLD_LAZY);
        ok = NSClassFromString(@"AXElement") != nil;
        // The default is about 15 s per unanswered request (a suspended app, a locked screen). Applies to the whole
        // process.
        const void *sys = AXUIElementCreateSystemWide();
        if (sys) {
            AXUIElementSetMessagingTimeout(sys, 1.5f);
            CFRelease(sys);
        }
    });
    return ok;
}

// The system-wide element lists no apps for a plain process, so apps are asked by process id.
static AXElement *appElement(NSString *bid) {
    static const void *(*make)(pid_t);
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        make = dlsym(RTLD_DEFAULT, "AXUIElementCreateAppElementWithPid")
                   ?: dlsym(RTLD_DEFAULT, "_AXUIElementCreateAppElementWithPid");
    });
    pid_t pid = 0;
    if (!make || !SBSProcessIDForDisplayIdentifier((__bridge CFStringRef)bid, &pid) || pid <= 0) return nil;
    const void *el = make(pid);
    AXElement *e = el ? [NSClassFromString(@"AXElement") elementWithAXUIElement:el] : nil;
    if (el) CFRelease(el);
    return e;
}

BOOL cu_ax_enable(BOOL on) {
    static int before = -1, beforeApp = -1;
    if (on) {
        if (before < 0) {
            before = _AXSAutomationEnabled();
            beforeApp = _AXSApplicationAccessibilityEnabled();
        }
        if (!_AXSAutomationEnabled()) _AXSSetAutomationEnabled(1);
    } else if (before == 0) {
        _AXSSetAutomationEnabled(0);
        if (beforeApp == 0 && _AXSApplicationAccessibilityEnabled()) _AXSApplicationAccessibilitySetEnabled(0);
        before = beforeApp = -1;
    }
    return _AXSAutomationEnabled() != 0;
}

static NSString *str(id v) {
    if (!v || v == (id)kCFNull) return nil;
    NSString *s = [v isKindOfClass:NSString.class]                ? v
                  : [v isKindOfClass:NSAttributedString.class]    ? [v string]
                  : [v respondsToSelector:@selector(stringValue)] ? [v stringValue]
                                                                  : nil;
    s = [[s componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet] componentsJoinedByString:@" "];
    return s.length ? s : nil;
}

static NSString *roleOf(uint64_t t) {
    static struct {
        const char *sym;
        NSString *__unsafe_unretained role;
        uint64_t mask;
    } R[] = {{"kAXKeyboardKeyTrait", @"key", 0},    {"kAXSecureTextFieldTrait", @"password", 0},
             {"kAXSearchFieldTrait", @"search", 0}, {"kAXTextAreaTrait", @"textarea", 0},
             {"kAXTextEntryTrait", @"field", 0},    {"kAXToggleTrait", @"switch", 0},
             {"kAXBackButtonTrait", @"back", 0},    {"kAXTabButtonTrait", @"tab", 0},
             {"kAXLaunchIconTrait", @"icon", 0},    {"kAXAdjustableTrait", @"slider", 0},
             {"kAXLinkTrait", @"link", 0},          {"kAXButtonTrait", @"button", 0},
             {"kAXHeaderTrait", @"header", 0},      {"kAXImageTrait", @"image", 0},
             {"kAXStaticTextTrait", @"text", 0}};
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        for (size_t i = 0; i < sizeof R / sizeof *R; i++) R[i].mask = trait(R[i].sym);
    });
    for (size_t i = 0; i < sizeof R / sizeof *R; i++)
        if (R[i].mask && (t & R[i].mask) == R[i].mask) return R[i].role;
    return @"item";
}

NSArray<CUElement *> *cu_ax_elements(BOOL keys, BOOL *kbUp, NSString **err) {
    if (cu_locked() || !cu_screen_on()) {
        if (err) *err = @"the iPad is locked";
        return nil;
    }
    if (!axLoad()) {
        if (err) *err = @"accessibility runtime unavailable";
        return nil;
    }
    NSMutableOrderedSet<NSString *> *bids = [NSMutableOrderedSet orderedSetWithObject:cu_front_bid()];
    [bids addObjectsFromArray:cu_visible_bids() ?: @[]];
    if (kbUp) *kbUp = NO;
    uint64_t notEnabled = trait("kAXNotEnabledTrait"), selected = trait("kAXSelectedTrait"),
             secure = trait("kAXSecureTextFieldTrait"), editing = trait("kAXIsEditingTrait");
    NSMutableArray *out = [NSMutableArray array];
    NSInteger o = cu_orientation();
    CGSize ui = cu_ui_size(o);
    int answered = 0;
    for (NSString *bid in bids) {
        AXElement *app = appElement(bid);
        if (!app) continue;
        answered++;
        NSArray *els = [app visibleElements];
        if (!els.count) els = [app explorerElements];
        for (AXElement *e in els) {
            uint64_t t = e.traits;
            NSString *role = roleOf(t);
            if ([role isEqualToString:@"key"]) {
                if (kbUp) *kbUp = YES;
                if (!keys) continue;
            }
            CGRect f = cu_native_to_ui(e.frame, o);
            if (f.size.width < 1 || f.size.height < 1 ||
                !CGRectIntersectsRect(f, CGRectMake(0, 0, ui.width, ui.height)))
                continue;
            CUElement *c = [CUElement new];
            c.role = role;
            c.label = str(e.label);
            c.value = (secure && (t & secure)) ? nil : str(e.value);
            c.ident = str(e.identifier);
            c.frame = f;
            c.app = bid;
            c.enabled = !(notEnabled && (t & notEnabled));
            c.selected = selected && (t & selected);
            c.secure = secure && (t & secure);
            c.editing = editing && (t & editing);
            if (!c.label && !c.value && !c.ident && [role isEqualToString:@"item"]) continue;
            c.index = (int)out.count + 1;
            [out addObject:c];
        }
    }
    if (!answered && err) *err = @"no foreground app answers accessibility";
    return out;
}

static AXElement *typingTarget(NSString **err) {
    if (cu_locked() || !cu_screen_on()) {
        if (err) *err = @"the iPad is locked";
        return nil;
    }
    if (!axLoad()) {
        if (err) *err = @"accessibility runtime unavailable";
        return nil;
    }
    AXElement *field = [appElement(cu_front_bid()) firstResponder];
    AXElement *t = [field elementForTextInsertionAndDeletion] ?: field;
    if (!t) {
        if (err) *err = @"no text field has focus; tap one first";
        return nil;
    }
    uint64_t secure = trait("kAXSecureTextFieldTrait");
    if (secure && ((field.traits & secure) || (t.traits & secure))) {
        if (err) *err = @"this is a password field; the user has to type it";
        return nil;
    }
    return t;
}

BOOL cu_ax_can_type(NSString **err) { return typingTarget(err) != nil; }

BOOL cu_ax_type(NSString *text, NSString **err) {
    AXElement *t = typingTarget(err);
    [t insertText:text];
    return t != nil;
}
