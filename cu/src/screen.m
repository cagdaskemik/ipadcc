// Screen capture through the render server, orientation, lock state.
#import "cu.h"
#import <Accelerate/Accelerate.h>
#import <ImageIO/ImageIO.h>
#import <IOSurface/IOSurfaceRef.h>
#include <mach/mach.h>
#include <notify.h>

extern void CARenderServerRenderDisplay(mach_port_t server, CFStringRef display, IOSurfaceRef surface, int x, int y);
extern void BKSHIDServicesResetUserEventTimer(void);
extern CFTypeRef MGCopyAnswer(CFStringRef key);
extern CFStringRef SBSCopyFrontmostApplicationDisplayIdentifier(void);

@interface CADisplay : NSObject
+ (CADisplay *)mainDisplay;
@property (readonly) CGRect bounds;
@end
@interface FBSDisplayLayoutElement : NSObject
- (NSString *)bundleIdentifier;
@end
@interface FBSDisplayLayout : NSObject
- (NSArray<FBSDisplayLayoutElement *> *)elements;
@end
@interface FBSDisplayLayoutMonitorConfiguration : NSObject
+ (instancetype)configurationForDefaultMainDisplayMonitor;
@end
@interface FBSDisplayLayoutMonitor : NSObject
+ (instancetype)monitorWithConfiguration:(id)c;
- (FBSDisplayLayout *)currentLayout;
@end
@interface FBSOrientationObserver : NSObject
- (NSInteger)activeInterfaceOrientation;
- (void)invalidate;
@end

static CGSize panelPixels(void) {
    static CGSize s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        CGRect b = [NSClassFromString(@"CADisplay") mainDisplay].bounds;
        s = b.size.width > 0 ? CGSizeMake(MIN(b.size.width, b.size.height), MAX(b.size.width, b.size.height))
                             : CGSizeMake(1536, 2048);
    });
    return s;
}

static double panelScale(void) {
    static double k;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        id v = CFBridgingRelease(MGCopyAnswer(CFSTR("main-screen-scale")));
        k = [v respondsToSelector:@selector(doubleValue)] && [v doubleValue] >= 1 ? [v doubleValue] : 2.0;
    });
    return k;
}

CGSize cu_native_size(void) {
    CGSize p = panelPixels();
    double k = panelScale();
    return CGSizeMake(p.width / k, p.height / k);
}

NSInteger cu_orientation(void) {
    static FBSOrientationObserver *obs;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ obs = [[NSClassFromString(@"FBSOrientationObserver") alloc] init]; });
    NSInteger o = [obs activeInterfaceOrientation];
    return o >= 1 && o <= 4 ? o : 1;
}

CGSize cu_ui_size(NSInteger o) {
    CGSize n = cu_native_size();
    return o >= 3 ? CGSizeMake(n.height, n.width) : n;
}

CGPoint cu_ui_to_unit(CGPoint p, NSInteger o) {
    CGSize n = cu_native_size();
    double x, y;
    switch (o) {
    case 2:
        x = n.width - p.x;
        y = n.height - p.y;
        break;
    case 3:
        x = n.width - p.y;
        y = p.x;
        break;   // home button on the right: UI top = panel's right edge
    case 4:
        x = p.y;
        y = n.height - p.x;
        break;   // home button on the left: UI top = panel's left edge
    default:
        x = p.x;
        y = p.y;
    }
    return CGPointMake(x / n.width, y / n.height);
}

CGRect cu_native_to_ui(CGRect r, NSInteger o) {
    CGSize n = cu_native_size();
    switch (o) {
    case 2:
        return CGRectMake(n.width - CGRectGetMaxX(r), n.height - CGRectGetMaxY(r), r.size.width, r.size.height);
    case 3:
        return CGRectMake(r.origin.y, n.width - CGRectGetMaxX(r), r.size.height, r.size.width);
    case 4:
        return CGRectMake(n.height - CGRectGetMaxY(r), r.origin.x, r.size.height, r.size.width);
    default:
        return r;
    }
}

static uint64_t notifyState(const char *name) {
    int tok;
    uint64_t st = 0;
    if (notify_register_check(name, &tok) == NOTIFY_STATUS_OK) {
        notify_get_state(tok, &st);
        notify_cancel(tok);
    }
    return st;
}

void cu_tell(const char *name, uint64_t state) {
    static NSMutableDictionary *toks;   // kept, because iOS drops the state when nobody is registered
    if (!toks) toks = [NSMutableDictionary dictionary];
    int tok = [toks[@(name)] ?: @-1 intValue];
    if (tok < 0) {
        if (notify_register_check(name, &tok)) return;
        toks[@(name)] = @(tok);
    }
    notify_set_state(tok, state);
    notify_post(name);
}

BOOL cu_locked(void) { return notifyState("com.apple.springboard.lockstate") != 0; }
BOOL cu_screen_on(void) { return notifyState("com.apple.springboard.hasBlankedScreen") == 0; }

void cu_stay_awake(void) {
    if (cu_screen_on() && !cu_locked()) BKSHIDServicesResetUserEventTimer();
}

NSString *cu_front_bid(void) {
    NSString *b = CFBridgingRelease(SBSCopyFrontmostApplicationDisplayIdentifier());
    return b.length ? b : @"com.apple.springboard";
}

NSArray<NSString *> *cu_visible_bids(void) {
    static FBSDisplayLayoutMonitor *mon;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Class c = NSClassFromString(@"FBSDisplayLayoutMonitorConfiguration"),
              m = NSClassFromString(@"FBSDisplayLayoutMonitor");
        if ([c respondsToSelector:@selector(configurationForDefaultMainDisplayMonitor)] &&
            [m respondsToSelector:@selector(monitorWithConfiguration:)])
            mon = [m monitorWithConfiguration:[c configurationForDefaultMainDisplayMonitor]];
    });
    FBSDisplayLayout *l = [mon currentLayout];
    static BOOL waited;
    for (int i = 0; !l && mon && !waited && i < 20; i++) {
        usleep(50000);
        l = [mon currentLayout];
    }
    waited = YES;
    if (!l) return nil;
    NSMutableArray *a = [NSMutableArray array];
    for (FBSDisplayLayoutElement *e in l.elements)
        if ([e respondsToSelector:@selector(bundleIdentifier)] && e.bundleIdentifier.length)
            [a addObject:e.bundleIdentifier];
    return a;
}

BOOL cu_terminal_visible(void) {
    return [cu_front_bid() isEqualToString:CU_TERMINAL_BID] || [cu_visible_bids() containsObject:CU_TERMINAL_BID];
}

uint32_t *cu_capture(CGRect region, double scale, size_t *outW, size_t *outH, NSString **err) {
    CGSize px = panelPixels();
    size_t W = (size_t)px.width, H = (size_t)px.height, bpr = (W * 4 + 63) & ~(size_t)63;
    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(W),
        (id)kIOSurfaceHeight: @(H),
        (id)kIOSurfaceBytesPerElement: @4,
        (id)kIOSurfaceBytesPerRow: @(bpr),
        (id)kIOSurfaceAllocSize: @(bpr * H),
        (id)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
    };
    IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
    if (!surf) {
        if (err) *err = @"no IOSurface";
        return NULL;
    }
    CARenderServerRenderDisplay(MACH_PORT_NULL, CFSTR("LCD"), surf, 0, 0);
    NSInteger o = cu_orientation();
    CGSize ui = cu_ui_size(o);
    if (CGRectIsNull(region) || CGRectIsEmpty(region)) region = CGRectMake(0, 0, ui.width, ui.height);
    region = CGRectIntersection(CGRectIntegral(region), CGRectMake(0, 0, ui.width, ui.height));
    if (CGRectIsEmpty(region)) {
        CFRelease(surf);
        if (err) *err = @"region is outside the screen";
        return NULL;
    }

    // Panel image at the output scale, then rotate into the interface orientation while copying the region out.
    CGSize n = cu_native_size();
    size_t sw = (size_t)lround(n.width * scale), sh = (size_t)lround(n.height * scale);
    uint32_t *small = malloc(sw * sh * 4);
    IOSurfaceLock(surf, kIOSurfaceLockReadOnly, NULL);
    vImage_Buffer in = {IOSurfaceGetBaseAddress(surf), H, W, IOSurfaceGetBytesPerRow(surf)},
                  sb = {small, sh, sw, sw * 4};
    vImage_Error ve = vImageScale_ARGB8888(&in, &sb, NULL, kvImageNoFlags);
    IOSurfaceUnlock(surf, kIOSurfaceLockReadOnly, NULL);
    CFRelease(surf);
    if (ve != kvImageNoError) {
        free(small);
        if (err) *err = [NSString stringWithFormat:@"scale failed (%ld)", (long)ve];
        return NULL;
    }

    size_t ow = (size_t)lround(region.size.width * scale), oh = (size_t)lround(region.size.height * scale);
    size_t x0 = (size_t)lround(region.origin.x * scale), y0 = (size_t)lround(region.origin.y * scale);
    uint32_t *out = malloc(ow * oh * 4);
    for (size_t y = 0; y < oh; y++)
        for (size_t x = 0; x < ow; x++) {
            size_t ux = x + x0, uy = y + y0, sx, sy;
            switch (o) {
            case 2:
                sx = sw - 1 - ux;
                sy = sh - 1 - uy;
                break;
            case 3:
                sx = sw - 1 - uy;
                sy = ux;
                break;
            case 4:
                sx = uy;
                sy = sh - 1 - ux;
                break;
            default:
                sx = ux;
                sy = uy;
            }
            out[y * ow + x] = (sx < sw && sy < sh) ? small[sy * sw + sx] : 0;
        }
    free(small);
    *outW = ow;
    *outH = oh;
    return out;
}

NSData *cu_capture_jpeg(CGRect region, double scale, double quality, CGSize *outPx, NSString **err) {
    size_t ow, oh;
    uint32_t *out = cu_capture(region, scale, &ow, &oh, err);
    if (!out) return nil;
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    CGContextRef ctx = CGBitmapContextCreate(out, ow, oh, 8, ow * 4, cs,
                                             kCGBitmapByteOrder32Little | kCGImageAlphaNoneSkipFirst);
    CGImageRef img = ctx ? CGBitmapContextCreateImage(ctx) : NULL;
    NSMutableData *data = [NSMutableData data];
    CGImageDestinationRef d = CGImageDestinationCreateWithData((__bridge CFMutableDataRef)data, CFSTR("public.jpeg"), 1,
                                                               NULL);
    if (img && d)
        CGImageDestinationAddImage(
            d, img,
            (__bridge CFDictionaryRef)
                @{(id)kCGImageDestinationLossyCompressionQuality: @(quality)});
    BOOL ok = img && d && CGImageDestinationFinalize(d);
    if (d) CFRelease(d);
    if (img) CGImageRelease(img);
    if (ctx) CGContextRelease(ctx);
    CGColorSpaceRelease(cs);
    free(out);
    if (outPx) *outPx = CGSizeMake(ow, oh);
    if (!ok && err) *err = @"JPEG encode failed";
    return ok ? data : nil;
}
