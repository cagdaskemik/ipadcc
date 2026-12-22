// ipadcu: screen control for Claude Code on the user's jailbroken iPad. Standalone process, nothing injected anywhere.
// All coordinates are points in the current interface orientation (768x1024 portrait, 1024x768 landscape on this iPad);
// screenshots are produced at 1 px per point, so a pixel in the image is the coordinate to tap.
#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#include <stdatomic.h>

#include "state.h"

#define CU_VERSION "0.5.0"
#define CU_STOP_FILE CU_STATE_DIR "/stopped"   // exists = the user pressed the kill switch
#define CU_LOG_FILE CU_STATE_DIR "/actions.log"
#define CU_TERMINAL_BID @"ws.hbang.Terminal"

// screen.m
NSInteger cu_orientation(void);   // UIInterfaceOrientation: 1 portrait 2 upside down 3 home right 4 home left
CGSize cu_native_size(void);      // panel size in points, portrait
CGSize cu_ui_size(NSInteger o);
CGRect cu_native_to_ui(CGRect r, NSInteger o);   // portrait panel points -> UI points (accessibility frames)
CGPoint cu_ui_to_unit(CGPoint p, NSInteger o);   // UI point -> 0..1 on the native portrait panel
uint32_t *cu_capture(CGRect region, double scale, size_t *w, size_t *h, NSString **err);   // BGRA, to be freed
// region in UI points, CGRectNull = all
NSData *cu_capture_jpeg(CGRect region, double scale, double quality, CGSize *outPx, NSString **err);
BOOL cu_locked(void);
BOOL cu_screen_on(void);
NSString *cu_front_bid(void);
NSArray<NSString *> *cu_visible_bids(void);   // every app on screen, Split View and Slide Over included; nil = unknown
BOOL cu_terminal_visible(void);
void cu_tell(const char *name, uint64_t state);   // Darwin notification with a state value
void cu_stay_awake(void);   // like a touch: restarts the auto-lock timer, never wakes a dark screen

// ax.m
@interface CUElement : NSObject
@property (nonatomic) int index;
@property (nonatomic, copy) NSString *role, *label, *value, *ident, *app;
@property (nonatomic) CGRect frame;
@property (nonatomic) BOOL enabled, selected, secure, editing;
@end
BOOL cu_ax_enable(BOOL on);   // automation accessibility: on while controlling, restored after
NSArray<CUElement *> *cu_ax_elements(BOOL keyboardKeys, BOOL *keyboardUp, NSString **err);
BOOL cu_ax_can_type(NSString **err);               // a text field has focus and is not a password field
BOOL cu_ax_type(NSString *text, NSString **err);   // any Unicode, no keyboard layout, no clipboard

// hid.m
typedef enum { CU_OK = 0, CU_STOPPED, CU_LOCKED, CU_CANCELLED, CU_TERMINAL, CU_FAILED } cu_result;
extern atomic_bool g_cu_cancel;   // MCP cancel notification
BOOL cu_stopped(void);
cu_result cu_input_gate(void);   // asked before every gesture, key and text
cu_result cu_tap(CGPoint p, int count, double holdMs);
cu_result cu_swipe(CGPoint a, CGPoint b, double ms, BOOL fling);
cu_result cu_key(uint32_t page, uint32_t usage, const uint32_t *mods, int nmods, double holdMs);
cu_result cu_keys(NSString *combo, NSString **err);   // "cmd+a", "return", "home"
// Both volume buttons = stop, hold both = allow again.
BOOL cu_killswitch_start(void (^onStop)(void), void (^onAllow)(void));
NSString *cu_hid_services(void);

// apps.m
NSArray<NSDictionary *> *cu_apps(void);   // bid, name, system
NSString *cu_resolve_app(NSString *query, NSArray<NSString *> **candidates);
BOOL cu_open_app(NSString *bid, NSString **err);
BOOL cu_open_url(NSString *url, NSString **err);

// button.m
#define CU_PAUSE_NOTE "dev.kemik.ipadcc.rec.pause"   // speech, then a moment of quiet
#define CU_OFF_NOTE "dev.kemik.ipadcc.off"           // "ipadcu off" ran: servers of that user end
// Height of NewTerm's key rows plus the on-screen keyboard, from the bottom of the screen.
#define CU_KEYS_PORTRAIT 370.0
#define CU_KEYS_LANDSCAPE 455.0
#define CU_PROMPT 190.0              // Claude Code's prompt and status lines above them
int cu_button_join(pid_t session);   // called by the claude command: tells the keeper about a session
BOOL cu_keeper_runs(void);
int cu_button_main(void);
int cu_button_status(void);
int cu_button_restart(void);

// gold.m
int cu_gold_main(NSArray<NSString *> *args);   // the border for work from the server

// setup.m
int cu_setup_main(NSArray<NSString *> *args);
BOOL cu_control_on(void);   // the owner has turned screen control on
extern NSString *const kOffMsg;
NSString *cu_voice_mode(BOOL *autoSend);   // "hold", "tap", nil = off; from Claude Code's settings.json

// mcp.m, main.m
NSDictionary *cu_prefs(void);   // button, everywhere, portrait, landscape
void cu_set_pref(NSString *key, id value);
int cu_mcp_main(void);
void cu_log(NSString *fmt, ...) NS_FORMAT_FUNCTION(1, 2);
