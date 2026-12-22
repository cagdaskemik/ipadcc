// The part of the IOKit HID event API used here, with the signatures of iOS 14+ (Theos ships the 2010 headers).
#import <CoreFoundation/CoreFoundation.h>
#include <stdint.h>

typedef struct __IOHIDEvent *IOHIDEventRef;
typedef struct __IOHIDEventSystemClient *IOHIDEventSystemClientRef;
typedef struct __IOHIDServiceClient *IOHIDServiceClientRef;
typedef double IOHIDFloat;

enum { kIOHIDEventTypeKeyboard = 3, kIOHIDEventTypeDigitizer = 11 };
enum { kDigitizerHand = 0x23 };
enum { kMaskRange = 1, kMaskTouch = 2, kMaskPosition = 4 };
enum {
    kFieldIsBuiltIn = 4,
    kFieldKeyPage = 0x30000,
    kFieldKeyUsage,
    kFieldKeyDown,
    kFieldDigiMajorRadius = 0xB0014,
    kFieldDigiMinorRadius = 0xB0015,
    kFieldDigiDisplayIntegrated = 0xB0019,
};

IOHIDEventRef IOHIDEventCreateDigitizerEvent(CFAllocatorRef a, uint64_t ts, uint32_t transducer, uint32_t index,
                                             uint32_t identity, uint32_t mask, uint32_t buttons, IOHIDFloat x,
                                             IOHIDFloat y, IOHIDFloat z, IOHIDFloat tip, IOHIDFloat barrel,
                                             Boolean range, Boolean touch, uint32_t opts);
IOHIDEventRef IOHIDEventCreateDigitizerFingerEvent(CFAllocatorRef a, uint64_t ts, uint32_t index, uint32_t identity,
                                                   uint32_t mask, IOHIDFloat x, IOHIDFloat y, IOHIDFloat z,
                                                   IOHIDFloat tip, IOHIDFloat twist, Boolean range, Boolean touch,
                                                   uint32_t opts);
IOHIDEventRef IOHIDEventCreateKeyboardEvent(CFAllocatorRef a, uint64_t ts, uint32_t page, uint32_t usage, Boolean down,
                                            uint32_t opts);
void IOHIDEventAppendEvent(IOHIDEventRef parent, IOHIDEventRef child, uint32_t opts);
void IOHIDEventSetIntegerValue(IOHIDEventRef e, uint32_t field, CFIndex v);
void IOHIDEventSetFloatValue(IOHIDEventRef e, uint32_t field, IOHIDFloat v);
CFIndex IOHIDEventGetIntegerValue(IOHIDEventRef e, uint32_t field);
uint32_t IOHIDEventGetType(IOHIDEventRef e);
void IOHIDEventSetSenderID(IOHIDEventRef e, uint64_t id);
uint64_t IOHIDEventGetSenderID(IOHIDEventRef e);

typedef void (*IOHIDEventSystemClientEventCallback)(void *target, void *refcon, void *service, IOHIDEventRef e);
IOHIDEventSystemClientRef IOHIDEventSystemClientCreate(CFAllocatorRef a);
IOHIDEventSystemClientRef IOHIDEventSystemClientCreateWithType(CFAllocatorRef a, int type, CFDictionaryRef attrs);
void IOHIDEventSystemClientDispatchEvent(IOHIDEventSystemClientRef c, IOHIDEventRef e);
void IOHIDEventSystemClientSetMatching(IOHIDEventSystemClientRef c, CFDictionaryRef m);
void IOHIDEventSystemClientRegisterEventCallback(IOHIDEventSystemClientRef c, IOHIDEventSystemClientEventCallback cb,
                                                 void *t, void *r);
void IOHIDEventSystemClientScheduleWithRunLoop(IOHIDEventSystemClientRef c, CFRunLoopRef rl, CFStringRef mode);
CFArrayRef IOHIDEventSystemClientCopyServices(IOHIDEventSystemClientRef c);
CFTypeRef IOHIDServiceClientCopyProperty(IOHIDServiceClientRef s, CFStringRef k);
CFTypeRef IOHIDServiceClientGetRegistryID(IOHIDServiceClientRef s);
