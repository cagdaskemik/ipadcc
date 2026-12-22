// Items are generic passwords in an access group of their own. A program gets into it by being signed with
// deb/security.plist.
//
// AfterFirstUnlock: a session keeps working while the iPad is locked. Only between a restart and the first unlock the
// item can't be read. ThisDeviceOnly: it does not move to another device with a backup.
#include "keychain.h"

#include <Security/Security.h>
#include <stdlib.h>
#include <string.h>

#define GROUP CFSTR("dev.kemik.claude-code")

static CFMutableDictionaryRef dictionary(void) {
  return CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
}

// NULL if a name is not UTF-8.
static CFMutableDictionaryRef item(const char *account, const char *service) {
  CFStringRef a = CFStringCreateWithCString(NULL, account, kCFStringEncodingUTF8);
  CFStringRef s = CFStringCreateWithCString(NULL, service, kCFStringEncodingUTF8);
  CFMutableDictionaryRef q = a && s ? dictionary() : NULL;
  if (q) {
    CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(q, kSecAttrAccessGroup, GROUP);
    CFDictionarySetValue(q, kSecAttrAccount, a);
    CFDictionarySetValue(q, kSecAttrService, s);
  }
  if (a) CFRelease(a);
  if (s) CFRelease(s);
  return q;
}

int keychain_read(const char *account, const char *service, char **data, size_t *size, double *changed) {
  CFMutableDictionaryRef q = item(account, service);
  if (!q) return errSecParam;
  CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
  CFDictionarySetValue(q, kSecReturnAttributes, kCFBooleanTrue);
  CFTypeRef found = NULL;
  OSStatus status = SecItemCopyMatching(q, &found);
  CFRelease(q);
  if (status) return status;
  CFDataRef value = CFDictionaryGetValue(found, kSecValueData);
  CFDateRef date = CFDictionaryGetValue(found, kSecAttrModificationDate);
  *size = value ? (size_t)CFDataGetLength(value) : 0;
  *changed = date ? CFDateGetAbsoluteTime(date) + kCFAbsoluteTimeIntervalSince1970 : 0;
  *data = malloc(*size + 1);
  if (*data && *size) memcpy(*data, CFDataGetBytePtr(value), *size);
  CFRelease(found);
  return *data ? 0 : errSecAllocate;
}

int keychain_write(const char *account, const char *service, const char *data, size_t size) {
  CFMutableDictionaryRef q = item(account, service), new = dictionary();
  CFDataRef value = CFDataCreate(NULL, (const UInt8 *)data, (CFIndex)size);
  OSStatus status = errSecParam;
  if (q && new && value) {
    CFDictionarySetValue(new, kSecValueData, value);
    CFDictionarySetValue(new, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
    status = SecItemUpdate(q, new);
    if (status == errSecItemNotFound) {
      CFMutableDictionaryRef all = CFDictionaryCreateMutableCopy(NULL, 0, q);
      CFDictionarySetValue(all, kSecValueData, value);
      CFDictionarySetValue(all, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
      status = SecItemAdd(all, NULL);
      CFRelease(all);
      if (status == errSecDuplicateItem) status = SecItemUpdate(q, new);  // another process was faster
    }
  }
  if (q) CFRelease(q);
  if (new) CFRelease(new);
  if (value) CFRelease(value);
  return status;
}

int keychain_delete(const char *account, const char *service) {
  CFMutableDictionaryRef q = item(account, service);
  if (!q) return errSecParam;
  OSStatus status = SecItemDelete(q);
  CFRelease(q);
  return status;
}
