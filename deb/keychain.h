// The keychain calls behind security.c. Each returns 0 or an error of the Security framework (SecBase.h).
#include <stddef.h>

enum { KEYCHAIN_NOT_FOUND = -25300, KEYCHAIN_LOCKED = -25308, KEYCHAIN_NOT_ENTITLED = -34018 };

// *data is for the caller to free. *changed is the time of the last write, in seconds since 1970.
int keychain_read(const char *account, const char *service, char **data, size_t *size, double *changed);
// Adds the item or replaces its data.
int keychain_write(const char *account, const char *service, const char *data, size_t size);
int keychain_delete(const char *account, const char *service);
