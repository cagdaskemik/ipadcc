// deb/keychain.h without a keychain, for the host tests: items are files in $FAKE_KEYCHAIN.
// FAKE_KEYCHAIN_ERROR=N makes every call fail with N, FAKE_KEYCHAIN_ERROR=garble stores something else than it was given.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../deb/keychain.h"

static int where(char *path, const char *account, const char *service) {
  const char *store = getenv("FAKE_KEYCHAIN"), *error = getenv("FAKE_KEYCHAIN_ERROR");
  if (!store) abort();
  char *at = path + sprintf(path, "%s/", store);
  for (const char *p = account; *p; p++) at += sprintf(at, "%02x", (unsigned char)*p);
  at += sprintf(at, "1f");
  for (const char *p = service; *p; p++) at += sprintf(at, "%02x", (unsigned char)*p);
  return error ? atoi(error) : 0;
}

int keychain_read(const char *account, const char *service, char **data, size_t *size, double *changed) {
  char path[4096];
  struct stat st;
  int error = where(path, account, service);
  if (error) return error;
  FILE *f = fopen(path, "r");
  if (!f) return KEYCHAIN_NOT_FOUND;
  fstat(fileno(f), &st);
  *size = (size_t)st.st_size;
  *changed = (double)st.st_mtime;
  *data = malloc(*size + 1);
  if (fread(*data, 1, *size, f) != *size) abort();
  fclose(f);
  return 0;
}

int keychain_write(const char *account, const char *service, const char *data, size_t size) {
  char path[4096], new[4200];
  int error = where(path, account, service);
  if (error) return error;
  snprintf(new, sizeof new, "%s/../new.%d", getenv("FAKE_KEYCHAIN"), (int)getpid());
  FILE *f = fopen(new, "w");
  if (!f || fwrite(data, 1, size, f) != size) abort();
  if (getenv("FAKE_KEYCHAIN_ERROR")) {
    rewind(f);
    fputc('?', f);
  }
  return fclose(f) || rename(new, path);
}

int keychain_delete(const char *account, const char *service) {
  char path[4096];
  int error = where(path, account, service);
  if (error) return error;
  return unlink(path) ? KEYCHAIN_NOT_FOUND : 0;
}
