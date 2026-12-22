// Stand-in for the macOS `security` command, for Claude Code only. iOS has no such command, and Claude Code keeps its
// login through it. Items are in the iOS keychain, see keychain.c.
//
//   security -i                      read commands from stdin, one per line
//   security add-generic-password -U -a ACCOUNT -s SERVICE -X HEX
//   security find-generic-password -a ACCOUNT -s SERVICE [-w]
//   security delete-generic-password -a ACCOUNT -s SERVICE
//   security show-keychain-info      asks whether the keychain is locked; always 0, a locked one shows when it is used
//
// Anything else is an error. A message never repeats the input, because the input can hold the login.
// Exit, as on macOS: 0 done, 1 output error, 2 not understood, 36 keychain can't be used, 44 no such item, 45 item exists.
//
// Older releases kept each item in a file, $HOME/.claude/.keychain/<hex of account, 0x1f, service>. Every command that
// uses items first moves such files into the keychain.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include "keychain.h"

enum { OUTPUT_ERROR = 1, BAD_INPUT = 2, NO_KEYCHAIN = 36, NOT_FOUND = 44, EXISTS = 45, MAX_WORDS = 16 };

static int fail(int code, const char *why) {
  fprintf(stderr, "security: %s\n", why);
  return code;
}

// The last sentence is what macOS says about a locked keychain, and Claude Code looks for it. After other errors Claude
// Code writes the login to a plain file, ~/.claude/.credentials.json.
static int unusable(const char *why) {
  fprintf(stderr, "security: %s. User interaction is not allowed.\n", why);
  return NO_KEYCHAIN;
}

static int keychain_error(int status) {
  char why[80];
  if (status == KEYCHAIN_NOT_FOUND)
    return fail(NOT_FOUND, "SecKeychainSearchCopyNext: The specified item could not be found in the keychain.");
  if (status == KEYCHAIN_LOCKED)
    return unusable("After a restart, the iOS keychain is locked until the iPad is unlocked once");
  if (status == KEYCHAIN_NOT_ENTITLED) return unusable("iOS does not let this program use the keychain (error -34018)");
  snprintf(why, sizeof why, "The iOS keychain failed with error %d", status);
  return unusable(why);
}

static int nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

// Decodes in place. Returns the number of bytes, 0 if the text is empty or not hex.
static size_t unhex(char *text) {
  size_t n = strlen(text);
  if (n % 2) return 0;
  for (size_t i = 0; i < n; i += 2) {
    int hi = nibble(text[i]), lo = nibble(text[i + 1]);
    if (hi < 0 || lo < 0) return 0;
    text[i / 2] = (char)(hi << 4 | lo);
  }
  return n / 2;
}

#define CANNOT_DELETE "Cannot delete an old login file in ~/.claude/.keychain"

static char *read_file(int fd, size_t size) {
  char *data = malloc(size + 1);
  size_t have = 0;
  while (data && have < size) {
    ssize_t n = read(fd, data + have, size - have);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      free(data);
      return NULL;
    }
    have += (size_t)n;
  }
  return data;
}

// Moves one file into the keychain. It is deleted only after the keychain has given back the same bytes.
// If the item is there already, the newer one wins: an older release that is installed again makes a new file.
static int move_file(int dir, const char *file, const char *account, const char *service) {
  struct stat st;
  int fd = openat(dir, file, O_RDONLY | O_NOFOLLOW);
  char *old = fd >= 0 && fstat(fd, &st) == 0 ? read_file(fd, (size_t)st.st_size) : NULL;
  if (fd >= 0) close(fd);
  if (!old) return unusable("Cannot read the old login file in ~/.claude/.keychain");

  if (!st.st_size) {  // holds nothing
    free(old);
    return unlinkat(dir, file, 0) ? unusable(CANNOT_DELETE) : 0;
  }
  char *kept = NULL;
  size_t size = 0, old_size = (size_t)st.st_size;
  double changed = 0;
  int status = keychain_read(account, service, &kept, &size, &changed), same = 0;
  if (status == KEYCHAIN_NOT_FOUND || (!status && changed < (double)st.st_mtime)) {
    free(kept);
    kept = NULL;
    status = keychain_write(account, service, old, old_size);
    same = !status && !keychain_read(account, service, &kept, &size, &changed) && size == old_size &&
           !memcmp(kept, old, size);
  } else {
    same = !status;
  }
  free(kept);
  free(old);
  if (status) return keychain_error(status);
  if (!same) return unusable("The iOS keychain did not give back what was stored. The old login file is kept");
  if (unlinkat(dir, file, 0)) return unusable(CANNOT_DELETE);
  return 0;
}

static int move_files(void) {
  const char *home = getenv("HOME");
  char path[PATH_MAX];
  int n = snprintf(path, sizeof path, "%s/.claude/.keychain", home && *home ? home : "/var/jb/var/mobile");
  if (n < 0 || (size_t)n >= sizeof path) return unusable("HOME is too long");
  DIR *dir = opendir(path);
  if (!dir) return errno == ENOENT ? 0 : unusable("Cannot open the old login folder ~/.claude/.keychain");
  while (flock(dirfd(dir), LOCK_EX) && errno == EINTR);  // Claude Code can start several of us at once
  int status = 0, moved;
  do {  // again from the start, because deleting can make readdir skip an entry
    moved = 0;
    rewinddir(dir);
    for (struct dirent *e; !status && (e = readdir(dir));) {
      struct stat st;
      if (fstatat(dirfd(dir), e->d_name, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode)) continue;
      if (!strncmp(e->d_name, ".new-", 5)) {  // left by a write that was interrupted
        if (unlinkat(dirfd(dir), e->d_name, 0)) status = unusable(CANNOT_DELETE);
        continue;
      }
      char name[sizeof e->d_name];
      strcpy(name, e->d_name);
      size_t size = unhex(name);
      char *service = size ? memchr(name, 0x1f, size) : NULL;
      if (!service || memchr(name, 0, size)) continue;
      name[size] = 0;
      *service++ = 0;
      if (!*name || !*service) continue;
      status = move_file(dirfd(dir), e->d_name, name, service);
      moved = 1;
    }
  } while (!status && moved);
  closedir(dir);
  if (!status) rmdir(path);  // stays if something else is in it
  return status;
}

static int add(const char *account, const char *service, int update, const char *secret, size_t size) {
  char *data = NULL;
  double changed;
  size_t old_size;
  if (!update) {
    int status = keychain_read(account, service, &data, &old_size, &changed);
    free(data);
    if (!status) return fail(EXISTS, "The specified item already exists in the keychain.");
    if (status != KEYCHAIN_NOT_FOUND) return keychain_error(status);
  }
  int status = keychain_write(account, service, secret, size);
  return status ? keychain_error(status) : 0;
}

static int find(const char *account, const char *service, int print_secret) {
  char *data = NULL;
  size_t size;
  double changed;
  int status = keychain_read(account, service, &data, &size, &changed);
  if (status) return keychain_error(status);
  if (print_secret) {
    fwrite(data, 1, size, stdout);
    putchar('\n');
  } else {
    puts("class: \"genp\"");
  }
  free(data);
  return fflush(stdout) || ferror(stdout) ? fail(OUTPUT_ERROR, "cannot write the answer") : 0;
}

static int run(int argc, char **argv) {
  if (argc < 1) return fail(BAD_INPUT, "no command");
  if (argc == 1 && !strcmp(argv[0], "show-keychain-info")) return 0;
  int adding = !strcmp(argv[0], "add-generic-password"), finding = !strcmp(argv[0], "find-generic-password");
  if (!adding && !finding && strcmp(argv[0], "delete-generic-password")) return fail(BAD_INPUT, "unknown command");
  char *account = NULL, *service = NULL, *hex = NULL;
  int update = 0, print_secret = 0;
  for (int i = 1; i < argc; i++) {
    char **value = !strcmp(argv[i], "-a") ? &account : !strcmp(argv[i], "-s") ? &service
                 : adding && !strcmp(argv[i], "-X") ? &hex : NULL;
    if (value) {
      if (*value || i + 1 == argc) return fail(BAD_INPUT, "option repeated or without a value");
      *value = argv[++i];
    } else if (adding && !strcmp(argv[i], "-U")) {
      update = 1;
    } else if (finding && !strcmp(argv[i], "-w")) {
      print_secret = 1;
    } else {
      return fail(BAD_INPUT, "unknown option");
    }
  }
  if (!account || !*account || !service || !*service) return fail(BAD_INPUT, "account and service are required");
  size_t size = hex ? unhex(hex) : 0;
  if (adding && !size) return fail(BAD_INPUT, "-X needs a value in hex");
  int status = move_files();
  if (status) return status;
  if (adding) return add(account, service, update, hex, size);
  if (finding) return find(account, service, print_secret);
  status = keychain_delete(account, service);
  if (status) return keychain_error(status);
  puts("password has been deleted.");
  return 0;
}

// Claude Code sends lines like: add-generic-password -U -a "mobile" -s "Claude Code-credentials" -X "7b7d"
// A line that was cut off lacks the last quote, so half a login is never stored.
// Words are separated by spaces. A word is bare (letters, digits, '-') or fully inside double quotes. Everything between the
// quotes is taken as it is, except a backslash, which macOS reads as an escape and Claude Code never sends.
static int split(char *line, char **words) {
  int n = 0;
  for (char *p = line; *p;) {
    if (*p == ' ') { p++; continue; }
    if (n == MAX_WORDS) return -1;
    char *end;
    if (*p == '"') {
      words[n++] = ++p;
      end = p + strcspn(p, "\"\\");
      if (*end != '"') return -1;
      *end++ = 0;
      if (*end && *end != ' ') return -1;
    } else {
      words[n++] = p;
      end = p + strspn(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-");
      if (end == p || (*end && *end != ' ')) return -1;
    }
    if (!*end) break;
    *end = 0;
    p = end + 1;
  }
  return n;
}

static int interactive(void) {
  char *line = NULL, *words[MAX_WORDS];
  size_t size = 0;
  ssize_t n;
  int commands = 0;
  while ((n = getline(&line, &size, stdin)) > 0) {
    if (strlen(line) != (size_t)n) return fail(BAD_INPUT, "cannot parse the line");
    if (line[n - 1] == '\n') line[n - 1] = 0;
    int count = split(line, words);
    if (count < 0) return fail(BAD_INPUT, "cannot parse the line");
    if (!count) continue;
    int status = run(count, words);
    if (status) return status;
    commands++;
  }
  return commands ? 0 : fail(BAD_INPUT, "no command");
}

int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "-i")) return interactive();
  return run(argc - 1, argv + 1);
}
