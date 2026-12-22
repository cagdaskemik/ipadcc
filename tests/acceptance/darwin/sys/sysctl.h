// The few Darwin calls tools/delivery/sampler.c makes, so that its terminal handling can be tested on Linux.
#pragma once
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#define RUSAGE_INFO_V4 4
typedef void *rusage_info_t;
struct rusage_info_v4 { uint64_t ri_phys_footprint, ri_resident_size, ri_user_time, ri_system_time; };
#define proc_pid_rusage(...) proc_pid_rusage_(__VA_ARGS__)
#define execvp(...) execvp_(__VA_ARGS__)
int execvp_(const char *file, char *const argv[]);
#define proc_listchildpids(...) proc_listchildpids_(__VA_ARGS__)
static inline int sysctlbyname(const char *name, void *out, size_t *n, void *in, size_t inn) {
  (void)in; (void)inn;
  const char *v = !strcmp(name, "hw.machine") ? getenv("FAKE_DEVICE") : !strcmp(name, "kern.osproductversion") ? getenv("FAKE_IOS") : NULL;
  if (!v || strlen(v) + 1 > *n) return -1;
  memcpy(out, v, strlen(v) + 1);
  return 0;
}
