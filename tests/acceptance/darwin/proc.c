#include "sys/sysctl.h"
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#undef execvp

int proc_pid_rusage_(int pid, int flavor, rusage_info_t *out) {
  (void)pid; (void)flavor;
  memset(out, 0, sizeof(struct rusage_info_v4));
  return 0;
}
int proc_listchildpids_(pid_t pid, void *out, int size) { (void)pid; (void)out; (void)size; return 0; }

// On the iPad a program signed like the sampler gets EPERM when it starts a #! script itself.
int execvp_(const char *file, char *const argv[]) {
  char head[2] = "";
  int fd = open(file, O_RDONLY);
  if (fd >= 0) {
    ssize_t n = read(fd, head, 2);
    close(fd);
    if (n == 2 && head[0] == '#' && head[1] == '!') { errno = EPERM; return -1; }
  }
  return execvp(file, argv);
}
