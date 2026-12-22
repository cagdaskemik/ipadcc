// Looking at processes by name. Names, not pids alone: a pid is given to somebody else some day.
#include <stdbool.h>
#include <sys/types.h>
int cu_find(const char *name, bool (*want)(pid_t pid, pid_t parent, dev_t tty), pid_t *out,
            int max);   // NULL = all of that name
bool cu_is(pid_t pid, const char *name);
bool cu_path(pid_t pid, char *out, size_t size);   // its program
double cu_age(pid_t pid);                          // seconds, -1 = not there
