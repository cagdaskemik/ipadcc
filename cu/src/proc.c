#include "proc.h"
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/time.h>

int cu_find(const char *name, bool (*want)(pid_t, pid_t, dev_t), pid_t *out, int max) {
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0}, n = 0;
    size_t len = 0;
    if (sysctl(mib, 4, NULL, &len, NULL, 0)) return 0;
    len += len / 8;
    struct kinfo_proc *k = malloc(len);
    if (k && !sysctl(mib, 4, k, &len, NULL, 0))
        for (size_t i = 0; i < len / sizeof *k && n < max; i++)
            if (!strcmp(k[i].kp_proc.p_comm, name) && k[i].kp_proc.p_stat != SZOMB &&
                (!want || want(k[i].kp_proc.p_pid, k[i].kp_eproc.e_ppid, k[i].kp_eproc.e_tdev)))
                out[n++] = k[i].kp_proc.p_pid;
    free(k);
    return n;
}

static bool one(pid_t pid, struct kinfo_proc *k) {
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    size_t len = sizeof *k;
    return pid > 0 && !sysctl(mib, 4, k, &len, NULL, 0) && len == sizeof *k && k->kp_proc.p_stat != SZOMB;
}

bool cu_is(pid_t pid, const char *name) {
    struct kinfo_proc k;
    return one(pid, &k) && !strcmp(k.kp_proc.p_comm, name);
}

extern int proc_pidpath(int pid, void *buffer, uint32_t size);
bool cu_path(pid_t pid, char *out, size_t size) { return proc_pidpath(pid, out, (uint32_t)size) > 0; }

double cu_age(pid_t pid) {
    struct kinfo_proc k;
    struct timeval now;
    if (!one(pid, &k)) return -1;
    gettimeofday(&now, NULL);
    double s = (double)(now.tv_sec - k.kp_proc.p_starttime.tv_sec) +
               (now.tv_usec - k.kp_proc.p_starttime.tv_usec) / 1e6;
    return s < 0 ? 1e6 : s;   // the clock was set back
}
