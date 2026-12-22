// ipadcc-sample: run one workload on the iPad and record process telemetry.
// Built, signed and copied to the iPad by tools/devtest.sh.
//
// usage: ipadcc-sample -o OUT.jsonl [-t CAP_S] [-w WARN_MB] [-m ABORT_MB] [-P]
//                      [-x PROMPT_MARK] [-i IDLE_S] [-k KEYS] [-r COLSxROWS] -- cmd args...
//   -t  wall-clock cap (default 60 s), then SIGTERM, 3 s later SIGKILL (reason "cap")
//   -w  footprint warning (default 512 MiB), -m combined footprint abort (default 768 MiB, reason "abort_mem")
//   -P  run under a PTY. Output is scanned for PROMPT_MARK (plain substring) and counted, never stored.
//       After the mark (or the first output if there is no mark) wait IDLE_S, optionally resize once to
//       COLSxROWS, then write KEYS (\r \n \e \t escapes) and wait for exit. A terminal that never shows
//       the mark never gets the keys, so it ends at the cap.
//   Rows (JSONL, v=1): start (with device model and iOS version), sample (1 s), phase, end.
//   No transcript, env or argv beyond argv[0] basename.
// Exit: child's exit code, 128+signal if signaled, 124 on cap, 125 on memory abort, 126/127 exec failures.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <util.h>

int proc_pid_rusage(int pid, int flavor, rusage_info_t *buffer);
int proc_listchildpids(pid_t ppid, void *buffer, int buffersize);

static FILE *out;
static uint64_t t0;
static uint64_t now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
// Pressure level (1 normal, 2 warn, 4 critical) when readable; otherwise 1000 + kern.memorystatus_level
// (percent of memory available, readable by mobile). -1 if neither is readable.
static int pressure(void) {
  int v = -1; size_t n = sizeof v;
  if (sysctlbyname("kern.memorystatus_vm_pressure_level", &v, &n, 0, 0) == 0) return v;
  n = sizeof v;
  if (sysctlbyname("kern.memorystatus_level", &v, &n, 0, 0) == 0) return 1000 + v;
  return -1;
}
static const char *sysstr(const char *name, char *buf, size_t n) {
  if (sysctlbyname(name, buf, &n, 0, 0) != 0) return "";
  return buf;
}
static int critical(int p) { return (p >= 4 && p < 1000) || (p >= 1000 && p <= 1005); }
struct use { uint64_t fp, rss, ut, st; };
static int usage_of(pid_t p, struct use *u) {
  struct rusage_info_v4 ri;
  if (proc_pid_rusage(p, RUSAGE_INFO_V4, (rusage_info_t *)&ri) != 0) return -1;
  u->fp = ri.ri_phys_footprint; u->rss = ri.ri_resident_size;
  u->ut = ri.ri_user_time; u->st = ri.ri_system_time;  // mach absolute units; converted by reader
  return 0;
}
// sum footprint of descendants (depth-limited)
static uint64_t kids_fp(pid_t p, int depth, int *nk) {
  pid_t buf[64]; uint64_t s = 0;
  if (depth > 4) return 0;
  int n = proc_listchildpids(p, buf, sizeof buf);
  if (n <= 0) return 0;
  if (n > 64) n = 64;
  for (int i = 0; i < n; i++) {
    struct use u;
    if (buf[i] > 0 && usage_of(buf[i], &u) == 0) { s += u.fp; (*nk)++; }
    if (buf[i] > 0) s += kids_fp(buf[i], depth + 1, nk);
  }
  return s;
}
static void unesc(char *s) {
  char *d = s;
  for (; *s; s++) {
    if (*s == '\\' && s[1]) {
      s++;
      *d++ = *s == 'r' ? '\r' : *s == 'n' ? '\n' : *s == 'e' ? 27 : *s == 't' ? '\t' : *s;
    } else *d++ = *s;
  }
  *d = 0;
}
static void phase(const char *name) {
  fprintf(out, "{\"v\":1,\"type\":\"phase\",\"name\":\"%s\",\"elapsed_ms\":%llu}\n", name, (unsigned long long)(now_ms() - t0));
  fflush(out);
}

int main(int argc, char **argv) {
  const char *outp = 0, *mark = 0; char *keys = 0;
  int cap = 60, warn_mb = 512, abort_mb = 768, use_pty = 0, idle = 0, cols = 0, rows = 0, c;
  while ((c = getopt(argc, argv, "o:t:w:m:Px:i:k:r:")) != -1) {
    switch (c) {
      case 'o': outp = optarg; break;
      case 't': cap = atoi(optarg); break;
      case 'w': warn_mb = atoi(optarg); break;
      case 'm': abort_mb = atoi(optarg); break;
      case 'P': use_pty = 1; break;
      case 'x': mark = optarg; break;
      case 'i': idle = atoi(optarg); break;
      case 'k': keys = strdup(optarg); unesc(keys); break;
      case 'r': if (sscanf(optarg, "%dx%d", &cols, &rows) != 2) cols = rows = 0; break;
      default: return 64;
    }
  }
  if (!outp || optind >= argc || cap <= 0) { fprintf(stderr, "usage: ipadcc-sample -o OUT [-t s] [-P ...] -- cmd\n"); return 64; }
  int ofd = open(outp, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (ofd < 0 || !(out = fdopen(ofd, "w"))) { perror("ipadcc-sample: output"); return 73; }
  char **cmd = argv + optind;
  const char *base = strrchr(cmd[0], '/'); base = base ? base + 1 : cmd[0];
  const char *mode = getenv("IPADCC_RUN_MODE");
  int mfd = -1; pid_t pid;
  int errpipe[2]; if (pipe(errpipe) != 0) return 71;
  fcntl(errpipe[1], F_SETFD, FD_CLOEXEC);
  t0 = now_ms();
  if (use_pty) {
    struct winsize ws = {.ws_row = 40, .ws_col = 120};
    pid = forkpty(&mfd, 0, 0, &ws);
  } else {
    pid = fork();
  }
  if (pid < 0) { perror("ipadcc-sample: fork"); return 71; }
  if (pid == 0) {
    close(errpipe[0]);
    if (!use_pty) setpgid(0, 0);
    execvp(cmd[0], cmd);
    int e = errno; write(errpipe[1], &e, sizeof e);
    _exit(e == ENOENT ? 127 : 126);
  }
  close(errpipe[1]);
  if (!use_pty) setpgid(pid, pid);
  int eno = 0;
  if (read(errpipe[0], &eno, sizeof eno) == sizeof eno) {
    fprintf(out, "{\"v\":1,\"type\":\"end\",\"cmd\":\"%s\",\"reason\":\"exec_failed\",\"errno\":%d}\n", base, eno);
    fclose(out); waitpid(pid, 0, 0); return eno == ENOENT ? 127 : 126;
  }
  close(errpipe[0]);
  char model[64] = "", os[64] = "";
  fprintf(out, "{\"v\":1,\"type\":\"start\",\"device\":\"%s\",\"os\":\"%s\",\"pid\":%d,\"cmd\":\"%s\",\"mode\":\"%s\",\"pty\":%d,\"cap_s\":%d,\"warn_mb\":%d,\"abort_mb\":%d,\"pressure\":%d}\n",
          sysstr("hw.machine", model, sizeof model), sysstr("kern.osproductversion", os, sizeof os), pid, base, mode ? mode : "", use_pty, cap, warn_mb, abort_mb, pressure());
  fflush(out);

  uint64_t peak_fp = 0, peak_rss = 0, peak_comb = 0, last_ut = 0, last_st = 0, out_bytes = 0;
  uint64_t next = t0 + 100, mark_at = 0, keys_at = 0, kill_at = 0;
  int warned = 0, status = 0, done = 0, max_press = -1, resized = 0, keys_sent = 0;
  const char *reason = "exit";
  size_t ml = mark ? strlen(mark) : 0; size_t mpos = 0;
  while (!done) {
    uint64_t t = now_ms();
    int timeout = (int)(next > t ? next - t : 0);
    if (use_pty && mfd >= 0) {
      struct pollfd pf = {.fd = mfd, .events = POLLIN};
      if (poll(&pf, 1, timeout) > 0) {
        char buf[4096]; ssize_t n = read(mfd, buf, sizeof buf);
        if (n > 0) {
          out_bytes += n;
          if (out_bytes == (uint64_t)n) {
            phase("first_output");
            if (!ml) keys_at = now_ms() + (uint64_t)idle * 1000;
          }
          if (!mark_at && ml) {
            for (ssize_t i = 0; i < n && !mark_at; i++) {
              mpos = (buf[i] == mark[mpos]) ? mpos + 1 : (buf[i] == mark[0] ? 1 : 0);
              if (mpos == ml) { mark_at = now_ms(); keys_at = mark_at + (uint64_t)idle * 1000; phase("prompt"); }
            }
          }
        } else if (n <= 0) { close(mfd); mfd = -1; }
      }
    } else if (timeout > 0) {
      usleep(timeout > 200 ? 200000 : timeout * 1000);
    }
    pid_t w = waitpid(pid, &status, WNOHANG);
    if (w == pid) { done = 1; break; }
    t = now_ms();
    if (use_pty && mfd >= 0 && keys_at && t >= keys_at && !keys_sent) {
      if (cols && rows && !resized) {
        struct winsize ws = {.ws_row = rows, .ws_col = cols}; ioctl(mfd, TIOCSWINSZ, &ws); resized = 1; phase("resize");
        keys_at = t + 2000; continue;
      }
      if (keys) { write(mfd, keys, strlen(keys)); phase("keys"); }
      keys_sent = 1;
    }
    if (t >= next) {
      next = (next < t0 + 1000) ? t0 + 1000 : next + 1000;
      struct use u = {0}; int nk = 0;
      int ok = usage_of(pid, &u) == 0;
      uint64_t kf = kids_fp(pid, 0, &nk);
      int p = pressure();
      if (p >= 0 && (max_press < 0 || (p < 1000 ? p > max_press : (max_press >= 1000 && p < max_press)))) max_press = p;
      if (ok) {
        if (u.fp > peak_fp) peak_fp = u.fp;
        if (u.rss > peak_rss) peak_rss = u.rss;
        if (u.fp + kf > peak_comb) peak_comb = u.fp + kf;
        fprintf(out, "{\"v\":1,\"type\":\"sample\",\"elapsed_ms\":%llu,\"pid\":%d,\"footprint\":%llu,\"rss\":%llu,\"kids\":%d,\"kids_footprint\":%llu,\"d_user\":%llu,\"d_sys\":%llu,\"pressure\":%d,\"out_bytes\":%llu}\n",
                (unsigned long long)(t - t0), pid, (unsigned long long)u.fp, (unsigned long long)u.rss, nk, (unsigned long long)kf,
                (unsigned long long)(u.ut - last_ut), (unsigned long long)(u.st - last_st), p, (unsigned long long)out_bytes);
        fflush(out);
        last_ut = u.ut; last_st = u.st;
        if (!warned && u.fp + kf >= (uint64_t)warn_mb << 20) { warned = 1; phase("mem_warn"); }
        if (!kill_at && u.fp + kf >= (uint64_t)abort_mb << 20) { reason = "abort_mem"; kill(use_pty ? pid : -pid, SIGTERM); kill_at = t + 3000; phase("abort_mem"); }
        if (!kill_at && critical(p)) { reason = "pressure"; kill(use_pty ? pid : -pid, SIGTERM); kill_at = t + 3000; phase("pressure_critical"); }
      }
    }
    if (!kill_at && t - t0 >= (uint64_t)cap * 1000) { reason = "cap"; kill(use_pty ? pid : -pid, SIGTERM); kill_at = t + 3000; phase("cap"); }
    if (kill_at && t >= kill_at) { kill(use_pty ? pid : -pid, SIGKILL); kill_at = UINT64_MAX; }
  }
  struct rusage ru; getrusage(RUSAGE_CHILDREN, &ru);
  int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1, sig = WIFSIGNALED(status) ? WTERMSIG(status) : 0;
  fprintf(out, "{\"v\":1,\"type\":\"end\",\"pid\":%d,\"reason\":\"%s\",\"exit\":%d,\"signal\":%d,\"elapsed_ms\":%llu,\"peak_footprint\":%llu,\"peak_rss\":%llu,\"peak_combined\":%llu,\"max_pressure\":%d,\"cpu_user_ms\":%ld,\"cpu_sys_ms\":%ld,\"maxrss_children\":%ld,\"out_bytes\":%llu,\"prompt_ms\":%lld}\n",
          pid, reason, code, sig, (unsigned long long)(now_ms() - t0), (unsigned long long)peak_fp, (unsigned long long)peak_rss,
          (unsigned long long)peak_comb, max_press, (long)(ru.ru_utime.tv_sec * 1000 + ru.ru_utime.tv_usec / 1000),
          (long)(ru.ru_stime.tv_sec * 1000 + ru.ru_stime.tv_usec / 1000), (long)ru.ru_maxrss, (unsigned long long)out_bytes,
          mark_at ? (long long)(mark_at - t0) : -1LL);
  fclose(out);
  if (!strcmp(reason, "cap")) return 124;
  if (!strcmp(reason, "abort_mem") || !strcmp(reason, "pressure")) return 125;
  return sig ? 128 + sig : code;
}
