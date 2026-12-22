/* Semantic harness: ./semantic vectors.jsonl trap|static  → JSONL results on stdout, nonzero on any failure.
 *
 * One mode per invocation. Every vector row is a required case: a row without a built case fails.
 * trap   : the raw instruction word executes and must be emulated by the installed SIGILL handler (the shim).
 * static : the emitter-instantiated sequence executes (built by gen_cases.py --emitters).
 * Checks: all GPRs except x18 and the harness base register, SP, Q0-Q31, NZCV, FPCR, FPSR, continuation marker
 * (PC reached the next instruction), the 64-byte memory blob plus guard bytes, and the 128-byte red zone below SP
 * (and 128 bytes above). Omitted expectations mean unchanged. Threaded rows run `threads` x `repeat` with shared
 * memory and check final memory plus non-output registers. Baseline arm64 only; no LSE/atomics used here.
 */
#include <errno.h>
#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

struct hctx {
  uint64_t x[31];
  uint64_t sp;
  uint8_t q[32][16] __attribute__((aligned(16)));
  uint32_t nzcv, fpcr, fpsr, reached;
  uint64_t host_sp;
} __attribute__((aligned(16)));
_Static_assert(offsetof(struct hctx, sp) == 248, "sp");
_Static_assert(offsetof(struct hctx, q) == 256, "q");
_Static_assert(offsetof(struct hctx, nzcv) == 768, "nzcv");
_Static_assert(offsetof(struct hctx, reached) == 780, "reached");
_Static_assert(offsetof(struct hctx, host_sp) == 784, "host_sp");

typedef void (*thunk_t)(void *);
struct case_ent { const char *id; uint32_t word; int hr; thunk_t trap; thunk_t stat; const char *rule; };
typedef uint64_t (*litmus_t)(uint32_t *data, uint32_t *flag, uint32_t val);
struct litmus_ent { const char *id; uint32_t rword, wword; litmus_t rt, wt, rs, ws; const char *rule; };
#include "cases.inc"
#define NCASES (sizeof(CASES) / sizeof(CASES[0]))

/* ------------------------------------------------------------------ minimal JSON */
enum { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ };
typedef struct jv { int t; double num; char *str; int n; char **keys; struct jv *items; } jv;
static const char *jp;
static void jws(void) { while (*jp == ' ' || *jp == '\t' || *jp == '\r' || *jp == '\n') jp++; }
static int jparse(jv *v);
static char *jstr(void) {
  if (*jp != '"') return NULL;
  jp++;
  size_t cap = 32, n = 0; char *s = malloc(cap);
  while (*jp && *jp != '"') {
    char c = *jp++;
    if (c == '\\') { c = *jp++; if (c == 'n') c = '\n'; else if (c == 't') c = '\t'; else if (c == 'u') { jp += 4; c = '?'; } }
    if (n + 2 > cap) s = realloc(s, cap *= 2);
    s[n++] = c;
  }
  if (*jp != '"') { free(s); return NULL; }
  jp++; s[n] = 0; return s;
}
static int jparse(jv *v) {
  memset(v, 0, sizeof *v); jws();
  if (*jp == '{' || *jp == '[') {
    int obj = *jp == '{'; char close = obj ? '}' : ']';
    v->t = obj ? J_OBJ : J_ARR; jp++; jws();
    int cap = 0;
    if (*jp == close) { jp++; return 0; }
    for (;;) {
      if (v->n == cap) { cap = cap ? cap * 2 : 8; v->items = realloc(v->items, cap * sizeof(jv)); v->keys = realloc(v->keys, cap * sizeof(char *)); }
      v->keys[v->n] = NULL;
      if (obj) { jws(); if (!(v->keys[v->n] = jstr())) return -1; jws(); if (*jp++ != ':') return -1; }
      if (jparse(&v->items[v->n])) return -1;
      v->n++; jws();
      if (*jp == ',') { jp++; continue; }
      if (*jp == close) { jp++; return 0; }
      return -1;
    }
  }
  if (*jp == '"') { v->t = J_STR; v->str = jstr(); return v->str ? 0 : -1; }
  if (!strncmp(jp, "true", 4)) { v->t = J_BOOL; v->num = 1; jp += 4; return 0; }
  if (!strncmp(jp, "false", 5)) { v->t = J_BOOL; jp += 5; return 0; }
  if (!strncmp(jp, "null", 4)) { v->t = J_NULL; jp += 4; return 0; }
  char *e; v->t = J_NUM; v->num = strtod(jp, &e); if (e == jp) return -1; jp = e; return 0;
}
static jv *jget(jv *o, const char *k) {
  if (!o || o->t != J_OBJ) return NULL;
  for (int i = 0; i < o->n; i++) if (!strcmp(o->keys[i], k)) return &o->items[i];
  return NULL;
}
static void jfree(jv *v) {
  for (int i = 0; i < v->n; i++) { jfree(&v->items[i]); if (v->keys) free(v->keys[i]); }
  free(v->items); free(v->keys); free(v->str);
}

/* ------------------------------------------------------------------ helpers */
#define BUF 0x10000
#define MEMOFF 0x8000
#define SPOFF 0xC000
#define MEMWIN 128
#define DIFFMAX 12
struct diffs { int n; char s[DIFFMAX][160]; };
static void dadd(struct diffs *d, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
#include <stdarg.h>
static void dadd(struct diffs *d, const char *fmt, ...) {
  if (d->n >= DIFFMAX) { d->n = DIFFMAX; return; }
  va_list ap; va_start(ap, fmt); vsnprintf(d->s[d->n++], 160, fmt, ap); va_end(ap);
}
static int hexblob(const char *s, uint8_t *out, size_t max) {
  size_t n = strlen(s); if (n % 2 || n / 2 > max) return -1;
  for (size_t i = 0; i < n / 2; i++) { unsigned b; if (sscanf(s + 2 * i, "%2x", &b) != 1) return -1; out[i] = (uint8_t)b; }
  return (int)(n / 2);
}
/* "0x..", "mem+N", "mem-N", "sp+N", "sp-N" */
static int addrval(const char *s, uint64_t mem, uint64_t sp, uint64_t *out) {
  if (!strncmp(s, "0x", 2)) { *out = strtoull(s, NULL, 16); return 0; }
  uint64_t base; const char *p;
  if (!strncmp(s, "mem", 3)) { base = mem; p = s + 3; }
  else if (!strncmp(s, "sp", 2)) { base = sp; p = s + 2; }
  else return -1;
  if (!*p) { *out = base; return 0; }
  if (*p != '+' && *p != '-') return -1;
  *out = base + (uint64_t)strtoll(p, NULL, 10); return 0;
}
static uint8_t *xmap(void) {
  void *p = mmap(NULL, BUF, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (p == MAP_FAILED) { perror("mmap"); exit(3); }
  memset(p, 0xa5, BUF); return p;
}
static void seed(struct hctx *c) {
  memset(c, 0, sizeof *c);
  for (int i = 0; i < 31; i++) c->x[i] = 0xc0de000000000000ull | ((uint64_t)i << 32) | (0x1111u * (unsigned)i);
  for (int i = 0; i < 32; i++) for (int j = 0; j < 16; j++) c->q[i][j] = (uint8_t)(0x40 + i) ^ (uint8_t)(j * 0x11);
}

struct runctx {
  const struct case_ent *ce; thunk_t fn; struct hctx init; int repeat; uint8_t *stack;
  struct hctx out; int reached_fail;
};
static void *runner(void *arg) {
  struct runctx *r = arg;
  for (int i = 0; i < r->repeat; i++) {
    struct hctx c = r->init; c.reached = 1;
    r->fn(&c);
    if (c.reached) r->reached_fail++;
    r->out = c;
  }
  return NULL;
}

static int setup(jv *v, const struct case_ent *ce, uint8_t *membuf, uint8_t *stackbuf, struct hctx *c,
                 uint64_t *memaddr, struct diffs *d) {
  jv *ini = jget(v, "initial");
  uint64_t mem = (uint64_t)(membuf + MEMOFF);
  seed(c);
  c->sp = (uint64_t)(stackbuf + SPOFF);
  memset(membuf + MEMOFF, 0, 64);
  jv *t;
  if ((t = jget(ini, "sp")) && t->t == J_STR) {
    if (addrval(t->str, mem, c->sp, &c->sp)) { dadd(d, "bad initial sp"); return -1; }
  }
  if ((t = jget(ini, "mem")) && t->t == J_STR) {
    if (hexblob(t->str, membuf + MEMOFF, MEMWIN) < 0) { dadd(d, "bad initial mem"); return -1; }
  }
  if ((t = jget(ini, "x"))) for (int i = 0; i < t->n; i++) {
    int r = atoi(t->keys[i]);
    if (r < 0 || r > 30 || r == 18 || r == ce->hr) { dadd(d, "initial x%d not settable", r); return -1; }
    if (addrval(t->items[i].str, mem, c->sp, &c->x[r])) { dadd(d, "bad initial x%d", r); return -1; }
  }
  if ((t = jget(ini, "q"))) for (int i = 0; i < t->n; i++) {
    int r = atoi(t->keys[i]); uint8_t b[16];
    if (r < 0 || r > 31 || hexblob(t->items[i].str, b, 16) != 16) { dadd(d, "bad initial q%d", r); return -1; }
    memcpy(c->q[r], b, 16);
  }
  if ((t = jget(ini, "nzcv"))) c->nzcv = (uint32_t)strtoul(t->str, NULL, 16);
  if ((t = jget(ini, "fpcr"))) c->fpcr = (uint32_t)strtoul(t->str, NULL, 16);
  if ((t = jget(ini, "fpsr"))) c->fpsr = (uint32_t)strtoul(t->str, NULL, 16);
  c->x[ce->hr] = 0; /* thunk sets the base register itself */
  *memaddr = mem;
  return 0;
}

/* compare a guarded byte window [lo,hi) of the live buffer against want (same layout) */
static void cmpwin(struct diffs *d, const char *what, const uint8_t *live, const uint8_t *want, uint64_t lo,
                   uint64_t hi, uint64_t base) {
  for (uint64_t a = lo; a < hi; a++) {
    size_t o = (size_t)(a - base);
    if (live[o] != want[o]) {
      dadd(d, "%s byte %+lld: got %02x want %02x", what, (long long)(a - lo), live[o], want[o]);
      return;
    }
  }
}

static int run_case(jv *v, const struct case_ent *ce, int mode_static, struct diffs *d) {
  thunk_t fn = mode_static ? ce->stat : ce->trap;
  if (!fn) { dadd(d, "no %s sequence: %s", mode_static ? "static" : "trap", ce->rule); return 0; }
  uint8_t *membuf = xmap();
  int threads = 1, repeat = 1;
  jv *t;
  if ((t = jget(v, "threads"))) threads = (int)t->num;
  if ((t = jget(v, "repeat"))) repeat = (int)t->num;
  if (threads < 1 || threads > 16 || repeat < 1) { dadd(d, "bad threads/repeat"); return 0; }
  struct runctx rc[16];
  uint8_t *stacks[16];
  uint64_t mem = 0;
  for (int i = 0; i < threads; i++) {
    stacks[i] = xmap();
    memset(&rc[i], 0, sizeof rc[i]);
    rc[i].ce = ce; rc[i].fn = fn; rc[i].repeat = repeat; rc[i].stack = stacks[i];
    if (setup(v, ce, membuf, stacks[i], &rc[i].init, &mem, d)) return 0;
  }
  /* reference images of the buffers before the run */
  uint8_t *mem_want = malloc(BUF), *stk_want[16];
  memcpy(mem_want, membuf, BUF);
  for (int i = 0; i < threads; i++) { stk_want[i] = malloc(BUF); memcpy(stk_want[i], stacks[i], BUF); }
  jv *exp = jget(v, "expected");
  if ((t = jget(exp, "mem")) && t->t == J_STR) hexblob(t->str, mem_want + MEMOFF, MEMWIN);
  if (threads == 1) {
    runner(&rc[0]);
  } else {
    pthread_t th[16];
    for (int i = 0; i < threads; i++) pthread_create(&th[i], NULL, runner, &rc[i]);
    for (int i = 0; i < threads; i++) pthread_join(th[i], NULL);
  }
  /* outputs excluded for threaded protocols */
  int outmask[32] = {0};
  jv *proto = jget(v, "protocol"), *outs = jget(proto, "outputs");
  if (outs) for (int i = 0; i < outs->n; i++) { int r = (int)outs->items[i].num; if (r >= 0 && r < 32) outmask[r] = 1; }
  for (int ti = 0; ti < threads; ti++) {
    struct hctx *o = &rc[ti].out, *in = &rc[ti].init, want = *in;
    if (rc[ti].reached_fail) dadd(d, "thread %d: continuation marker not reached (%d)", ti, rc[ti].reached_fail);
    jv *ex;
    if ((ex = jget(exp, "x"))) for (int i = 0; i < ex->n; i++) {
      int r = atoi(ex->keys[i]);
      if (r >= 0 && r <= 30) addrval(ex->items[i].str, mem, in->sp, &want.x[r]);
    }
    if ((ex = jget(exp, "sp"))) addrval(ex->str, mem, in->sp, &want.sp);
    if ((ex = jget(exp, "q"))) for (int i = 0; i < ex->n; i++) {
      int r = atoi(ex->keys[i]); if (r >= 0 && r < 32) hexblob(ex->items[i].str, want.q[r], 16);
    }
    if ((ex = jget(exp, "nzcv"))) want.nzcv = (uint32_t)strtoul(ex->str, NULL, 16);
    if ((ex = jget(exp, "fpcr"))) want.fpcr = (uint32_t)strtoul(ex->str, NULL, 16);
    if ((ex = jget(exp, "fpsr"))) want.fpsr = (uint32_t)strtoul(ex->str, NULL, 16);
    for (int r = 0; r < 31; r++) {
      if (r == 18 || r == ce->hr || (threads > 1 && outmask[r])) continue;
      if (o->x[r] != want.x[r]) dadd(d, "t%d x%d: got 0x%016llx want 0x%016llx", ti, r,
                                     (unsigned long long)o->x[r], (unsigned long long)want.x[r]);
    }
    if (o->sp != want.sp) dadd(d, "t%d sp: got 0x%llx want 0x%llx", ti, (unsigned long long)o->sp, (unsigned long long)want.sp);
    for (int r = 0; r < 32; r++) if (memcmp(o->q[r], want.q[r], 16)) {
      char g[33], w[33];
      for (int j = 0; j < 16; j++) { sprintf(g + 2 * j, "%02x", o->q[r][j]); sprintf(w + 2 * j, "%02x", want.q[r][j]); }
      dadd(d, "t%d q%d: got %s want %s", ti, r, g, w);
    }
    if ((o->nzcv & 0xf0000000u) != (want.nzcv & 0xf0000000u)) dadd(d, "t%d nzcv: got 0x%08x want 0x%08x", ti, o->nzcv, want.nzcv);
    if (o->fpcr != want.fpcr) dadd(d, "t%d fpcr: got 0x%08x want 0x%08x", ti, o->fpcr, want.fpcr);
    if (o->fpsr != want.fpsr) dadd(d, "t%d fpsr: got 0x%08x want 0x%08x", ti, o->fpsr, want.fpsr);
    /* red zone + 128 above SP, in whichever buffer SP lives (stack buffers are per thread) */
    uint64_t sp = in->sp;
    uint8_t *sb = stacks[ti], *sw = stk_want[ti];
    if (sp >= (uint64_t)membuf && sp < (uint64_t)membuf + BUF) { sb = membuf; sw = mem_want; }
    if (sp - 128 >= (uint64_t)sb && sp + 128 <= (uint64_t)sb + BUF)
      cmpwin(d, "stack[sp-128..sp+128)", sb, sw, sp - 128, sp + 128, (uint64_t)sb);
    else dadd(d, "t%d sp outside harness buffers", ti);
  }
  /* memory blob + guard: [mem-64, mem+128); when SP lives in the memory buffer the bytes below the red zone
     legitimately hold a signal frame (thread without altstack), so the lower guard starts at mem */
  int sp_in_mem = 0;
  for (int i = 0; i < threads; i++)
    if (rc[i].init.sp >= (uint64_t)membuf && rc[i].init.sp < (uint64_t)membuf + BUF) sp_in_mem = 1;
  cmpwin(d, "mem[guard..128)", membuf, mem_want, sp_in_mem ? mem : mem - 64, mem + MEMWIN, (uint64_t)membuf);
  free(mem_want);
  for (int i = 0; i < threads; i++) free(stk_want[i]);
  for (int i = 0; i < threads; i++) munmap(stacks[i], BUF);
  munmap(membuf, BUF);
  return d->n == 0;
}

/* ------------------------------------------------------------------ message-passing litmus (MP+rel+acq) */
struct mp_shared { _Alignas(128) volatile uint32_t data; _Alignas(128) volatile uint32_t flag; _Alignas(128) volatile int go; };
struct mp_arg { struct mp_shared *sh; litmus_t fn; uint32_t iters; uint64_t viol, obs, first_bad; };
static void *mp_writer(void *a_) {
  struct mp_arg *a = a_;
  while (!a->sh->go) ;
  for (uint32_t i = 1; i <= a->iters; i++) a->fn((uint32_t *)&a->sh->data, (uint32_t *)&a->sh->flag, i);
  return NULL;
}
static void *mp_reader(void *a_) {
  struct mp_arg *a = a_;
  a->sh->go = 1;
  for (;;) {
    uint64_t r = a->fn((uint32_t *)&a->sh->data, (uint32_t *)&a->sh->flag, 0);
    uint32_t f = (uint32_t)(r >> 32), dv = (uint32_t)r;
    a->obs++;
    if (dv < f) { if (!a->viol) a->first_bad = r; a->viol++; }
    if (f == a->iters) return NULL;
    if (f > a->iters) { a->viol++; return NULL; }
  }
}
static int run_litmus(jv *v, const struct litmus_ent *le, int mode_static, struct diffs *d, char *note, size_t nn) {
  litmus_t r = mode_static ? le->rs : le->rt, w = mode_static ? le->ws : le->wt;
  if (!r || !w) { dadd(d, "no %s sequence: %s", mode_static ? "static" : "trap", le->rule); return 0; }
  jv *lm = jget(v, "litmus"), *t;
  uint32_t iters = (t = jget(lm, "iters")) ? (uint32_t)t->num : 0;
  t = jget(lm, "max_violations");
  int bounded = t && t->t != J_NULL; uint64_t maxv = bounded ? (uint64_t)t->num : 0;
  if (iters < 1) { dadd(d, "bad litmus iters"); return 0; }
  struct mp_shared *sh = aligned_alloc(128, sizeof *sh);
  memset(sh, 0, sizeof *sh);
  struct mp_arg wa = {sh, w, iters, 0, 0, 0}, ra = {sh, r, iters, 0, 0, 0};
  pthread_t tw, tr;
  pthread_create(&tw, NULL, mp_writer, &wa); pthread_create(&tr, NULL, mp_reader, &ra);
  pthread_join(tw, NULL); pthread_join(tr, NULL);
  if (sh->data != iters || sh->flag != iters) dadd(d, "final data/flag %u/%u want %u", sh->data, sh->flag, iters);
  snprintf(note, nn, "violations=%llu observations=%llu", (unsigned long long)ra.viol, (unsigned long long)ra.obs);
  if (bounded && ra.viol > maxv)
    dadd(d, "%llu MP violations (first flag=%u data=%u) in %llu observations", (unsigned long long)ra.viol,
         (unsigned)(ra.first_bad >> 32), (unsigned)ra.first_bad, (unsigned long long)ra.obs);
  free(sh);
  return d->n == 0;
}

static void jsonstr(FILE *f, const char *s) {
  fputc('"', f);
  for (; *s; s++) { if (*s == '"' || *s == '\\') fputc('\\', f); fputc(*s, f); }
  fputc('"', f);
}

int main(int argc, char **argv) {
  if (argc != 3 || (strcmp(argv[2], "trap") && strcmp(argv[2], "static"))) {
    fprintf(stderr, "usage: %s vectors.jsonl trap|static\n", argv[0]); return 2;
  }
  int mode_static = !strcmp(argv[2], "static");
  FILE *f = fopen(argv[1], "r");
  if (!f) { perror(argv[1]); return 2; }
  /* Trap mode needs the shim runtime. It virtualizes sigaction (a query returns the program's view, SIG_DFL), so
     detect it by its exported symbol instead: ipa_rt_installed() != 0 means its SIGILL handler is live. */
  int have_handler = 0;
  {
    int (*inst)(void) = (int (*)(void))dlsym(RTLD_DEFAULT, "ipa_rt_installed");
    have_handler = inst && inst();
    fprintf(stderr, "semantic: shim runtime %s\n", !inst ? "absent" : have_handler ? "installed" : "present but not installed");
  }
  char *line = NULL; size_t cap = 0; ssize_t n; int fails = 0, total = 0;
  while ((n = getline(&line, &cap, f)) > 0) {
    if (n <= 1) continue;
    jv v; jp = line;
    struct diffs d = {0};
    total++;
    if (jparse(&v) || v.t != J_OBJ) { printf("{\"v\":1,\"id\":null,\"path\":\"%s\",\"pass\":false,\"diff\":[\"unparseable row\"]}\n", argv[2]); fails++; continue; }
    jv *idv = jget(&v, "id"), *wv = jget(&v, "word"), *vv = jget(&v, "v");
    const struct case_ent *ce = NULL;
    char note[128] = "";
    int pass = 0;
    if (jget(&v, "litmus")) {
      const struct litmus_ent *le = NULL;
      jv *lw = jget(jget(&v, "litmus"), "writer");
      for (size_t i = 0; LITMUS[i].id; i++) if (idv && idv->t == J_STR && !strcmp(LITMUS[i].id, idv->str)) le = &LITMUS[i];
      if (!vv || vv->num != 1) dadd(&d, "unknown schema version");
      else if (!le) dadd(&d, "no litmus built for id (skipped required case)");
      else if (!wv || !lw || le->rword != (uint32_t)strtoul(wv->str, NULL, 16) ||
               le->wword != (uint32_t)strtoul(lw->str, NULL, 16)) dadd(&d, "litmus words mismatch with built case");
      else if (!mode_static && !have_handler && strcmp(jget(&v, "family") ? jget(&v, "family")->str : "", "selftest"))
        dadd(&d, "shim runtime not installed (ipa_rt_installed); trap mode needs the shim (not executed)");
      else pass = run_litmus(&v, le, mode_static, &d, note, sizeof note);
      goto report;
    }
    if (!vv || vv->num != 1) dadd(&d, "unknown schema version");
    else if (!idv || !wv || idv->t != J_STR || wv->t != J_STR) dadd(&d, "missing id/word");
    else {
      for (size_t i = 0; i < NCASES; i++) if (!strcmp(CASES[i].id, idv->str)) { ce = &CASES[i]; break; }
      if (!ce) dadd(&d, "no case built for id (skipped required case)");
      else if (ce->word != (uint32_t)strtoul(wv->str, NULL, 16)) dadd(&d, "word mismatch with built case");
    }
    if (ce && d.n == 0) {
      if (jget(jget(&v, "expected"), "fault")) dadd(&d, "deliberate-fault rows are run by the fault runner, not here");
      else if (!mode_static && !have_handler && strcmp(jget(&v, "family") ? jget(&v, "family")->str : "", "selftest"))
        dadd(&d, "shim runtime not installed (ipa_rt_installed); trap mode needs the shim (not executed)");
      else pass = run_case(&v, ce, mode_static, &d);
    }
  report:
    if (!pass) fails++;
    printf("{\"v\":1,\"id\":"); jsonstr(stdout, idv && idv->t == J_STR ? idv->str : "?");
    printf(",\"path\":\"%s\",\"pass\":%s,", argv[2], pass ? "true" : "false");
    if (note[0]) { printf("\"note\":"); jsonstr(stdout, note); putchar(','); }
    printf("\"diff\":[");
    for (int i = 0; i < d.n; i++) { if (i) putchar(','); jsonstr(stdout, d.s[i]); }
    printf("]}\n");
    fflush(stdout);
    jfree(&v);
  }
  fprintf(stderr, "semantic %s: %d cases, %d failed\n", argv[2], total, fails);
  return fails ? 1 : 0;
}
