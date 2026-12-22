/* The only SIGILL handler of the process.
 *
 * Handler rules: synchronous SIGILL only; pc aligned and inside an attributed
 * executable mapping; word read from that mapping; only documented outputs and
 * pc+4 committed on success. Unknown words, unsafe
 * operands, unattributed or foreign pcs are recorded and passed to the prior
 * disposition (or the default disposition is restored so the instruction
 * re-faults and the process dies with SIGILL). No allocation, stdio, locks,
 * loader queries or code patching in the handler. SIGILL stays masked while it
 * runs, so a nested SIGILL is fatal (fail closed).
 *
 * The program's own SIGILL handler never replaces ours: sigaction and signal are
 * interposed and what the program installs becomes the "prior" disposition we
 * forward to. */
#include <mach/mach_time.h>
#include <pthread.h>
#include <string.h>
#include <sys/ucontext.h>
#include <unistd.h>

#include "ipa_classify.h"
#include "ipa_internal.h"
#include "ipa_prior.h"

int g_installed, g_reassert, g_exc_strip;

/* ---------------------------------------------------- context adapter */

#if defined(__aarch64__) && defined(__APPLE__)
typedef struct __darwin_mcontext64 ipa_mc_t;

static void ctx_load_gpr(struct ipa_ctx *c, const ipa_mc_t *mc)
{
    for (int i = 0; i < 29; i++) c->x[i] = mc->__ss.__x[i];
    c->x[29] = mc->__ss.__fp;
    c->x[30] = mc->__ss.__lr;
    c->sp = mc->__ss.__sp;
    c->pc = mc->__ss.__pc;
    c->nzcv = mc->__ss.__cpsr & IPA_NZCV_MASK;
    c->fpcr = mc->__ns.__fpcr;
    c->fpsr = mc->__ns.__fpsr;
}

static void ctx_load_neon(struct ipa_ctx *c, const ipa_mc_t *mc)
{
    const volatile uint64_t *v = (const volatile uint64_t *)(const void *)mc->__ns.__v;
    for (int i = 0; i < 32; i++) {
        uint64_t lo = v[2 * i], hi = v[2 * i + 1];
        for (int b = 0; b < 8; b++) {
            c->q[i][b] = (uint8_t)(lo >> (8 * b));
            c->q[i][8 + b] = (uint8_t)(hi >> (8 * b));
        }
    }
}

static void ctx_store_gpr(ipa_mc_t *mc, const struct ipa_ctx *c)
{
    for (int i = 0; i < 29; i++) mc->__ss.__x[i] = c->x[i];
    mc->__ss.__fp = c->x[29];
    mc->__ss.__lr = c->x[30];
}

static void ctx_store_numeric(ipa_mc_t *mc, const struct ipa_ctx *c)
{
    ctx_store_gpr(mc, c);
    volatile uint64_t *v = (volatile uint64_t *)(void *)mc->__ns.__v;
    for (int i = 0; i < 32; i++) {
        uint64_t lo = 0, hi = 0;
        for (int b = 0; b < 8; b++) {
            lo |= (uint64_t)c->q[i][b] << (8 * b);
            hi |= (uint64_t)c->q[i][8 + b] << (8 * b);
        }
        v[2 * i] = lo;
        v[2 * i + 1] = hi;
    }
    mc->__ns.__fpcr = c->fpcr;
    mc->__ns.__fpsr = c->fpsr;
    mc->__ss.__cpsr = (mc->__ss.__cpsr & ~IPA_NZCV_MASK) | (c->nzcv & IPA_NZCV_MASK);
}
#endif

/* --------------------------------------------------------- forwarding */

static void set_status(unsigned s)
{
    uint32_t cur = __atomic_load_n(&g_st->status, __ATOMIC_RELAXED);
    if (cur == IPA_ST_RUNNING || cur == IPA_ST_INIT) __atomic_store_n(&g_st->status, s, __ATOMIC_RELEASE);
}

/* SIGILL bit in a Darwin sigset_t, manipulated inline so the handler reaches no
 * extra libSystem function (sigdelset may be an out-of-line call). */
#if defined(__APPLE__)
_Static_assert(sizeof(sigset_t) == 4, "Darwin sigset_t is a 32-bit mask");
#define ILL_BIT (1u << (SIGILL - 1))
static inline int ill_member(const sigset_t *s) { return (*s & ILL_BIT) != 0; }
static inline void ill_del(sigset_t *s) { *s &= ~ILL_BIT; }
static inline void ill_only(sigset_t *s) { *s = ILL_BIT; }
#else
static inline int ill_member(const sigset_t *s) { return sigismember(s, SIGILL) == 1; }
static inline void ill_del(sigset_t *s) { sigdelset(s, SIGILL); }
static inline void ill_only(sigset_t *s) { sigemptyset(s); sigaddset(s, SIGILL); }
#endif

/* Threads currently running the program's SIGILL handler (key: tpidrro_el0).
 * A forward on a thread already in the table goes to the default disposition
 * instead of recursing. A slot leaks if the prior handler longjmps out; that
 * thread then fails closed (default) on its next forward. */
#define IPA_FWD_SLOTS 64
static uint64_t g_fwd_tid[IPA_FWD_SLOTS];

static inline uint64_t tid_key(void)
{
#if defined(__aarch64__)
    uint64_t t;
    __asm__ __volatile__("mrs %0, tpidrro_el0" : "=r"(t));
    return (t & ~7ull) | 1;
#else
    return 1;
#endif
}

/* slot index, -2 if this thread is already forwarding, -1 if the table is full */
static int fwd_enter(uint64_t t)
{
    for (int i = 0; i < IPA_FWD_SLOTS; i++)
        if (__atomic_load_n(&g_fwd_tid[i], __ATOMIC_ACQUIRE) == t) return -2;
    for (int i = 0; i < IPA_FWD_SLOTS; i++) {
        uint64_t z = 0;
        if (__atomic_compare_exchange_n(&g_fwd_tid[i], &z, t, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return i;
    }
    return -1;
}

/* Pass a SIGILL we will not emulate to the program's disposition.
 * Darwin keeps a synchronous fault on a blocked signal pending and re-executes
 * the instruction forever, so:
 *  - the prior handler runs with SIGILL unblocked; it is main-image code full
 *    of trapping words that must stay emulatable;
 *  - the default path clears SIGILL from the interrupted mask so the re-fault
 *    after sigreturn terminates instead of spinning. */
static void forward(int sig, siginfo_t *si, void *uap, int sync, unsigned status)
{
    const struct sigaction *p = ipa_prior_get();
    rej(IPA_REJ_FORWARDED);
    set_status(status);
    ipa_ev(IPA_EV_STOP, si ? (uint64_t)(uintptr_t)si->si_addr : 0, (uint64_t)sync, status, 0);
    int has = (p->sa_flags & SA_SIGINFO) ? p->sa_sigaction != 0
                                        : (p->sa_handler != SIG_DFL && p->sa_handler != SIG_IGN);
    if (has) {
        int slot = fwd_enter(tid_key());
        if (slot >= 0) {
            sigset_t m = p->sa_mask;
            ill_del(&m);
            pthread_sigmask(SIG_BLOCK, &m, 0);
            if (p->sa_flags & SA_RESETHAND) ipa_prior_reset(p);
            sigset_t ill;
            ill_only(&ill);
            pthread_sigmask(SIG_UNBLOCK, &ill, 0);
            if (p->sa_flags & SA_SIGINFO) p->sa_sigaction(sig, si, uap);
            else p->sa_handler(sig);
            __atomic_store_n(&g_fwd_tid[slot], 0, __ATOMIC_RELEASE);
            return;
        }
        rej(IPA_REJ_NESTED_FORWARD);
    } else if (!sync && p->sa_handler == SIG_IGN && !(p->sa_flags & SA_SIGINFO)) {
        return;
    }
    /* Default: restore SIG_DFL. A synchronous fault re-executes and terminates
     * with SIGILL; an asynchronous one is re-raised and stays pending until
     * sigreturn restores the interrupted mask. */
    struct sigaction d;
    memset(&d, 0, sizeof d);
    d.sa_handler = SIG_DFL;
    sigaction(SIGILL, &d, 0);
    g_installed = 0;
    rej(IPA_REJ_DEFAULTED);
    if (sync) {
#if defined(__APPLE__)
        ucontext_t *uc = (ucontext_t *)uap;
        if (uc) ill_del(&uc->uc_sigmask);
#endif
    } else {
        kill(getpid(), SIGILL);
    }
}

/* ------------------------------------------------------------ handler */

#if defined(__aarch64__) && defined(__APPLE__)
/* Did an instruction cause this SIGILL, or did somebody send it? siginfo cannot
 * tell: Darwin fills in ILL_ILLTRP and no sender for every SIGILL, kill() included.
 * The exception class the CPU reported can: 0 is an undefined instruction, 0x01 a
 * trapped WFI/WFE, 0x18 a trapped system register access. A sent signal arrives with
 * the class of a system call, or of whatever the CPU last took if it arrived on an
 * interrupt. That can be 0 by chance; the interrupted instruction is then judged like
 * any other, so nothing is emulated that would not have trapped itself. With the
 * default disposition the process then dies at its next emulated instruction, not at
 * once. */
static int is_sync_fault(const ipa_mc_t *mc)
{
    unsigned ec = mc->__es.__esr >> 26;
    return ec == 0 || ec == 0x01 || ec == 0x18;
}
#endif

void ipa_sigill(int sig, siginfo_t *si, void *uap)
{
    struct ipa_stats *st = g_st;
    rej(IPA_REJ_ENTRIES);
#if defined(__aarch64__) && defined(__APPLE__)
    ucontext_t *uc = (ucontext_t *)uap;
    if (!uc || !uc->uc_mcontext) { forward(sig, si, uap, 0, IPA_ST_STOP_UNSAFE); return; }
    ipa_mc_t *mc = uc->uc_mcontext;
    uint64_t pc = mc->__ss.__pc;
    if (!is_sync_fault(mc)) {
        rej(IPA_REJ_ASYNC);
        ipa_record_first(&st->first_foreign, pc, 0, 0, IPA_FAM_UNKNOWN, 3, mc->__es.__esr);
        forward(sig, si, uap, 0, IPA_ST_STOP_FOREIGN);
        return;
    }
    if (pc & 3) {
        rej(IPA_REJ_BAD_PC);
        ipa_record_first(&st->first_unsafe, pc, 0, 0, IPA_FAM_UNKNOWN, 4, pc);
        forward(sig, si, uap, 1, IPA_ST_STOP_UNSAFE);
        return;
    }
    struct ipa_hit h;
    if (!ipa_map_lookup(pc, &h)) {
        rej(IPA_REJ_UNKNOWN_SRC);
        inc(&st->counts[IPA_SRC_UNKNOWN][IPA_FAM_UNKNOWN]);
        ipa_record_first(&st->first_unknown, pc, 0, 0, IPA_FAM_UNKNOWN, 2, 0);
        forward(sig, si, uap, 1, IPA_ST_STOP_SOURCE);
        return;
    }
    uint32_t word = *(const volatile uint32_t *)(uintptr_t)pc;
    unsigned fam = (unsigned)ipa_classify(word);
    inc(&st->counts[h.source][fam]);
    ipa_site_hit(IPA_SITE_KEY(h.slot, h.gen, pc - h.base), word, fam, h.source);
    if (h.source == IPA_SRC_FOREIGN || h.source == IPA_SRC_UNKNOWN) {
        if (h.source == IPA_SRC_FOREIGN) {
            rej(IPA_REJ_FOREIGN);
            ipa_record_first(&st->first_foreign, pc, &h, word, fam, 1, 0);
            forward(sig, si, uap, 1, IPA_ST_STOP_FOREIGN);
        } else {
            rej(IPA_REJ_UNKNOWN_SRC);
            ipa_record_first(&st->first_unknown, pc, &h, word, fam, 2, 0);
            forward(sig, si, uap, 1, IPA_ST_STOP_SOURCE);
        }
        return;
    }
    struct ipa_ctx c;
    ctx_load_gpr(&c, mc);
    int r = IPA_UNRECOGNIZED, numeric = 0;
    if (ipa_family_is_memory((int)fam) || fam == IPA_FAM_UNKNOWN) r = ipa_memory(word, &c);
    if (r == IPA_UNRECOGNIZED && !ipa_family_is_memory((int)fam)) {
        ctx_load_neon(&c, mc);
        numeric = 1;
        r = ipa_numeric(word, &c);
    }
    if (r == IPA_HANDLED) {
        if (numeric) ctx_store_numeric(mc, &c);
        else ctx_store_gpr(mc, &c);
        mc->__ss.__pc = pc + 4;
        rej(IPA_REJ_HANDLED);
        return;
    }
    if (r == IPA_UNSAFE) {
        rej(IPA_REJ_UNSAFE);
        ipa_record_first(&st->first_unsafe, pc, &h, word, fam, 1, 0);
        forward(sig, si, uap, 1, IPA_ST_STOP_UNSAFE);
        return;
    }
    rej(IPA_REJ_UNRECOGNIZED);
    ipa_record_first(&st->first_unknown, pc, &h, word, fam, 0, 0);
    forward(sig, si, uap, 1, IPA_ST_STOP_UNKNOWN);
#else
    (void)st;
    forward(sig, si, uap, 0, IPA_ST_STOP_UNSAFE);
#endif
}

/* --------------------------------------------------------- interposers */

/* SIGILL dispositions are virtualized: the program's handler becomes the prior
 * handler we forward to; ours stays installed. Every other signal passes. */
static int ipa_sigaction(int sig, const struct sigaction *act, struct sigaction *old)
{
    if (sig != SIGILL || !g_installed) {
        if (act && g_installed && ill_member(&act->sa_mask)) {
            struct sigaction a = *act;
            ill_del(&a.sa_mask);
            ipa_interpose_seen();
            rej(IPA_REJ_MASK_STRIPS);
            return sigaction(sig, &a, old);
        }
        return sigaction(sig, act, old);
    }
    ipa_interpose_seen();
    if (act) {
        rej(IPA_REJ_PRIOR_SETS);
        ipa_ev(IPA_EV_SIGACTION_ILL, (uint64_t)(uintptr_t)act->sa_handler, (uint64_t)(unsigned)act->sa_flags,
               (uint64_t)(uintptr_t)__builtin_return_address(0), 0);
    }
    return ipa_prior_set(act, old);
}
IPA_INTERPOSE(ipa_sigaction, sigaction);

static void (*ipa_signal(int sig, void (*fn)(int)))(int)
{
    if (sig != SIGILL || !g_installed) return signal(sig, fn);
    struct sigaction a, o;
    memset(&a, 0, sizeof a);
    a.sa_handler = fn;
    a.sa_flags = SA_RESTART;
    ipa_ev(IPA_EV_SIGNAL_ILL, (uint64_t)(uintptr_t)fn, 0, (uint64_t)(uintptr_t)__builtin_return_address(0), 0);
    if (ipa_sigaction(SIGILL, &a, &o) != 0) return SIG_ERR;
    return (o.sa_flags & SA_SIGINFO) ? (void (*)(int))(uintptr_t)o.sa_sigaction : o.sa_handler;
}
IPA_INTERPOSE(ipa_signal, signal);

/* SIGILL must never be blocked while trapping code can run: Darwin spins on a
 * blocked synchronous fault. The program's view of SIGILL blocking is not
 * virtualized (old masks report SIGILL unblocked). */
static int strip_set(int how, const sigset_t *set, sigset_t *tmp)
{
    if (!set || !g_installed || how == SIG_UNBLOCK || !ill_member(set)) return 0;
    *tmp = *set;
    ill_del(tmp);
    ipa_interpose_seen();
    rej(IPA_REJ_MASK_STRIPS);
    return 1;
}

static int ipa_pthread_sigmask(int how, const sigset_t *set, sigset_t *old)
{
    sigset_t t;
    return pthread_sigmask(how, strip_set(how, set, &t) ? &t : set, old);
}
IPA_INTERPOSE(ipa_pthread_sigmask, pthread_sigmask);

static int ipa_sigprocmask(int how, const sigset_t *set, sigset_t *old)
{
    sigset_t t;
    return sigprocmask(how, strip_set(how, set, &t) ? &t : set, old);
}
IPA_INTERPOSE(ipa_sigprocmask, sigprocmask);

static int ipa_sigsuspend(const sigset_t *set)
{
    sigset_t t;
    return sigsuspend(strip_set(SIG_SETMASK, set, &t) ? &t : set);
}
IPA_INTERPOSE(ipa_sigsuspend, sigsuspend);

static kern_return_t ipa_thread_set_exception_ports(thread_act_t th, exception_mask_t mask, mach_port_t port,
                                                    exception_behavior_t beh, thread_state_flavor_t fl)
{
    ipa_interpose_seen();
    if (g_st) {
        ipa_ev(IPA_EV_EXC_THREAD, mask, (uint64_t)(unsigned)beh, (uint64_t)(unsigned)fl, port);
        if (mask & EXC_MASK_BAD_INSTRUCTION) {
            rej(IPA_REJ_EXC_BADINSN);
            if (g_exc_strip) mask &= ~(exception_mask_t)EXC_MASK_BAD_INSTRUCTION;
        }
    }
    return thread_set_exception_ports(th, mask, port, beh, fl);
}
IPA_INTERPOSE(ipa_thread_set_exception_ports, thread_set_exception_ports);

static kern_return_t ipa_task_set_exception_ports(task_t t, exception_mask_t mask, mach_port_t port,
                                                  exception_behavior_t beh, thread_state_flavor_t fl)
{
    ipa_interpose_seen();
    if (g_st) {
        ipa_ev(IPA_EV_EXC_TASK, mask, (uint64_t)(unsigned)beh, (uint64_t)(unsigned)fl, port);
        if (mask & EXC_MASK_BAD_INSTRUCTION) {
            rej(IPA_REJ_EXC_BADINSN);
            if (g_exc_strip) mask &= ~(exception_mask_t)EXC_MASK_BAD_INSTRUCTION;
        }
    }
    return task_set_exception_ports(t, mask, port, beh, fl);
}
IPA_INTERPOSE(ipa_task_set_exception_ports, task_set_exception_ports);

/* ---------------------------------------------------------- ownership */

/* 1 if the SIGILL disposition was found replaced outside the interposer. */
int ipa_check_owner(void)
{
    struct sigaction cur;
    rej(IPA_REJ_OWNER_CHECKS);
    if (!g_installed) return 0;
    if (sigaction(SIGILL, 0, &cur) != 0) return 0;
    if ((cur.sa_flags & SA_SIGINFO) && cur.sa_sigaction == ipa_sigill) return 0;
    rej(IPA_REJ_OWNER_LOST);
    ipa_ev(IPA_EV_OWNER_LOST, (uint64_t)(uintptr_t)cur.sa_handler, (uint64_t)(unsigned)cur.sa_flags, 0, 0);
    if (g_reassert && ipa_prior_set(&cur, 0) == 0) {
        struct sigaction me;
        memset(&me, 0, sizeof me);
        me.sa_sigaction = ipa_sigill;
        me.sa_flags = SA_SIGINFO | SA_ONSTACK;
        sigemptyset(&me.sa_mask);
        sigaddset(&me.sa_mask, SIGILL);
        sigaction(SIGILL, &me, 0);
        rej(IPA_REJ_OWNER_REASSERT);
        ipa_ev(IPA_EV_OWNER_REASSERT, (uint64_t)(uintptr_t)cur.sa_handler, 0, 0, 0);
    }
    return 1;
}

void ipa_sigill_install(uint64_t ctor_mach)
{
    struct sigaction me, prior;
    memset(&me, 0, sizeof me);
    me.sa_sigaction = ipa_sigill;
    me.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&me.sa_mask);
    sigaddset(&me.sa_mask, SIGILL);
    memset(&prior, 0, sizeof prior);
    if (sigaction(SIGILL, &me, &prior) == 0) {
        sigset_t ill, was;
        ill_only(&ill);
        if (pthread_sigmask(SIG_UNBLOCK, &ill, &was) == 0 && ill_member(&was)) rej(IPA_REJ_MASK_STRIPS);
        ipa_prior_set(&prior, 0);
        g_installed = 1;
        g_st->flags |= 1;
        g_st->status = IPA_ST_RUNNING;
        ipa_ev(IPA_EV_HANDLER_INSTALLED, (uint64_t)(uintptr_t)ipa_sigill, (uint64_t)(uintptr_t)prior.sa_handler,
           ctor_mach, 0);
    }
}
