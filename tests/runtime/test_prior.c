/* Host stress test for the saved SIGILL disposition (shim/runtime/ipa_prior.c).
 *
 * Swapper threads install dispositions as fast as they can while other threads execute an
 * undefined instruction. The real SIGILL handler reads the current disposition, as the
 * shim does before it calls it. The function pointer, sa_flags and sa_mask of each one
 * belong together: a mix would call a one-argument handler with three arguments, or
 * block the wrong signals. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <ucontext.h>
#include <unistd.h>

#include "ipa_prior.h"

#define KINDS 8
#define SWAPPERS 2
#define TRAPPERS 2
#define READS 200      /* per trap: entering the handler is slow, the race window is not */
#define SECONDS 3

static void plain0(int s) { (void)s; }
static void plain1(int s) { (void)s; }
static void plain2(int s) { (void)s; }
static void plain3(int s) { (void)s; }
static void info0(int s, siginfo_t *i, void *u) { (void)s; (void)i; (void)u; }
static void info1(int s, siginfo_t *i, void *u) { (void)s; (void)i; (void)u; }
static void info2(int s, siginfo_t *i, void *u) { (void)s; (void)i; (void)u; }
static void info3(int s, siginfo_t *i, void *u) { (void)s; (void)i; (void)u; }

static struct sigaction g_kind[KINDS];
static uint64_t g_traps, g_swaps, g_mixed_trap, g_mixed_old;
static int g_done, g_fails;

static void make_kinds(void)
{
    void (*const p[])(int) = {plain0, plain1, plain2, plain3};
    void (*const q[])(int, siginfo_t *, void *) = {info0, info1, info2, info3};
    for (int i = 0; i < KINDS; i++) {
        sigemptyset(&g_kind[i].sa_mask);
        sigaddset(&g_kind[i].sa_mask, 1 + i);
        if (i & 1) { g_kind[i].sa_sigaction = q[i / 2]; g_kind[i].sa_flags = SA_SIGINFO; }
        else { g_kind[i].sa_handler = p[i / 2]; g_kind[i].sa_flags = SA_RESTART; }
    }
}

/* Signal-safe: 1 if every field comes from the same disposition. */
static int whole(const struct sigaction *a)
{
    for (int i = 0; i < KINDS; i++)
        if (a->sa_sigaction == g_kind[i].sa_sigaction)
            return a->sa_flags == g_kind[i].sa_flags && !memcmp(&a->sa_mask, &g_kind[i].sa_mask, sizeof a->sa_mask);
    return 0;
}

static void on_sigill(int sig, siginfo_t *si, void *uap)
{
    (void)sig; (void)si;
    __atomic_fetch_add(&g_traps, 1, __ATOMIC_RELAXED);
    for (int i = 0; i < READS; i++) {
        const struct sigaction p = *ipa_prior_get();
        if (!whole(&p)) __atomic_fetch_add(&g_mixed_trap, 1, __ATOMIC_RELAXED);
    }
#if defined(__x86_64__)
    ((ucontext_t *)uap)->uc_mcontext.gregs[REG_RIP] += 2;
#elif defined(__aarch64__)
    ((ucontext_t *)uap)->uc_mcontext.pc += 4;
#else
#error "add the size of the undefined instruction for this host"
#endif
}

static void *trapper(void *arg)
{
    while (!__atomic_load_n(&g_done, __ATOMIC_ACQUIRE))
#if defined(__x86_64__)
        __asm__ __volatile__("ud2");
#else
        __asm__ __volatile__("udf #0");
#endif
    return arg;
}

static void *swapper(void *arg)
{
    uint64_t i = 0;
    for (; !__atomic_load_n(&g_done, __ATOMIC_ACQUIRE); i++) {
        struct sigaction old;
        if (ipa_prior_set(&g_kind[(i + (uintptr_t)arg) % KINDS], &old) != 0 || !whole(&old))
            __atomic_fetch_add(&g_mixed_old, 1, __ATOMIC_RELAXED);
    }
    __atomic_fetch_add(&g_swaps, i, __ATOMIC_RELAXED);
    return 0;
}

static void check(int ok, const char *what)
{
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) g_fails++;
}

static void stress(void)
{
    struct sigaction me;
    memset(&me, 0, sizeof me);
    me.sa_sigaction = on_sigill;
    me.sa_flags = SA_SIGINFO;
    sigaction(SIGILL, &me, 0);
    ipa_prior_set(&g_kind[0], 0);
    pthread_t t[TRAPPERS], s[SWAPPERS];
    for (int i = 0; i < TRAPPERS; i++) pthread_create(&t[i], 0, trapper, 0);
    for (int i = 0; i < SWAPPERS; i++) pthread_create(&s[i], 0, swapper, (void *)(intptr_t)(3 * i));
    sleep(SECONDS);
    __atomic_store_n(&g_done, 1, __ATOMIC_RELEASE);
    for (int i = 0; i < SWAPPERS; i++) pthread_join(s[i], 0);
    for (int i = 0; i < TRAPPERS; i++) pthread_join(t[i], 0);
    printf("     %llu swaps, %llu traps, mixed records: %llu in the handler, %llu returned as old\n",
           (unsigned long long)g_swaps, (unsigned long long)g_traps, (unsigned long long)g_mixed_trap, (unsigned long long)g_mixed_old);
    check(g_traps > 1000 && g_swaps > 1000, "the stress really swapped and trapped");
    check(g_mixed_trap == 0, "the handler never sees a mixed record");
    check(g_mixed_old == 0, "old is never a mixed record and no swap fails");
}

static void rules(void)
{
    struct sigaction a, old;
    const struct sigaction *seen;
    ipa_prior_set(&g_kind[1], 0);
    a = g_kind[2];
    check(ipa_prior_set(&a, &a) == 0 && !memcmp(&a.sa_handler, &g_kind[1].sa_handler, sizeof a.sa_handler),
          "act and old may be the same struct");
    check(ipa_prior_set(0, &old) == 0 && old.sa_handler == g_kind[2].sa_handler, "a query changes nothing");
    seen = ipa_prior_get();
    ipa_prior_set(&g_kind[3], 0);
    ipa_prior_reset(seen);
    check(ipa_prior_get()->sa_sigaction == g_kind[3].sa_sigaction, "a reset does not undo a newer disposition");
    ipa_prior_reset(ipa_prior_get());
    check(ipa_prior_get()->sa_handler == SIG_DFL && ipa_prior_get()->sa_flags == 0, "a reset restores SIG_DFL");

    int n = 0;
    a = g_kind[0];
    for (; n <= IPA_PRIOR_MAX; n++) {
        a.sa_flags = 0x10000 + n;
        if (ipa_prior_set(&a, 0) != 0) break;
    }
    check(n < IPA_PRIOR_MAX && errno == ENOMEM && ipa_prior_get()->sa_flags == 0x10000 + n - 1,
          "a full pool is an error and keeps the last disposition");
    check(ipa_prior_set(&g_kind[4], 0) == 0, "known dispositions still work with a full pool");
}

int main(void)
{
    make_kinds();
    check(ipa_prior_get()->sa_handler == SIG_DFL, "starts as SIG_DFL");
    stress();
    rules();
    printf("%s\n", g_fails ? "FAIL" : "PASS");
    return g_fails != 0;
}
