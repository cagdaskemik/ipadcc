/* The SIGILL disposition the program believes is installed (ipa_sigill.c forwards to it).
 * Every function here is safe in a signal handler and never blocks. */
#ifndef IPADCC_PRIOR_H
#define IPADCC_PRIOR_H
#include <signal.h>

#pragma GCC visibility push(hidden)

/* The current disposition. The record never changes, so callers may keep the pointer. */
const struct sigaction *ipa_prior_get(void);
/* sigaction() semantics: either pointer may be 0. -1/ENOMEM, with nothing changed, after
 * IPA_PRIOR_MAX different dispositions. */
#define IPA_PRIOR_MAX 64
int ipa_prior_set(const struct sigaction *act, struct sigaction *old);
/* SA_RESETHAND: back to SIG_DFL, unless the program has replaced `seen` meanwhile. */
void ipa_prior_reset(const struct sigaction *seen);

#pragma GCC visibility pop
#endif
