// Keeps exactly one microphone button on the screen while a Claude Code session runs in a terminal. No iOS calls, so
// tests/keeper runs it on any computer, with real processes in the roles of SpringBoard, claude and the button.
#include <stdbool.h>
#include <sys/types.h>

// Exit codes of "ipadcu button": turned off, not on the screen, another one runs.
enum { BUTTON_OFF = 3, BUTTON_LOST = 4, BUTTON_SECOND = 5 };

typedef struct {
    const char *program, *claude;   // ipadcu, and the real path of the claude whose sessions count
    const char *state, *lock;       // the file "ipadcu status" reads; the button's lock with its pid
    void (*log)(const char *);
    void (*watch)(pid_t);   // call keep_wake when that process ends
    void (*hear)(int fd);   // call keep_wake when there is something to read
} keep_conf;

void keep_init(const keep_conf *c);
void keep_wake(bool fresh);   // scan the processes again. fresh: also forget failures and "off"
// Does what is due. Returns the seconds after which it must be called again.
double keep_look(double now, bool dark);
