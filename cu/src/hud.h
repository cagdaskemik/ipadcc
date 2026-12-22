// The visible sign (orange frame and pill), drawn by a separate "ipadcu hud" process.
#import <Foundation/Foundation.h>
// Verbs: control TEXT | mic TEXT | stopped TEXT | note TEXT (no frame)
// | ax0 (restore the automation flag when the pipe closes)
BOOL cu_hud_send(NSString *verb, NSString *text);   // starts the process when needed; NO = the sign is not on screen
void cu_hud_off(void);   // closes the pipe: the overlay disappears and restores what it was told to
NSString *cu_tr(NSString *en, NSString *tr);   // the user's language, English or Turkish
int cu_hud_main(BOOL server);   // server: the gold one, started by keeper.c; verbs server TEXT | row N | beat
NSString *cu_self(void);        // the ipadcu that belongs to this program, nil = not there
// Starts "ipadcu VERB" in its own session and waits for its "R".
pid_t cu_spawn_self(const char *verb, int *in, BOOL *ready);
