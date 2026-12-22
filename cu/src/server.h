// Decides whether a chosen computer is working on this iPad over SSH. No iOS calls, so tests/server runs it on any
// computer. The only input is the kernel's list of connections: sshd, its settings, keys and login shells are not
// involved, so a fault here cannot block a login.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SRV_ADDRS 4
#define SRV_CONNS 32
#define SRV_MIN_SHOWN 2.0        // also for a very short session
#define SRV_LINGER 1.5           // short sessions in a row must not make it blink
#define SRV_QUIET 2.5            // the server neither answers a ping nor sends anything: not reachable
#define SRV_LOST 15.0            // a connection silent for longer counts again only when it moves
#define SRV_QUIET_NO_PING 60.0   // instead of both while the server has never answered a ping
#define SRV_FORGET_TEXT 60.0     // the text of "show"
#define SRV_MAX_HOLD 600

typedef struct {
    uint8_t b[16];
} srv_addr;   // IPv4 as ::ffff:a.b.c.d
typedef struct {
    srv_addr from;
    uint16_t port;
    uint32_t una, nxt;
} srv_conn;   // una, nxt: they move when the other side is there
typedef struct {
    srv_conn c;
    double heard;
    bool lost;
} srv_seen;
typedef struct {
    srv_seen seen[SRV_CONNS];
    int n, open, alive;   // known connections, how many of them count, how many are not given up
    double pong, hold, shown, needed, off;
    bool on;
} srv_state;

bool srv_addr_parse(const char *s, srv_addr *out);
bool srv_is_v4(const srv_addr *a);
// Established connections from `who` to port 22, out of net.inet.tcp.pcblist_n. -1 = unexpected format.
int srv_connections(const void *list, size_t len, const srv_addr *who, int nwho, srv_conn *out, int max);
bool srv_step(srv_state *s, double now, const srv_conn *c, int n);   // returns whether the sign is on
void srv_resume(srv_state *s, double now);                           // after a gap (screen off): restarts all timeouts
void srv_label(char *out, size_t size, const char *name, const char *text);
void srv_clean(char *text);   // one line, no control characters, whole UTF-8, 60 characters
