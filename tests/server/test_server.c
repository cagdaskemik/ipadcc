// The list of connections as iOS 16 hands it out, and the rules for when the border is on.
#include "../../cu/src/server.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_bad;
#define OK(x) do { if (!(x)) { printf("line %d: %s\n", __LINE__, #x); g_bad++; } } while (0)

// The two records we read, as in Apple's in_pcb.h and tcp_var.h (xnu-8796.141.3), up to the last field we need.
#pragma pack(4)
struct inp { uint32_t len, kind; uint64_t inpp; uint16_t fport, lport; uint64_t ppcb, gencnt; int32_t flags; uint32_t flow; uint8_t vflag, ttl, p;
             uint32_t faddr[4], laddr[4]; uint8_t tos; struct { uint8_t hlim; int32_t cksum; uint16_t ifindex; int16_t hops; } d6; uint32_t hash, flags2; };
struct tcp { uint32_t len, kind; uint64_t segq; int32_t dupacks, timer[4], state; uint32_t flags; int32_t force;
             uint32_t una, max, nxt, up, wl1, wl2, iss, irs, rcv_nxt, more[30]; };
struct gen { uint32_t len, count; uint64_t gen, sogen; };
#pragma pack()

static uint8_t g_buf[65536];
static size_t g_len;

static void add(const void *p, size_t n) { memcpy(g_buf + g_len, p, n); g_len += (n + 7) & ~(size_t)7; }
static void head(void) { struct gen g = {sizeof g, 1, 1, 1}; add(&g, sizeof g); }
static void start(void) { memset(g_buf, 0, sizeof g_buf); g_len = 0; head(); }
static void conn(const char *from, int fport, int lport, int state, uint32_t una, uint32_t nxt) {
    struct inp i = {.len = sizeof i, .kind = 0x10, .fport = htons(fport), .lport = htons(lport)};
    struct tcp t = {.len = sizeof t, .kind = 0x20, .state = state, .una = una, .rcv_nxt = nxt};
    if (strchr(from, ':')) { i.vflag = 2; inet_pton(AF_INET6, from, i.faddr); }
    else { i.vflag = 1; i.faddr[0] = 0xdeadbeef; inet_pton(AF_INET, from, &i.faddr[3]); }   // iOS leaves random bytes before an IPv4 address
    uint32_t other[4][13] = {{0}};
    add(&i, sizeof i);
    for (int k = 0; k < 4; k++) { other[k][0] = sizeof other[k]; other[k][1] = 1u << k; add(other[k], sizeof other[k]); }
    add(&t, sizeof t);
}

static srv_addr g_who[2];
static int found(srv_conn *c) { return srv_connections(g_buf, g_len, g_who, 2, c, SRV_CONNS); }

static void list(void) {
    srv_conn c[SRV_CONNS];
    start(); head();
    OK(found(c) == 0);
    start();
    conn("192.0.2.9", 50001, 22, 4, 7, 9);
    conn("192.0.2.9", 50002, 22, 10, 0, 0);     // closed a moment ago
    conn("192.0.2.9", 22, 50003, 4, 0, 0);      // the owner's own ssh to the server
    conn("192.0.2.9", 50004, 8022, 4, 0, 0);    // not sshd
    conn("192.0.2.8", 50005, 22, 4, 0, 0);      // another computer of the owner
    conn("0.0.0.0", 0, 22, 1, 0, 0);             // sshd waiting
    conn("2001:db8::9", 50006, 22, 4, 1, 2);
    head();
    OK(found(c) == 2);
    OK(c[0].port == 50001 && c[0].una == 7 && c[0].nxt == 9 && !memcmp(&c[0].from, &g_who[0], 16));
    OK(c[1].port == 50006 && !memcmp(&c[1].from, &g_who[1], 16));
    OK(srv_connections(g_buf, g_len, g_who, 2, c, 1) == 1);

    // Any other form or a cut must not be read past its end; the sanitizer watches.
    size_t whole = g_len;
    for (size_t n = 0; n < whole; n++) {
        uint8_t *p = malloc(n ? n : 1);
        memcpy(p, g_buf, n);
        srv_connections(p, n, g_who, 2, c, SRV_CONNS);
        free(p);
    }
    srand(1);
    for (int k = 0; k < 20000; k++) {
        uint8_t *p = malloc(whole);
        memcpy(p, g_buf, whole);
        for (int i = 0; i < 4; i++) p[rand() % whole] = (uint8_t)rand();
        srv_connections(p, whole, g_who, 2, c, SRV_CONNS);
        free(p);
    }
    uint32_t zero = 0;
    memcpy(g_buf + 24, &zero, 4);
    OK(found(c) == -1);
    OK(srv_connections("", 0, g_who, 2, c, 1) == -1);
}

static srv_state s;
static srv_conn A = {.port = 1, .una = 1, .nxt = 1}, B = {.port = 2, .una = 1, .nxt = 1};

// Steps every half second from t to end with these connections; `pings` = the server answers. Returns when the border went off, or -1.
static double run(double t, double end, const srv_conn *c, int n, bool pings) {
    for (; t <= end; t += 0.5) {
        if (pings && n) s.pong = t;
        if (!srv_step(&s, t, c, n)) return t;
    }
    return -1;
}
static void fresh(void) { memset(&s, 0, sizeof s); }

static void rules(void) {
    fresh();
    OK(!srv_step(&s, 10, NULL, 0));
    // one short look: at least two seconds
    OK(srv_step(&s, 100, &A, 1));
    double off = run(100.2, 110, NULL, 0, true);
    OK(off >= 102 && off <= 102.5);
    // a long session: on all the time, off soon after its end
    OK(run(200, 260, &A, 1, true) == -1);
    off = run(260.5, 270, NULL, 0, true);
    OK(off > 260.5 && off <= 262);
    // several short ones, a second apart: one sign
    for (double t = 300; t < 320; t += 1) { A.port++; OK(srv_step(&s, t, &A, (int)t % 2) || t < 301); }
    // two sessions, one ends
    fresh();
    srv_conn two[2] = {A, B};
    OK(run(400, 410, two, 2, true) == -1 && run(410, 420, &B, 1, true) == -1 && s.open == 1);
}

static void broken(void) {
    // the server is gone without a goodbye: iOS keeps the connection for hours
    fresh();
    OK(run(0, 30, &A, 1, true) == -1);
    double off = run(30.5, 100, &A, 1, false);
    OK(off > 0 && off - 30 <= 3.5);
    OK(!srv_step(&s, 50, &A, 1) && s.alive == 0);
    // it is back after a restart and answers, but that connection is dead for ever
    OK(run(200, 200, &A, 1, true) == 200);
    // a new one counts at once
    srv_conn two[2] = {A, B};
    OK(run(201, 210, two, 2, true) == -1 && s.open == 1);
    // the old one does move again: it was only the network
    A.nxt++;
    two[0] = A;
    srv_step(&s, 211, two, 2);
    OK(s.open == 2);

    // a short gap in the network: off, and on again with the first answer
    fresh();
    OK(run(0, 10, &A, 1, true) == -1);
    OK(run(10.5, 20, &A, 1, false) > 0);
    OK(run(20, 30, &A, 1, true) == -1);

    // no pings needed while data flows
    fresh();
    s.pong = 0.1;
    for (double t = 1; t < 60; t += 1) { A.una++; OK(srv_step(&s, t, &A, 1)); }

    // the server never answers pings: a silent session keeps its sign for a minute, not for ever
    fresh();
    off = run(0, 200, &A, 1, false);
    OK(off > 60 && off < 62);

    // the screen was off for an hour: nobody looked, so nobody is given up
    fresh();
    OK(run(0, 10, &A, 1, true) == -1);
    srv_resume(&s, 3600);
    OK(run(3600, 3602, &A, 1, false) == -1 && run(3602, 3610, &A, 1, true) == -1);

    // more connections than we keep
    static srv_conn many[SRV_CONNS + 5];
    for (int i = 0; i < SRV_CONNS + 5; i++) many[i].port = (uint16_t)(i + 1);
    fresh();
    OK(srv_step(&s, 1, many, SRV_CONNS + 5) && s.n == SRV_CONNS);
}

static void hold(void) {   // show --for 30
    fresh();
    s.hold = 130;
    OK(run(100, 129.5, NULL, 0, false) == -1);
    double off = run(130, 140, NULL, 0, false);
    OK(off >= 130 && off <= 131);
}

static void clean(const char *in, const char *want) {
    char t[256], label[400];
    snprintf(t, sizeof t, "%s", in);
    srv_clean(t);
    if (strcmp(t, want)) { printf("\"%s\" became \"%s\"\n", in, t); g_bad++; }
    srv_label(label, sizeof label, "Workshop", t);
    OK(!strncmp(label, "Workshop, from the server", 25));
}

int main(void) {
    OK(srv_addr_parse("192.0.2.9", &g_who[0]) && srv_is_v4(&g_who[0]));
    OK(srv_addr_parse("2001:db8::9", &g_who[1]) && !srv_is_v4(&g_who[1]));
    srv_addr x;
    OK(!srv_addr_parse("Workshop", &x) && !srv_addr_parse("", &x) && !srv_addr_parse("192.0.2", &x) && !srv_addr_parse("192.0.2.9/8", &x));
    list();
    rules();
    broken();
    hold();
    clean("installing updates", "installing updates");
    clean("a\nrow 2\r\n\tb \n", "a row 2 b");     // no line of our own protocol can be smuggled in
    clean("ayarları değiştiriyor 🔧", "ayarları değiştiriyor 🔧");
    clean("\xc3(\xff \x1b[31m", "( [31m");
    clean("123456789 123456789 123456789 123456789 123456789 123456789 123456789", "123456789 123456789 123456789 123456789 123456789 123456789");
    clean("", "");
    char label[64];
    srv_label(label, sizeof label, "", "x");
    OK(!strcmp(label, "From the server · x"));
    puts(g_bad ? "FAILED" : "ok");
    return g_bad != 0;
}
