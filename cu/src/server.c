#include "server.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

bool srv_addr_parse(const char *s, srv_addr *a) {
    memset(a, 0, sizeof *a);
    if (inet_pton(AF_INET, s, a->b + 12) == 1) {
        a->b[10] = a->b[11] = 0xff;
        return true;
    }
    return inet_pton(AF_INET6, s, a->b) == 1;
}

bool srv_is_v4(const srv_addr *a) {
    static const uint8_t head[12] = {[10] = 0xff, [11] = 0xff};
    return !memcmp(a->b, head, 12);
}

// The list is a header, then for each connection a row of records {u32 length, u32 kind, ...}, each rounded up to 8
// bytes, then the header again. Offsets from struct xinpcb_n and struct xtcpcb_n (packed to 4) in Apple's xnu-8792 and
// xnu-8796, iOS 16.
enum {
    HEAD = 24,
    KIND_INPCB = 0x10,
    KIND_TCPCB = 0x20,
    IN_FPORT = 16,
    IN_LPORT = 18,
    IN_VFLAG = 44,
    IN_FADDR = 48,
    IN_SIZE = 80,
    TCP_STATE = 36,
    TCP_UNA = 48,
    TCP_NXT = 80,
    TCP_SIZE = 84,
    ESTABLISHED = 4,
    V4 = 1
};

static uint32_t u32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

int srv_connections(const void *list, size_t len, const srv_addr *who, int nwho, srv_conn *out, int max) {
    const uint8_t *p = list, *end = p + len;
    if (len < HEAD || u32(p) != HEAD) return -1;
    int n = 0;
    bool ours = false;
    srv_conn c = {0};
    for (p += HEAD; end - p >= 8;) {
        uint32_t size = u32(p), kind = u32(p + 4);
        if (size == HEAD && end - p < HEAD + 8) return n;   // the closing header
        if (size < 8 || size > (size_t)(end - p)) return -1;
        if (kind == KIND_INPCB) {
            if (size < IN_SIZE) return -1;
            ours = false;
            memset(&c, 0, sizeof c);
            memcpy(c.from.b, p + IN_FADDR, 16);
            if (p[IN_VFLAG] & V4) {
                memset(c.from.b, 0, 10);
                c.from.b[10] = c.from.b[11] = 0xff;
            }
            c.port = (uint16_t)(p[IN_FPORT] << 8 | p[IN_FPORT + 1]);
            if ((p[IN_LPORT] << 8 | p[IN_LPORT + 1]) == 22)
                for (int i = 0; i < nwho; i++) ours = ours || !memcmp(c.from.b, who[i].b, 16);
        } else if (kind == KIND_TCPCB) {
            if (size < TCP_SIZE) return -1;
            if (ours && u32(p + TCP_STATE) == ESTABLISHED && n < max) {
                c.una = u32(p + TCP_UNA);
                c.nxt = u32(p + TCP_NXT);
                out[n++] = c;
            }
            ours = false;
        }
        size_t step = ((size_t)size + 7) & ~(size_t)7;
        p = step > (size_t)(end - p) ? end : p + step;
    }
    return n;
}

static bool same(const srv_conn *a, const srv_conn *b) {
    return a->port == b->port && !memcmp(a->from.b, b->from.b, 16);
}

bool srv_step(srv_state *s, double now, const srv_conn *c, int n) {
    srv_seen next[SRV_CONNS];
    double quiet = s->pong > 0 ? SRV_QUIET : SRV_QUIET_NO_PING, lost = s->pong > 0 ? SRV_LOST : SRV_QUIET_NO_PING;
    bool silent = false;
    if (n > SRV_CONNS) n = SRV_CONNS;
    s->open = s->alive = 0;
    for (int i = 0; i < n; i++) {
        srv_seen k = {c[i], now, false};
        for (int j = 0; j < s->n; j++)
            if (same(&c[i], &s->seen[j].c) && c[i].una == s->seen[j].c.una && c[i].nxt == s->seen[j].c.nxt)
                k = s->seen[j];
        double since = now - (k.heard > s->pong ? k.heard : s->pong);
        if (since > lost) k.lost = true;
        if (!k.lost && since <= quiet)
            s->open++;
        else
            silent = true;
        s->alive += !k.lost;
        next[i] = k;
    }
    memcpy(s->seen, next, sizeof next[0] * (size_t)n);
    s->n = n;
    bool want = s->open || now < s->hold;
    if (want) {
        if (!s->on) s->shown = now;
        s->needed = now;
        s->on = true;
    } else if (s->on && now >= s->shown + SRV_MIN_SHOWN && (silent || now >= s->needed + SRV_LINGER)) {
        s->on = false;
        s->off = now;
    }
    return s->on;
}

void srv_resume(srv_state *s, double now) {
    for (int i = 0; i < s->n; i++)
        if (!s->seen[i].lost) s->seen[i].heard = now;
}

void srv_clean(char *t) {
    char *w = t;
    int chars = 0;
    for (unsigned char *r = (unsigned char *)t; *r;) {
        int k = *r < 0x80                 ? 1
                : *r >= 0xc2 && *r < 0xe0 ? 2
                : *r >= 0xe0 && *r < 0xf0 ? 3
                : *r >= 0xf0 && *r < 0xf5 ? 4
                                          : 0,
            i = 1;
        while (i < k && (r[i] & 0xc0) == 0x80) i++;
        if (!k || i < k) {
            r++;
            continue;
        }   // not UTF-8
        bool control = *r < 0x20 || *r == 0x7f || (*r == 0xc2 && r[1] < 0xa0);
        if (control) {
            if (w > t && w[-1] != ' ') {
                *w++ = ' ';
                chars++;
            }
        } else {
            memmove(w, r, (size_t)k);
            w += k;
            chars++;
        }
        r += k;
        if (chars == 60) break;
    }
    while (w > t && w[-1] == ' ') w--;
    *w = 0;
}

void srv_label(char *out, size_t size, const char *name, const char *text) {
    snprintf(out, size, "%s%s%s%s", name, *name ? ", from the server" : "From the server", *text ? " · " : "", text);
}
