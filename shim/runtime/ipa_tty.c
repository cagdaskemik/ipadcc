/* NewTerm tty output filter.
 *
 * NewTerm 3.0~beta1 (ws.hbang.newterm3) = SwiftTerm 7f8d542 (2022-12) for parsing plus its own
 * SwiftUI renderer (Common/VT100/StringSupplier.swift). Four defects garble claude's TUI there:
 *
 *  1. SwiftTerm dispatches CSI by final byte and cmdCharAttributes ignores the private marker,
 *     so a private-mode "m" query or setting (xterm modifyOtherKeys CSI > 4 ; Pv m, CSI ? Pp m)
 *     is executed as SGR: 4 = underline, 1 = bold, 2 = dim. claude never sends SGR 0 (it turns
 *     off only what it believes is on), so underline/bold then stick for the whole session.
 *  2. cmdRestoreCursor ignores the marker as well: the kitty keyboard sequences CSI ? u (query),
 *     CSI > Pf u (push), CSI < Pn u (pop), CSI = Pf ; Pm u (set) run DECRC, which in the alternate
 *     screen restores never-saved state: cursor home, attributes, charset and autowrap OFF.
 *  3. NewTerm sizes every attribute run as columns x cell width with its own wcwidth, which gives
 *     U+00A0 (NBSP) width 0, then draws the run with lineLimit(1): any run holding an NBSP is one
 *     cell too narrow and SwiftUI truncates its tail with an ellipsis. claude's prompt is
 *     U+276F U+00A0 <input>, so the last characters before the cursor show as "...".
 *     (SwiftTerm itself still advances the cursor one cell for NBSP; only the drawing is wrong.)
 *  4. The same run sizing assumes every width-1 character is one cell of the chosen font. U+276F
 *     (claude's prompt mark) is not in NewTerm's fonts; the fallback glyph is wider, so the input
 *     line run "<U+276F> <input>" overflows and its last ~2 characters show as an ellipsis.
 *
 * Fix, applied only to writes whose fd is the controlling terminal and only when NewTerm is the
 * terminal (TERM_PROGRAM or LC_TERMINAL = NewTerm), or forced with IPADCC_TTYFIX=1 (=0 disables).
 * Under tmux (TMUX set or TERM_PROGRAM=tmux; on this device it is attached from NewTerm) only the
 * two character rewrites apply; IPADCC_TTYFIX=1 still forces everything:
 *   - drop CSI sequences with a private marker (< = > ?) and final byte m or u;
 *   - write U+00A0 as a plain space (same one cell in SwiftTerm, width 1 in NewTerm's sizing);
 *   - write U+276F as ASCII '>' (one cell in every font).
 * Everything else passes byte for byte. A sequence split across two writes passes unchanged.
 * write/writev return values count bytes of the caller's buffer, partial writes included.
 * No allocation (writes can happen after fork).
 */
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

#define IPA_TTY_CHUNK 4096
#define IPA_TTY_SEQ_MAX 64 /* longest CSI considered; longer ones pass */
#define IPA_TTY_LEAD(c) ((c) == 0x1b || (c) == 0xC2 || (c) == 0xE2)

/* Which transforms run. Inside tmux only the two characters are rewritten: tmux parses CSI itself
 * (no SwiftTerm marker bug behind it) and claude uses CSI > 4 ; Pv m there for extended keys,
 * while tmux forwards U+276F and U+00A0 verbatim to the NewTerm it is attached to. */
static int g_tty_csi = 1;

/* One pattern at b[i] (n bytes available): returns bytes consumed (0 = no match) and sets *rep
 * to the replacement byte or -1 for "drop". */
static size_t tty_match(const uint8_t *b, size_t i, size_t n, int *rep)
{
    if (b[i] == 0xE2) { /* U+276F HEAVY RIGHT-POINTING ANGLE QUOTATION MARK ORNAMENT */
        if (i + 2 < n && b[i + 1] == 0x9D && b[i + 2] == 0xAF) {
            *rep = '>';
            return 3;
        }
        return 0;
    }
    if (b[i] == 0xC2) {
        if (i + 1 < n && b[i + 1] == 0xA0) {
            *rep = ' ';
            return 2;
        }
        return 0;
    }
    if (!g_tty_csi || b[i] != 0x1b || i + 2 >= n || b[i + 1] != '[') return 0;
    uint8_t m = b[i + 2];
    if (m != '<' && m != '=' && m != '>' && m != '?') return 0;
    size_t j = i + 3, lim = n - i > IPA_TTY_SEQ_MAX ? i + IPA_TTY_SEQ_MAX : n;
    while (j < lim && b[j] >= 0x30 && b[j] <= 0x3f) j++; /* parameter bytes */
    while (j < lim && b[j] >= 0x20 && b[j] <= 0x2f) j++; /* intermediates */
    if (j >= lim) return 0;                              /* incomplete or too long: pass through */
    if (b[j] == 'm' || b[j] == 'u') {
        *rep = -1;
        return j + 1 - i;
    }
    return 0;
}

static int tty_needs(const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        int rep;
        if (IPA_TTY_LEAD(b[i]) && tty_match(b, i, n, &rep)) return 1;
    }
    return 0;
}

/* Fill out[] from b[start..n): returns output length; omap[k] = input offset (relative to the
 * chunk start) of the unit that produced out[k]; omap[len] = input bytes taken (> 0 if start < n).
 * Input per chunk stays below 0xfff0 so omap fits 16 bits (a unit is at most IPA_TTY_SEQ_MAX). */
static size_t tty_chunk(const uint8_t *b, size_t n, size_t start, uint8_t *out, uint16_t *omap,
                        size_t *taken)
{
    size_t i = start, k = 0;
    while (i < n && k < IPA_TTY_CHUNK) {
        int rep = 0;
        size_t c = IPA_TTY_LEAD(b[i]) ? tty_match(b, i, n, &rep) : 0;
        if (!c) {
            omap[k] = (uint16_t)(i - start);
            out[k++] = b[i++];
        } else if (rep >= 0) {
            omap[k] = (uint16_t)(i - start);
            out[k++] = (uint8_t)rep;
            i += c;
        } else {
            i += c;
        }
        if (i - start >= 0xfff0 - IPA_TTY_SEQ_MAX) break;
    }
    omap[k] = (uint16_t)(i - start);
    *taken = i - start;
    return k;
}

typedef ssize_t (*ipa_write_fn)(int, const void *, size_t);

static ssize_t tty_write(ipa_write_fn real, int fd, const void *buf, size_t n)
{
    const uint8_t *b = (const uint8_t *)buf;
    uint8_t out[IPA_TTY_CHUNK];
    uint16_t omap[IPA_TTY_CHUNK + 1];
    size_t done = 0;
    while (done < n) {
        size_t taken;
        size_t len = tty_chunk(b, n, done, out, omap, &taken);
        if (len == 0) { /* chunk was only dropped sequences */
            done += taken;
            continue;
        }
        ssize_t w = real(fd, out, len);
        if (w < 0) return done ? (ssize_t)done : -1;
        if ((size_t)w < len) return (ssize_t)(done + omap[w]);
        done += taken;
    }
    return (ssize_t)n;
}

#ifndef IPA_TTY_HOST_TEST

extern ssize_t ipa_sys_write_nc(int, const void *, size_t) __asm("_write$NOCANCEL");
extern ssize_t ipa_sys_writev_nc(int, const struct iovec *, int) __asm("_writev$NOCANCEL");

static volatile int g_tty_mode = -1; /* -1 unknown, 0 off, 1 on */
static dev_t g_tty_rdev;

static int env_is(const char *k, const char *v)
{
    const char *e = getenv(k);
    return e && !strcmp(e, v);
}

static int tty_mode(void)
{
    int m = g_tty_mode;
    if (m >= 0) return m;
    const char *f = getenv("IPADCC_TTYFIX");
    m = f && f[0] == '1' ? 1 : f && f[0] == '0' ? 0 : env_is("TERM_PROGRAM", "NewTerm") || env_is("LC_TERMINAL", "NewTerm");
    if (!m && !(f && f[0] == '0')) {
        const char *t = getenv("TMUX");
        if ((t && *t) || env_is("TERM_PROGRAM", "tmux")) {
            g_tty_csi = 0;
            m = 1;
        }
    }
    if (m) {
        static const int fds[] = {1, 2, 0};
        struct stat st;
        m = 0;
        for (int i = 0; i < 3 && !m; i++) {
            if (isatty(fds[i]) && fstat(fds[i], &st) == 0 && S_ISCHR(st.st_mode)) {
                g_tty_rdev = st.st_rdev;
                m = 1;
            }
        }
    }
    g_tty_mode = m;
    return m;
}

static int tty_fd(int fd)
{
    if (tty_mode() != 1) return 0;
    struct stat st;
    return fstat(fd, &st) == 0 && S_ISCHR(st.st_mode) && st.st_rdev == g_tty_rdev;
}

static ssize_t ipa_write(int fd, const void *buf, size_t n)
{
    if (!buf || !n || !tty_needs((const uint8_t *)buf, n) || !tty_fd(fd)) return write(fd, buf, n);
    return tty_write(write, fd, buf, n);
}

static ssize_t ipa_write_nc(int fd, const void *buf, size_t n)
{
    if (!buf || !n || !tty_needs((const uint8_t *)buf, n) || !tty_fd(fd)) return ipa_sys_write_nc(fd, buf, n);
    return tty_write(ipa_sys_write_nc, fd, buf, n);
}

typedef ssize_t (*ipa_writev_fn)(int, const struct iovec *, int);

/* writev: unchanged unless some iovec holds a pattern; then each iovec goes through tty_write
 * in order and the sum is returned (stop at the first short or failed write). */
static ssize_t tty_writev(ipa_writev_fn realv, ipa_write_fn real, int fd, const struct iovec *iov, int cnt)
{
    int need = 0;
    for (int i = 0; iov && i < cnt && !need; i++)
        need = iov[i].iov_base && tty_needs((const uint8_t *)iov[i].iov_base, iov[i].iov_len);
    if (!need || !tty_fd(fd)) return realv(fd, iov, cnt);
    ssize_t total = 0;
    for (int i = 0; i < cnt; i++) {
        if (!iov[i].iov_len) continue;
        ssize_t w = tty_write(real, fd, iov[i].iov_base, iov[i].iov_len);
        if (w < 0) return total ? total : -1;
        total += w;
        if ((size_t)w < iov[i].iov_len) break;
    }
    return total;
}

static ssize_t ipa_writev(int fd, const struct iovec *iov, int cnt)
{
    return tty_writev(writev, write, fd, iov, cnt);
}

static ssize_t ipa_writev_nc(int fd, const struct iovec *iov, int cnt)
{
    return tty_writev(ipa_sys_writev_nc, ipa_sys_write_nc, fd, iov, cnt);
}

typedef struct {
    const void *rep;
    const void *orig;
} ipa_tty_interpose_t;

#define IPA_TTY_INTERPOSE(rep, orig, tag)                                                  \
    __attribute__((used)) static const ipa_tty_interpose_t ipa_tty_ip_##tag                \
        __attribute__((section("__DATA,__interpose"))) = {(const void *)(uintptr_t)&rep, \
                                                         (const void *)(uintptr_t)&orig}

IPA_TTY_INTERPOSE(ipa_write, write, write);
IPA_TTY_INTERPOSE(ipa_write_nc, ipa_sys_write_nc, write_nc);
IPA_TTY_INTERPOSE(ipa_writev, writev, writev);
IPA_TTY_INTERPOSE(ipa_writev_nc, ipa_sys_writev_nc, writev_nc);

#endif /* IPA_TTY_HOST_TEST */
