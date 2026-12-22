/* Host test for the NewTerm tty output filter core (shim/runtime/ipa_tty.c, no interposing).
 *   cc -DIPA_TTY_HOST_TEST -I shim/runtime tests/memory/test_tty_host.c -o t && ./t
 */
#define IPA_TTY_HOST_TEST 1
#include "../../shim/runtime/ipa_tty.c"

#include <stdio.h>

static int fails, checks;
static uint8_t sink[1 << 20];
static size_t sink_n;
static size_t cap_per_call; /* 0 = unlimited */
static int fail_after;      /* calls before EAGAIN, -1 = never */

static ssize_t fake_write(int fd, const void *b, size_t n)
{
    (void)fd;
    if (fail_after == 0) {
        errno = EAGAIN;
        return -1;
    }
    if (fail_after > 0) fail_after--;
    if (cap_per_call && n > cap_per_call) n = cap_per_call;
    memcpy(sink + sink_n, b, n);
    sink_n += n;
    return (ssize_t)n;
}

static void check(const char *name, int ok)
{
    checks++;
    if (!ok) {
        fails++;
        printf("FAIL %s\n", name);
    }
}

/* the reference filter: whole buffer at once */
static size_t ref(const uint8_t *b, size_t n, uint8_t *out)
{
    size_t k = 0;
    for (size_t i = 0; i < n;) {
        int rep;
        size_t c = tty_match(b, i, n, &rep);
        if (!c) out[k++] = b[i++];
        else {
            if (rep >= 0) out[k++] = (uint8_t)rep;
            i += c;
        }
    }
    return k;
}

static void expect(const char *name, const char *in, size_t n, const char *want, size_t wn)
{
    sink_n = 0;
    cap_per_call = 0;
    fail_after = -1;
    ssize_t r = tty_write(fake_write, 1, in, n);
    int ok = r == (ssize_t)n && sink_n == wn && !memcmp(sink, want, wn);
    if (!ok) printf("  got r=%zd n=%zu out=%zu\n", r, n, sink_n);
    check(name, ok);
}

#define S(x) x, sizeof(x) - 1

int main(void)
{
    expect("plain", S("hello \x1b[1mworld\x1b[22m"), S("hello \x1b[1mworld\x1b[22m"));
    expect("nbsp+prompt", S("\xe2\x9d\xaf\xc2\xa0" "batte"), S("> batte"));
    expect("other-e2", S("\xe2\x94\x80\xe2\x8f\xb5\xe2\x9d\xae\xe2"), S("\xe2\x94\x80\xe2\x8f\xb5\xe2\x9d\xae\xe2"));
    expect("split-prompt-passes", S("a\xe2\x9d"), S("a\xe2\x9d"));
    expect("kitty-query", S("\x1b[>0q\x1b[?u\x1b]7501;?\x07\x1b[c"), S("\x1b[>0q\x1b]7501;?\x07\x1b[c"));
    expect("kitty-push-pop-set", S("a\x1b[>1ub\x1b[<uc\x1b[<3ud\x1b[=1;1ue"), S("abcde"));
    expect("modifyOtherKeys", S("x\x1b[>4;2my\x1b[>4;1mz\x1b[>4m"), S("xyz"));
    expect("private-m-query", S("\x1b[?4m!"), S("!"));
    expect("keep-sgr-and-scorc", S("\x1b[4mU\x1b[24m\x1b[u\x1b[s\x1b[38;5;174m"), S("\x1b[4mU\x1b[24m\x1b[u\x1b[s\x1b[38;5;174m"));
    expect("keep-dec-modes", S("\x1b[?1049h\x1b[?2004h\x1b[?25l\x1b[?2026$p"), S("\x1b[?1049h\x1b[?2004h\x1b[?25l\x1b[?2026$p"));
    expect("split-csi-passes", S("abc\x1b[?"), S("abc\x1b[?"));
    expect("split-nbsp-passes", S("abc\xc2"), S("abc\xc2"));
    expect("other-c2", S("\xc2\xb7 \xc2\xa9"), S("\xc2\xb7 \xc2\xa9"));
    expect("only-dropped", S("\x1b[?u"), "", 0);
    check("needs", tty_needs((const uint8_t *)S("a\xc2\xa0")) && tty_needs((const uint8_t *)S("\x1b[>4;2m")) && !tty_needs((const uint8_t *)S("\x1b[?25l\x1b[1m\xc2\xb7")));

    /* tmux mode: characters only, every CSI passes */
    g_tty_csi = 0;
    expect("tmux-chars", S("\xe2\x9d\xaf\xc2\xa0" "ab"), S("> ab"));
    expect("tmux-csi-kept", S("\x1b[>4;2m\x1b[?u\x1b[<u"), S("\x1b[>4;2m\x1b[?u\x1b[<u"));
    check("tmux-needs", tty_needs((const uint8_t *)S("x\xc2\xa0")) && !tty_needs((const uint8_t *)S("\x1b[>4;2m")));
    g_tty_csi = 1;

    /* long buffer over several chunks with patterns on chunk edges; short writes and EAGAIN */
    static uint8_t big[100000], want[100000];
    uint32_t x = 12345;
    for (size_t i = 0; i < sizeof big; i++) {
        x = x * 1103515245 + 12345;
        unsigned r = (x >> 16) % 40;
        big[i] = r == 0 ? 0xC2 : r == 1 ? 0xA0 : r == 2 ? 0x1b : r == 3 ? '[' : r == 4 ? '?' : r == 5 ? 'u' : r == 6 ? '>' : r == 7 ? 'm' : (uint8_t)('a' + r);
    }
    for (int rep = 0; rep < 300; rep++) { /* sprinkle full patterns */
        size_t at = (size_t)(rep * 331) % (sizeof big - 8);
        memcpy(big + at, rep & 1 ? "\x1b[?u" : "\xc2\xa0", rep & 1 ? 4 : 2);
    }
    size_t wn = ref(big, sizeof big, want);
    size_t caps[] = {0, 1, 7, 4095, 4096, 4097};
    for (size_t c = 0; c < sizeof caps / sizeof caps[0]; c++) {
        sink_n = 0;
        cap_per_call = caps[c];
        fail_after = -1;
        size_t done = 0;
        int calls = 0;
        while (done < sizeof big && calls++ < 300000) {
            fail_after = calls % 5 == 0 ? 0 : -1; /* some calls fail with EAGAIN before writing */
            ssize_t r = tty_write(fake_write, 1, big + done, sizeof big - done);
            if (r < 0) {
                if (errno != EAGAIN) break;
                continue;
            }
            done += (size_t)r;
        }
        char name[64];
        snprintf(name, sizeof name, "big cap=%zu", caps[c]);
        check(name, done == sizeof big && sink_n == wn && !memcmp(sink, want, wn));
    }
    printf("%s: %d tty filter checks, %d failures\n", fails ? "FAIL" : "PASS", checks, fails);
    return fails != 0;
}
