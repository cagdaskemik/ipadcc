/* Device fixture for the NewTerm tty output filter (shim/runtime/ipa_tty.c).
 *   ttyfix            writes one marked line per entry point to stdout:
 *                     write, write$NOCANCEL, writev, writev$NOCANCEL
 * Each line is  <tag>:[ESC[>4;2m][ESC[?u]A<NBSP>B[ESC[1m]C[ESC[22m]|  ; run it under script(1)
 * with TERM_PROGRAM=NewTerm (filtered: "<tag>:A B\e[1mC\e[22m|") and without (bytes unchanged).
 * Link with libccshim.dylib first (as claude does).
 */
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

extern ssize_t write_nc(int, const void *, size_t) __asm("_write$NOCANCEL");
extern ssize_t writev_nc(int, const struct iovec *, int) __asm("_writev$NOCANCEL");

#define BODY "\x1b[>4;2m\x1b[?uA\xc2\xa0" "B\x1b[1mC\x1b[22m|\n"

int main(void)
{
    static const char w[] = "w:" BODY, n[] = "n:" BODY;
    write(1, w, sizeof w - 1);
    write_nc(1, n, sizeof n - 1);
    static const char a[] = "\x1b[>4;2m\x1b[?uA\xc2\xa0", b[] = "B\x1b[1mC\x1b[22m|\n";
    struct iovec v[3] = {{"v:", 2}, {(void *)a, sizeof a - 1}, {(void *)b, sizeof b - 1}};
    writev(1, v, 3);
    v[0].iov_base = "x:";
    writev_nc(1, v, 3);
    return 0;
}
