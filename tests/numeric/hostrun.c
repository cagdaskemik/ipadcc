/* Host (x86_64/arm64 Linux) driver for ipa_numeric. Pure integer handler code
 * compiles natively. Protocol on stdin/stdout, little-endian, repeated:
 *   in:  uint32 word, struct ipa_ctx (sizeof bytes)
 *   out: int32 rc, struct ipa_ctx (after the call)
 * `hostrun --layout` prints the struct layout for the Python side. */
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#include "runtime/ctx.h"

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--layout")) {
        printf("{\"size\":%zu,\"x\":%zu,\"sp\":%zu,\"pc\":%zu,\"q\":%zu,\"nzcv\":%zu,\"fpcr\":%zu,\"fpsr\":%zu}\n",
               sizeof(struct ipa_ctx), offsetof(struct ipa_ctx, x), offsetof(struct ipa_ctx, sp),
               offsetof(struct ipa_ctx, pc), offsetof(struct ipa_ctx, q), offsetof(struct ipa_ctx, nzcv),
               offsetof(struct ipa_ctx, fpcr), offsetof(struct ipa_ctx, fpsr));
        return 0;
    }
    struct ipa_ctx c;
    unsigned int w;
    while (fread(&w, 4, 1, stdin) == 1 && fread(&c, sizeof c, 1, stdin) == 1) {
        int rc = ipa_numeric(w, &c);
        fwrite(&rc, 4, 1, stdout);
        fwrite(&c, sizeof c, 1, stdout);
        fflush(stdout);
    }
    return 0;
}
