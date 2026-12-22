/* Reads hex words, prints "kind size op order rn rt rs sext dst64 imm" or "none". */
#include <stdio.h>
#include <stdlib.h>
#include "ipa_memory.h"
int main(void)
{
    char line[64];
    while (fgets(line, sizeof line, stdin)) {
        struct ipa_mem_insn d;
        uint32_t w = (uint32_t)strtoul(line, 0, 16);
        if (ipa_memory_decode(w, &d))
            printf("%u %u %u %u %u %u %u %u %u %d\n", d.kind, d.size, d.op, d.order, d.rn, d.rt, d.rs, d.sext, d.dst64, d.imm);
        else
            printf("none\n");
    }
    return 0;
}
