/* Reads hex words (one per line) and prints the C classifier's family id. */
#include <stdio.h>
#include <stdlib.h>
#include "ipa_classify.h"
int main(void)
{
    char line[64];
    while (fgets(line, sizeof line, stdin)) printf("%d\n", ipa_classify((uint32_t)strtoul(line, 0, 16)));
    return 0;
}
