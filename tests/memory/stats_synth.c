/* Writes a synthetic stats file with known contents for tests/memory/test_report.py. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ipa_stats.h"

static void site(struct ipa_stats *st, unsigned i, unsigned slot, uint64_t off, uint32_t word, unsigned fam,
                 unsigned src, uint64_t count)
{
    struct ipa_stats_site *s = &st->sites[i];
    s->key = IPA_SITE_KEY(slot, 0, off);
    s->word = word; s->family = (uint8_t)fam; s->source = (uint8_t)src; s->count = count;
    s->first_mach = 1000 + i;
}

int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    struct ipa_stats *st = calloc(1, sizeof *st);
    st->magic = IPA_STATS_MAGIC; st->version = IPA_STATS_VERSION; st->header_size = 256;
    st->total_size = sizeof *st; st->pid = 4242; st->status = IPA_ST_EXITED; st->flags = 1 | 2 | 8;
    st->tb_numer = 125; st->tb_denom = 3;           /* 24 MHz timebase as on A9X */
    st->start_mach = 1000; st->last_update_mach = 1000 + 24000000ull * 3 / 2;   /* 1500 ms */
    st->image_vmbase = 0x100000000ull; st->image_slide = 0x4000;
    memcpy(st->mode, "probe", 5);
    st->counts[IPA_SRC_TEXT][IPA_FAM_PAC] = 3;
    st->counts[IPA_SRC_TEXT][IPA_FAM_RCPC] = 2;
    st->counts[IPA_SRC_TEXT][IPA_FAM_LSE] = 5;
    st->counts[IPA_SRC_JIT][IPA_FAM_UNKNOWN] = 1;
    st->lost[IPA_SRC_TEXT][IPA_FAM_LSE] = 1;
    site(st, 7, 2, 0x4818, 0xdac143fe, IPA_FAM_PAC, IPA_SRC_TEXT, 3);
    site(st, 9, 2, 0x4824, 0xf8bfc109, IPA_FAM_RCPC, IPA_SRC_TEXT, 2);
    site(st, 100, 2, 0x48dc, 0x38298109, IPA_FAM_LSE, IPA_SRC_TEXT, 3);
    site(st, 101, 2, 0x4900, 0xb8690109, IPA_FAM_LSE, IPA_SRC_TEXT, 1);
    site(st, 200, 17, 0x40, 0x00000000, IPA_FAM_UNKNOWN, IPA_SRC_JIT, 1);
    st->sites_used = 5;
    st->rejects[IPA_REJ_ENTRIES] = 11; st->rejects[IPA_REJ_HANDLED] = 10; st->rejects[IPA_REJ_UNRECOGNIZED] = 1;
    struct ipa_stats_first *f = &st->first_unknown;
    f->set = 1; f->pc = 0x280000040ull; f->offset = 0x40; f->word = 0; f->slot = 17; f->gen = 3;
    f->source = IPA_SRC_JIT; f->family = IPA_FAM_UNKNOWN; f->reason = 0;
    st->n_maps = 18;
    struct ipa_stats_map *m = &st->maps[17];
    m->gen = 3; m->source = IPA_SRC_JIT; m->flags = 1; m->via = IPA_VIA_MMAP; m->prot = 7;
    m->lo = 0x280000000ull; m->hi = 0x284000000ull; m->base = m->lo; m->order = 1; m->created_mach = 2000;
    st->maps[2].lo = 0x100004000ull; st->maps[2].hi = 0x100510000ull; st->maps[2].flags = 3; st->maps[2].via = 1;
    st->hist_head = 2;
    for (int k = 0; k < 2; k++) {
        st->hist[k].mach = 1000 + 24000000ull * (k + 1) / 2 * 0 + (uint64_t)(k + 1) * 24000000ull / 3 * 3 / 3;
        st->hist[k].counts[IPA_SRC_TEXT][IPA_FAM_LSE] = (uint64_t)(k + 1) * 2;
        st->hist[k].phys_footprint = 1000000u * (k + 1);
        st->hist[k].rejects[IPA_REJ_HANDLED] = (uint64_t)k;
    }
    st->events_head = 1;
    st->events[0].kind = IPA_EV_HANDLER_INSTALLED; st->events[0].mach = 1000; st->events[0].a = 0x1234;
    st->samples_head = 1;
    st->samples[0].lo = 0x280000000ull; st->samples[0].len = 64; st->samples[0].nunsup = 1;
    st->samples[0].off[0] = 8; st->samples[0].word[0] = 0x1e7e0001; st->samples[0].map_slot = 17;
    st->samples[0].map_gen = 3;
    FILE *o = fopen(argv[1], "wb");
    if (!o || fwrite(st, sizeof *st, 1, o) != 1) return 1;
    fclose(o);
    return 0;
}
