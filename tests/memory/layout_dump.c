/* Prints the stats layout (offsets/sizes) as JSON for tools/memory/layout.py parity. */
#include <stddef.h>
#include <stdio.h>
#include "ipa_stats.h"
#define F(T, m) printf("  \"%s.%s\": [%zu, %zu],\n", #T, #m, offsetof(struct T, m), sizeof(((struct T *)0)->m))
int main(void)
{
    printf("{\n");
    F(ipa_stats, magic); F(ipa_stats, version); F(ipa_stats, header_size); F(ipa_stats, total_size);
    F(ipa_stats, n_src); F(ipa_stats, pid); F(ipa_stats, status); F(ipa_stats, exit_code); F(ipa_stats, flags);
    F(ipa_stats, start_unix_ns); F(ipa_stats, start_mach); F(ipa_stats, tb_numer); F(ipa_stats, tb_denom);
    F(ipa_stats, last_update_mach); F(ipa_stats, image_slide); F(ipa_stats, image_vmbase); F(ipa_stats, image_uuid);
    F(ipa_stats, mode); F(ipa_stats, handler_addr); F(ipa_stats, n_maps); F(ipa_stats, events_head);
    F(ipa_stats, events_dropped); F(ipa_stats, samples_head); F(ipa_stats, hist_head); F(ipa_stats, unattr_n);
    F(ipa_stats, sites_used); F(ipa_stats, counts); F(ipa_stats, lost); F(ipa_stats, published); F(ipa_stats, rejects);
    F(ipa_stats, first_unknown); F(ipa_stats, first_unsafe); F(ipa_stats, first_foreign); F(ipa_stats, maps);
    F(ipa_stats, sites); F(ipa_stats, hist); F(ipa_stats, events); F(ipa_stats, samples); F(ipa_stats, unattr);
    F(ipa_stats_site, key); F(ipa_stats_site, count); F(ipa_stats_site, word); F(ipa_stats_site, family);
    F(ipa_stats_site, source); F(ipa_stats_site, first_mach);
    F(ipa_stats_map, seq); F(ipa_stats_map, gen); F(ipa_stats_map, source); F(ipa_stats_map, flags); F(ipa_stats_map, via);
    F(ipa_stats_map, prot); F(ipa_stats_map, lo); F(ipa_stats_map, hi); F(ipa_stats_map, base);
    F(ipa_stats_map, created_mach); F(ipa_stats_map, order); F(ipa_stats_map, fileoff);
    F(ipa_stats_event, mach); F(ipa_stats_event, kind); F(ipa_stats_event, tid); F(ipa_stats_event, a);
    F(ipa_stats_event, b); F(ipa_stats_event, c); F(ipa_stats_event, d);
    F(ipa_stats_hist, mach); F(ipa_stats_hist, phys_footprint); F(ipa_stats_hist, resident); F(ipa_stats_hist, user_us);
    F(ipa_stats_hist, system_us); F(ipa_stats_hist, counts); F(ipa_stats_hist, rejects);
    F(ipa_stats_sample, mach); F(ipa_stats_sample, lo); F(ipa_stats_sample, len); F(ipa_stats_sample, hash);
    F(ipa_stats_sample, map_slot); F(ipa_stats_sample, map_gen); F(ipa_stats_sample, nunsup); F(ipa_stats_sample, off);
    F(ipa_stats_sample, word);
    F(ipa_stats_unattr, lo); F(ipa_stats_unattr, hi); F(ipa_stats_unattr, prot); F(ipa_stats_unattr, tag);
    F(ipa_stats_unattr, first_mach);
    F(ipa_stats_first, set); F(ipa_stats_first, pc); F(ipa_stats_first, offset); F(ipa_stats_first, value);
    F(ipa_stats_first, word); F(ipa_stats_first, slot); F(ipa_stats_first, gen); F(ipa_stats_first, source);
    F(ipa_stats_first, family); F(ipa_stats_first, reason); F(ipa_stats_first, tid);
    printf("  \"sizeof.ipa_stats\": [0, %zu],\n", sizeof(struct ipa_stats));
    printf("  \"sizeof.ipa_stats_hist\": [0, %zu]\n}\n", sizeof(struct ipa_stats_hist));
    return 0;
}
