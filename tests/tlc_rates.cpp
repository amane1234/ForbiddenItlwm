// ItlTlcRates.hpp: no two-stream HT rates for an access point in static SM power save (iwlwifi's rs_fw_set_supp_rates).
#include <ItlTlcRates.hpp>
#include <cassert>
#include <cstdio>

using namespace ItlTlc;

int main()
{
    // The SM power save field: 0 static, 1 dynamic, 3 disabled; the other bits don't matter.
    assert(htStaticSmps(0x0000));
    assert(htStaticSmps(0xfff3));
    assert(!htStaticSmps(0x0004));
    assert(!htStaticSmps(0x000c));
    assert(!htStaticSmps(0x01ef));

    // Every value of the 16-bit HT capabilities, against the field read the long way.
    for (uint32_t caps = 0; caps < 0x10000; caps++) {
        const unsigned smps = (caps & 0x000c) >> 2;   // IEEE80211_HTCAP_SMPS_MASK, _SHIFT
        assert(htStaticSmps(caps) == (smps == 0));
        assert(!htTwoStreams(caps, 1));
        assert(htTwoStreams(caps, 2) == (smps != 0));
    }

    std::printf("tlc_rates: ok\n");
    return 0;
}
