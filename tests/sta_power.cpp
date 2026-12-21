// ItlStaPower.hpp and ItlAmsduTx.hpp: DTIM skipping, and the header and FIFO rules of an A-MSDU to the access point.
#include <ItlAmsduTx.hpp>
#include <ItlStaPower.hpp>
#include <cassert>
#include <cstdio>
#include <cstring>

int main()
{
    // Unknown period (no beacon yet): it used to count as 1, which slept over 9 beacons whatever the real period was.
    assert(!ItlPower::dtimKnown(0));
    assert(ItlPower::skipDtims(0, 100, false) == 0);
    assert(ItlPower::skipDtims(1, 100, false) == 9);
    assert(ItlPower::skipDtims(3, 100, false) == 3);
    assert(ItlPower::skipDtims(5, 100, false) == 0);    // one fits: that is every DTIM
    assert(ItlPower::skipDtims(1, 100, true) == 0);     // radar channel
    assert(ItlPower::skipDtims(1, 0, false) == 0);
    assert(ItlPower::skipDtims(10, 1, false) == 0);
    assert(ItlPower::skipDtims(1, 1, false) == 255);
    for (unsigned period = 0; period < 256; ++period)
        for (unsigned interval = 0; interval < 2000; ++interval) {
            const unsigned skip = ItlPower::skipDtims(period, interval, false);
            assert(skip == 0 || (skip >= 2 && skip * period * interval <= 900));
        }

    // One LMAC unless the firmware is CDB; there the 2.4 GHz band is the first.
    assert(ItlAmsduTx::fifoLmac(false, false) == 0);
    assert(ItlAmsduTx::fifoLmac(false, true) == 0);
    assert(ItlAmsduTx::fifoLmac(true, true) == 0);
    assert(ItlAmsduTx::fifoLmac(true, false) == 1);

    const uint8_t bssid[6] = {2, 0, 0, 0, 0, 1};
    uint8_t addr3[6] = {2, 0, 0, 0, 0, 9};
    ItlAmsduTx::outerAddress3(addr3, bssid);
    assert(std::memcmp(addr3, bssid, 6) == 0);

    std::printf("sta_power: ok\n");
    return 0;
}
