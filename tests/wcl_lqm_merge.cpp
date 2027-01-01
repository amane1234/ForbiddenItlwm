#include "../ForbiddenItlwm/WCL/WCL.hpp"
#include <cassert>
#include <cstdio>
#include <initializer_list>

int main() {
    int32_t reported = 100;
    unsigned calls = 0;
    auto off = [&](int32_t quality) { assert(quality == -2); ++calls; };
    AirportWCL::resetLinkQuality(reported, off);
    assert(reported == 0 && calls == 1);
    AirportWCL::resetLinkQuality(reported, off);
    assert(calls == 1);
    reported = 100;
    AirportWCL::resetLinkQuality(reported, off);
    assert(reported == 0 && calls == 2);

    AirportWCL::LqmBeaconUpdate update {};
    assert(AirportWCL::makeBeaconUpdate(3, update));
    AirportWCL::setBeaconRadio(update, -60, -95);
    assert(update.noiseValid && update.noise == -95);
    assert(update.snrValid && update.snr == 35);
    assert(update.receivedDelta == 3 && update.scheduledDelta == 0);
    const auto *bytes = reinterpret_cast<const uint8_t *>(&update);
    assert(bytes[8] == 0 && bytes[9] == 0 && bytes[10] == 0);
    assert(bytes[0x12] == 0 && bytes[0x13] == 0); // no CCA
    for (int noise : {0, 5, -127, -121, -128}) {
        update = {};
        AirportWCL::setBeaconRadio(update, -60, noise);
        assert(!update.noiseValid && !update.snrValid);
    }
    update = {};
    AirportWCL::setBeaconRadio(update, 0, -95);
    assert(!update.noiseValid && !update.snrValid);
    update = {};
    AirportWCL::setBeaconRadio(update, -50, -120);
    assert(update.noiseValid && update.noise == -120 && update.snr == 70);

    update = {};
    AirportWCL::setReceivedFrames(update, 120, 120);   // quiet link: RSSI only
    AirportWCL::setReceivedFrames(update, 10, 120);    // counters set back to zero by a restart
    assert(!update.rxFrames && !update.snapshotValid && !update.countersValid);
    AirportWCL::setReceivedFrames(update, 150, 120);
    assert(update.rxFrames == 30 && update.snapshotValid && update.countersValid);
    assert(bytes[0x24] == 30 && !update.beaconValid && !update.receivedDelta);

    constexpr uint64_t s = 1000000000ULL;
    assert(AirportWCL::beaconUpdateDue(5 * s, 0, 30));               // first after a join
    assert(!AirportWCL::beaconUpdateDue(119 * s, 100 * s, 30));
    assert(AirportWCL::beaconUpdateDue(120 * s, 100 * s, 30));       // 20 s at most
    assert(AirportWCL::beaconUpdateDue(105 * s, 100 * s, 5));
    assert(AirportWCL::beaconUpdateDue(100 * s, 100 * s - 1, 0));    // every update
    puts("WCL stop reset, measured SNR/noise, received frames and beacon interval: passed");
}
