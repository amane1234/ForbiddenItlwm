// When the station's firmware power management may sleep over DTIM beacons, and for how many of them.
//
// The formula is iwl_mvm_power_config_skip_dtim()'s: not for a DTIM interval of 10 or more, not on a radar channel
// (a channel switch announcement must not be slept through), and otherwise as many as fit in 900 TU. Linux uses that
// number only while the host itself is asleep (D3); awake it skips none, or two with the low-power scheme.
#pragma once

#include <stdint.h>

namespace ItlPower {

// The access point's DTIM period is only in its beacons. Until one was heard (0) nothing may be assumed about it, and
// the radio stays awake: mac80211 allows the power saving only once it has a beacon.
inline bool dtimKnown(unsigned dtimPeriod)
{
    return dtimPeriod != 0;
}

// skip_dtim_periods of the MAC power command; 0 = wake for every DTIM.
inline uint8_t skipDtims(unsigned dtimPeriod, unsigned beaconInterval, bool radarChannel)
{
    if (!dtimKnown(dtimPeriod) || dtimPeriod >= 10 || beaconInterval == 0 || radarChannel)
        return 0;
    const unsigned skip = 900 / (dtimPeriod * beaconInterval);
    if (skip < 2)
        return 0;
    return skip > 255 ? 255 : (uint8_t)skip;
}

// Whether the firmware may receive the beacons in its low-power mode, as iwl_mvm_power_build_cmd(): only if they are sent at
// 1 or 6 Mbit/s. `rate` is the rate word of a received beacon (RATE_MCS_*, version 2): a CCK or OFDM rate by its number.
inline bool lowRateBeacon(uint32_t rate)
{
    return (rate >> 8 & 7) <= 1 && (rate & 0xf) == 0;
}

}  // namespace ItlPower
