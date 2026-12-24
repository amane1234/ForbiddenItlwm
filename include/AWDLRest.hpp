// AirDrop's listener rests while macOS has AWDL off (-itlwmnoawdlrest keeps it there).
//
// The listener keeps the radio awake all the time, on AirDrop's channel or the Wi-Fi's, so the card's power management is
// off while it is there, and Wi-Fi shares the airtime with it. macOS turns AWDL off when nothing uses it and on again when
// it needs it (a Bluetooth advertisement of a device that wants to send, the share sheet, Handoff). A real Mac's radio
// doesn't listen for AWDL in between either.
#pragma once

#include <stdint.h>

namespace ItlAWDL {

struct ListenerRest {
    static constexpr uint64_t kOffUS = 30 * 1000000ULL;     // how long AWDL is off, and no data moved, before the rest
    static constexpr uint64_t kRetryUS = 1000000ULL;        // between two tries to bring the listener back

    bool enabled = false;
    bool resting = false;
    bool returning = false;     // the rest is over and the listener isn't back yet
    uint64_t offSinceUS = 0;    // 0: AWDL is on
    uint64_t triedUS = 0;
    unsigned tries = 0;
    uint32_t rests = 0;

    // Called regularly. True when `resting` changed.
    bool update(bool awdlOn, uint64_t lastDataUS, uint64_t nowUS)
    {
        if (!enabled)
            return false;
        if (awdlOn) {
            offSinceUS = 0;
            if (!resting)
                return false;
            resting = false;
            returning = true;
            triedUS = 0;
            tries = 0;
            return true;
        }
        if (!offSinceUS)
            offSinceUS = nowUS ? nowUS : 1;
        if (resting || nowUS < offSinceUS || nowUS - offSinceUS < kOffUS ||
            (lastDataUS && (nowUS < lastDataUS || nowUS - lastDataUS < kOffUS)))
            return false;
        resting = true;
        returning = false;
        ++rests;
        return true;
    }

    // Whether to add the listener now. After kTries it stays away until the next association or rest, like a listener
    // that couldn't be added in the first place.
    static constexpr unsigned kTries = 10;
    bool addDue(bool there, uint64_t nowUS)
    {
        if (there)
            returning = false;
        if (!returning || (triedUS && nowUS >= triedUS && nowUS - triedUS < kRetryUS))
            return false;
        triedUS = nowUS ? nowUS : 1;
        if (++tries >= kTries)
            returning = false;
        return true;
    }
};

}  // namespace ItlAWDL
