// The router says that it receives with less for a while: a narrower channel or fewer spatial streams than it announced when
// the Mac joined (or that it can use all of them again). Radars, interference and power saving are the reasons. The rates
// for it have to follow; mac80211 does that in ieee80211_ht_handle_chanwidth_notif() and ieee80211_vht_handle_opmode().
// Pure code, host-tested (tests/peer_limit.py).
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace ItlPeerLimit {

struct Limit {
    uint16_t mhz;       // the widest channel, 0: no limit
    uint8_t streams;    // the most streams, 0: no limit
};

// The Operating Mode field. False: it is about beamforming, which isn't used.
inline bool operatingMode(uint8_t field, Limit *limit)
{
    if (field & 0x80)
        return false;
    static const uint16_t widths[4] = {20, 40, 80, 0};
    const unsigned width = field & 3;
    limit->mhz = width == 2 && (field & 4) ? 0 : widths[width];
    limit->streams = uint8_t((field >> 4 & 7) + 1);
    return true;
}

// An action frame's body (from the category on). `limit` holds the one in force. False: it is something else.
inline bool action(const uint8_t *body, size_t length, Limit *limit)
{
    if (body == nullptr || length < 3)
        return false;
    if (body[0] == 7 && body[1] == 0) {         // HT, Notify Channel Width
        if (body[2] > 1)
            return false;
        limit->mhz = body[2] ? 0 : 20;
        return true;
    }
    if (body[0] == 21 && body[1] == 2)          // VHT, Operating Mode Notification
        return operatingMode(body[2], limit);
    return false;
}

// The Operating Mode Notification element among a beacon's elements.
inline bool element(const uint8_t *elements, size_t length, Limit *limit)
{
    while (length >= 2 && size_t(elements[1]) + 2 <= length) {
        if (elements[0] == 199)
            return elements[1] >= 1 && operatingMode(elements[2], limit);
        length -= size_t(elements[1]) + 2;
        elements += size_t(elements[1]) + 2;
    }
    return false;
}

}  // namespace ItlPeerLimit
