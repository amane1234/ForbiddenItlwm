// The Wi-Fi priority (TID) of a packet for the router. Pure code, host-tested (tests/wmm_priority.py).
//
// The packet's DSCP decides, by the table of Linux's cfg80211_classify8021d() (RFC 8325). Without one, which is usual,
// the class macOS gave the packet (mbuf_get_traffic_class) does, as on a Mac: apps mark calls and background transfers
// that way. One TID for each of the four access categories, as OpenBSD: every TID takes a send queue of its own.
//
// Until now the number of the access category went out as the TID. Voice, category 3, went as TID 3, which is best effort,
// and video, category 2, as TID 2, which is background.
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace ItlQos {

enum : uint8_t { kBestEffort = 0, kBackground = 1, kVideo = 5, kVoice = 6 };    // the TIDs used

// The 802.1D priority of a DSCP (0 to 63).
inline unsigned priorityOfDscp(unsigned dscp)
{
    switch (dscp) {
    case 1: return 1;                               // LE
    case 10: case 12: case 14: case 16: return 0;   // AF11 to AF13, CS2
    case 18: case 20: case 22: return 3;            // AF21 to AF23
    case 24: case 26: case 28: case 30: return 4;   // CS3, AF31 to AF33
    case 44: case 46: return 6;                     // voice admit, EF
    case 48: return 7;                              // CS6
    default: return dscp >> 3 & 7;
    }
}

inline uint8_t tidOfPriority(unsigned priority)
{
    static const uint8_t tids[8] = {kBestEffort, kBackground, kBackground, kBestEffort, kVideo, kVideo, kVoice, kVoice};
    return priority < 8 ? tids[priority] : uint8_t(kBestEffort);
}

// `frame`: the first `have` bytes of an Ethernet frame. `trafficClass`: 0 best effort, 1 background, 2 video, 3 voice.
inline uint8_t tidOf(const uint8_t *frame, size_t have, unsigned trafficClass)
{
    if (have < 16)
        return kBestEffort;
    const unsigned type = unsigned(frame[12]) << 8 | frame[13];
    const uint8_t *ip = frame + 14;
    unsigned dscp;
    if (type == 0x0800 && ip[0] >> 4 == 4)
        dscp = ip[1] >> 2;
    else if (type == 0x86dd && ip[0] >> 4 == 6)
        dscp = (unsigned(ip[0] & 15) << 4 | ip[1] >> 4) >> 2;
    else
        return kBestEffort;
    if (dscp)
        return tidOfPriority(priorityOfDscp(dscp));
    static const uint8_t classes[4] = {kBestEffort, kBackground, kVideo, kVoice};
    return trafficClass < 4 ? classes[trafficClass] : uint8_t(kBestEffort);
}

// The next lower one, for a category in which the router demands admission control, which isn't supported.
inline uint8_t lower(uint8_t tid)
{
    return tid == kVoice ? uint8_t(kVideo) : tid == kVideo ? uint8_t(kBestEffort) : uint8_t(kBackground);
}

}  // namespace ItlQos
