// How much may wait in the card for the router, after mac80211's airtime queue limits (AQL). A Wi-Fi send queue has 256
// slots, and one slot can carry an A-MSDU of 11 KB: 2.5 MB, which is 20 ms at 1 Gbit/s but half a second at 40 Mbit/s.
// Everything sent later, a ping or a click, waits behind it, because macOS can only sort what it still holds itself. So
// the driver stops taking packets when what is in the card would take longer than the limit to send at the rate of the
// last groups, and starts again when a quarter of it is gone. macOS's own queue (FQ-CoDel) then does the sorting.
#pragma once

#include <stdint.h>
#if defined(ITL_RUST)
#include <ItlCore.h> // rateKbps() is in ForbiddenCoreRust (iwx_notif.rs); the C++ stays under #else
#endif

namespace ItlTxLimit {

constexpr uint32_t kDefaultMs = 12;          // IEEE80211_DEFAULT_AQL_TXQ_LIMIT_H
constexpr uint32_t kMinMs = 4, kMaxMs = 200;
constexpr uint32_t kFloorBytes = 24 * 1024;  // two of the largest frames, so a slow link still has one to send next

// itlwm_txlimit=N: milliseconds, 0 turns the limit off
inline uint32_t limitMs(bool given, uint32_t value)
{
    if (!given)
        return kDefaultMs;
    if (value == 0)
        return 0;
    return value < kMinMs ? kMinMs : value > kMaxMs ? kMaxMs : value;
}

// The PHY rate in kbit/s of a rate_n_flags word in the format of firmware 68 (RATE_MCS_*, version 2). 0: not known (a
// legacy CCK rate by index, or an HE rate in a multi-user frame, whose share of the channel isn't in the word).
#if defined(ITL_RUST)
inline uint32_t rateKbps(uint32_t rate) { return itl_iwx_rate_kbps(rate); }
#else
inline uint32_t rateKbps(uint32_t rate)
{
    const uint32_t type = rate >> 8 & 7, width = rate >> 11 & 7, streams = (rate >> 4 & 1) + 1;
    uint32_t mcs = rate & 0xf;
    static const uint8_t bits[] = {1, 2, 2, 4, 4, 6, 6, 6, 8, 8, 10, 10};
    static const uint8_t num[] = {1, 1, 3, 1, 3, 2, 3, 5, 3, 5, 3, 5};
    static const uint8_t den[] = {2, 2, 4, 2, 4, 3, 4, 6, 4, 6, 4, 6};
    if (type == 1) {   // OFDM
        static const uint32_t legacy[] = {6000, 9000, 12000, 18000, 24000, 36000, 48000, 54000};
        return mcs < 8 ? legacy[mcs] : 0;
    }
    if (width > 3)
        return 0;
    if (type == 2 || type == 3) {   // HT, VHT: 3.6 us symbols with the short guard interval, else 4 us
        static const uint32_t tones[] = {52, 108, 234, 468};
        if (type == 2)
            mcs &= 7;
        if (mcs > 9)
            return 0;
        const uint32_t perSymbol = tones[width] * streams * bits[mcs] * num[mcs] / den[mcs];
        return rate >> 20 & 1 ? perSymbol * 10000 / 36 : perSymbol * 250;
    }
    if (type == 4) {   // HE, single user
        static const uint32_t tones[] = {234, 468, 980, 1960};
        const uint32_t gi = rate >> 20 & 7;
        if ((rate >> 23 & 3) > 1 || mcs > 11 || gi > 4)
            return 0;
        const uint32_t symbol = 128 + (gi == 2 ? 16 : gi == 3 ? 32 : 8);   // in 0.1 us
        uint32_t divisor = den[mcs] * symbol;
        if (rate >> 18 & 1)   // dual carrier modulation
            divisor *= 2;
        return tones[width] * streams * bits[mcs] * num[mcs] * 10000 / divisor;
    }
    return 0;
}
#endif

struct Limit {
    uint32_t ms = 0;        // 0: off
    uint32_t kbps = 0;      // the average rate of the last groups, 0: none yet
    uint32_t bytes = 0;     // what may be in one queue, 0: no limit
    uint32_t stops = 0;     // times a queue reached it

    // A group went out at this rate. One slow group (a retry, a scan) doesn't close the queue: it counts for an eighth.
    void sentAt(uint32_t newKbps)
    {
        if (!newKbps || !ms)
            return;
        kbps = kbps ? uint32_t((uint64_t(kbps) * 7 + newKbps) / 8) : newKbps;
        const uint64_t allowed = uint64_t(kbps) * ms / 8;   // kbit/s times ms is bits
        bytes = allowed < kFloorBytes ? kFloorBytes : allowed > 0xffffffffULL ? 0xffffffffU : uint32_t(allowed);
    }
    void reset() { kbps = bytes = 0; }   // another access point
    bool full(uint32_t queued) const { return bytes && queued > bytes; }
    // Below three quarters of the limit; always true for an empty queue.
    bool room(uint32_t queued) const { return !bytes || queued <= bytes - bytes / 4; }
};

}  // namespace ItlTxLimit
