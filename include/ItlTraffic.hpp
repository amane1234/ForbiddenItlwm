// How busy the Wi-Fi link is, as iwlmvm's traffic condition monitor (iwl_mvm_calc_tcm_stats() in mvm/utils.c), and what
// follows from it: how long a scan may leave the channel, and whether a call or a game is running, which the firmware is
// then told (LOW_LATENCY_CMD). Pure code, host-tested (tests/traffic.cpp).
#pragma once

#include <stdint.h>

namespace ItlTraffic {

constexpr uint64_t kPeriodUS = 500000, kPriorityPeriodUS = 10000000;    // MVM_TCM_PERIOD, MVM_LL_PERIOD
constexpr unsigned kMediumPercent = 10, kHighPercent = 50;
constexpr uint32_t kPriorityPackets = 100;                              // of voice or video in kPriorityPeriodUS

enum class Load : uint8_t { Low, Medium, High };

struct Monitor {
    uint64_t sinceUS = 0, prioritySinceUS = 0;
    uint64_t airtimeUS = 0;
    uint32_t priority = 0;      // packets of voice and video
    Load load = Load::Low;
    bool lowLatency = false;

    void reset() { *this = Monitor{}; }
    // A frame or group on the air for `us`, with `packets` of the TID.
    void onAir(uint32_t us, uint8_t tid, uint32_t packets)
    {
        airtimeUS += us;
        if (tid >= 4 && tid < 8)
            priority += packets;
    }
    // At least every now and then, and before a scan.
    void step(uint64_t nowUS)
    {
        if (!sinceUS || nowUS < sinceUS) {
            sinceUS = prioritySinceUS = nowUS;
            airtimeUS = priority = 0;
            return;
        }
        const uint64_t elapsed = nowUS - sinceUS;
        if (elapsed < kPeriodUS)
            return;
        const uint64_t percent = airtimeUS * 100 / elapsed;
        load = percent > kHighPercent ? Load::High : percent > kMediumPercent ? Load::Medium : Load::Low;
        sinceUS = nowUS;
        airtimeUS = 0;
        const bool whole = nowUS - prioritySinceUS >= kPriorityPeriodUS;
        if (priority > kPriorityPackets)
            lowLatency = true;      // at once; off only after a whole period without
        else if (whole)
            lowLatency = false;
        if (whole) {
            prioritySinceUS = nowUS;
            priority = 0;
        }
    }
};

// How long a scan may stay away from the access point's channel, and for how long it comes back, in TU (scan_timing[] and
// _iwl_mvm_get_scan_type() in mvm/scan.c).
struct ScanTiming {
    uint32_t outTU, backTU;
    bool fragmented;
};
inline ScanTiming scanTiming(const Monitor &m, bool canFragment)
{
    if (canFragment && (m.load == Load::High || m.lowLatency))
        return {44, 95, true};
    if (m.load != Load::Low || m.lowLatency)
        return {120, 120, false};
    return {120, 30, false};
}

// A send queue that holds packets but completes none: the firmware lost it. Looked at every second or so for each, by the
// clock: the timer comes sooner at times.
struct Stall {
    int tail = -1;
    uint64_t sinceUS = 0;
    static constexpr unsigned kLimitSeconds = 10;       // IWL_LONG_WD_TIMEOUT
    bool stuck(bool waiting, int now, uint64_t nowUS)
    {
        if (!waiting || now != tail || !sinceUS || nowUS < sinceUS) {
            tail = now;
            sinceUS = waiting ? nowUS : 0;
            return false;
        }
        return nowUS - sinceUS >= kLimitSeconds * 1000000ULL;
    }
};

}  // namespace ItlTraffic
