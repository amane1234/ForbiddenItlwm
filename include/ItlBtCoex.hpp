// Sharing the 2.4 GHz antenna with Bluetooth on the AX cards (-itlwmnobtcoex turns it off, see docs/BOOT-FLAGS.md): the decisions.
//
// The rules and the channel table are iwlwifi's (drivers/net/wireless/intel/iwlwifi/mvm/coex.c, Copyright (C) 2013-2014,
// 2018-2020, 2022-2025 Intel Corporation, GPL-2.0 or BSD-3-Clause). The firmware reports how busy Bluetooth is; the driver
// answers with SM power save (one receive antenna on 2.4 GHz while Bluetooth is busy) and, before AX210 only, with the
// channels Bluetooth should avoid and a lower transmit power close to the access point.
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace ItlBtCoex {

enum Activity : uint32_t { kOff = 0, kNoConnection = 1, kLowTraffic = 2, kHighTraffic = 3, kVeryHighTraffic = 4 };
enum Lut : uint32_t { kTight = 0, kLoose = 1, kTxDisallowed = 2, kInvalidLut = 0xff };

// The values are the SM Power Control field of the HT action frame.
enum class Smps : uint8_t { Off = 0, Static = 1, Dynamic = 3 };

// BT_PROFILE_NOTIFICATION, BT_COEX_PROFILE_NTFY_API_S_VER_4 and 5 (the same size).
constexpr size_t kNotifLength = 40;

struct Notif {
    uint32_t activity;
    uint32_t primaryLut;
    uint32_t secondaryLut;
    uint8_t rrcStatus;      // one bit per PHY context: the firmware changes the receive chains itself
};

inline uint32_t le32(const uint8_t *p)
{
    return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}

inline bool parse(const uint8_t *data, size_t length, Notif &out)
{
    if (data == nullptr || length < kNotifLength)
        return false;
    out.primaryLut = le32(data + 24);
    out.secondaryLut = le32(data + 28);
    out.activity = le32(data + 32);
    out.rrcStatus = data[37];
    return true;
}

// `usable`: associated on 2.4 GHz to an HT access point with two receive chains. `schema2`: the firmware capability.
inline Smps wantedSmps(const Notif &n, bool usable, bool schema2, unsigned phyId)
{
    if (!usable || (phyId < 8 && (n.rrcStatus & (1u << phyId))))
        return Smps::Off;
    if (n.activity >= uint32_t(schema2 ? kVeryHighTraffic : kHighTraffic))
        return Smps::Static;
    return n.activity >= kLowTraffic ? Smps::Dynamic : Smps::Off;
}

// With the power management (off with -itlwmnosmps): one antenna while idle, unless Bluetooth needs more than that already.
inline Smps withPowerSave(Smps bluetooth, bool powerSave)
{
    return bluetooth == Smps::Off && powerSave ? Smps::Dynamic : bluetooth;
}

// The antenna for a frame whose rate the driver picks (management, group and handshake frames), by iwlwifi's
// iwl_mvm_get_tx_ant(): on 2.4 GHz, while Bluetooth is busy, the one that is for Wi-Fi only. That is B on all of these cards
// (non_shared_ant). `valid` and the result are bit masks; a card with one antenna has no choice.
constexpr uint8_t kWifiOnlyAntenna = 2;
inline uint8_t txAntenna(const Notif &n, bool on2GHz, uint8_t valid, uint8_t usual)
{
    return on2GHz && n.activity >= kHighTraffic && (valid & 3) == 3 ? kWifiOnlyAntenna : usual;
}

// Receive chains of the station's PHY context while idle and while receiving, from the two it has.
inline void chainsFor(Smps mode, uint8_t &idle, uint8_t &active)
{
    if (mode == Smps::Off || idle < 2 || active < 2)
        return;
    idle = 1;
    if (mode == Smps::Static)
        active = 1;
}

// Lower transmit power, so that Bluetooth can go on receiving: only with a strong signal, with 3 dB of hysteresis.
inline bool reducedTxPower(const Notif &n, uint32_t lut, bool usable, int rssiDbm, bool now)
{
    if (!usable || n.activity == kOff || lut == kLoose || lut == kInvalidLut)
        return false;
    if (rssiDbm > -62)
        return true;
    return rssiDbm < -65 ? false : now;
}

// The Bluetooth channels a Wi-Fi channel covers. aboveBelow: 0 = 20 MHz, 1 = 40 MHz to below, 2 = 40 MHz to above.
inline uint64_t channelMask(unsigned channel, unsigned aboveBelow)
{
    static const uint64_t mask[15][3] = {
        {0x0000000000ULL, 0x0000000000ULL, 0x0000000000ULL},
        {0x0000001fffULL, 0x0000000000ULL, 0x00007fffffULL},
        {0x000000ffffULL, 0x0000000000ULL, 0x0003ffffffULL},
        {0x000003fffcULL, 0x0000000000ULL, 0x000ffffffcULL},
        {0x00001fffe0ULL, 0x0000000000ULL, 0x007fffffe0ULL},
        {0x00007fff80ULL, 0x00007fffffULL, 0x01ffffff80ULL},
        {0x0003fffc00ULL, 0x0003ffffffULL, 0x0ffffffc00ULL},
        {0x000ffff000ULL, 0x000ffffffcULL, 0x3ffffff000ULL},
        {0x007fff8000ULL, 0x007fffffe0ULL, 0xffffff8000ULL},
        {0x01fffe0000ULL, 0x01ffffff80ULL, 0xfffffe0000ULL},
        {0x0ffff00000ULL, 0x0ffffffc00ULL, 0x0000000000ULL},
        {0x3fffc00000ULL, 0x3ffffff000ULL, 0x0000000000ULL},
        {0xfffe000000ULL, 0xffffff8000ULL, 0x0000000000ULL},
        {0xfff8000000ULL, 0xfffffe0000ULL, 0x0000000000ULL},
        {0xfe00000000ULL, 0x0000000000ULL, 0x0000000000ULL}
    };
    return channel < 15 && aboveBelow < 3 ? mask[channel][aboveBelow] : 0;
}

// What the access point was told. The receive chains follow only once it acknowledged the frame: with one chain, frames
// it still sends with two streams would be lost.
struct SmpsLink {
    static constexpr uint64_t kAnswerMs = 1000;
    static constexpr uint8_t kMaxFailures = 3;

    Smps applied = Smps::Off;
    Smps wanted = Smps::Off;
    Smps pending = Smps::Off;
    bool inFlight = false;
    uint8_t failures = 0;
    uint64_t sentMs = 0;

    void reset() { *this = SmpsLink(); }

    // True when a frame with `pending` has to go out now.
    bool next(Smps want, uint64_t nowMs)
    {
        if (want != wanted) {
            wanted = want;
            failures = 0;
        }
        if (inFlight) {
            if (nowMs <= sentMs || nowMs - sentMs <= kAnswerMs)
                return false;
            inFlight = false;
            if (failures < kMaxFailures)
                ++failures;
        }
        if (wanted == applied || failures >= kMaxFailures)
            return false;
        pending = wanted;
        inFlight = true;
        sentMs = nowMs;
        return true;
    }

    // The frame's transmit status. True when the receive chains have to change.
    bool onResult(uint8_t control, bool acked)
    {
        if (!inFlight || control != uint8_t(pending))
            return false;
        inFlight = false;
        if (!acked) {
            if (failures < kMaxFailures)
                ++failures;
            return false;
        }
        failures = 0;
        const bool changed = applied != pending;
        applied = pending;
        return changed;
    }
};

// Stops all this until the next boot when the firmware keeps failing right after one of its commands: the firmware
// restarts, reports Bluetooth again, and would get the same command again.
struct FaultGuard {
    static constexpr uint64_t kWindowMs = 5000;
    static constexpr uint8_t kLimit = 3;

    uint64_t sentMs = 0;
    uint32_t faultsSeen = 0;
    uint8_t hits = 0;
    bool waiting = false;       // a command went out since the last firmware start

    bool tripped() const { return hits >= kLimit; }
    void sent(uint64_t nowMs)
    {
        waiting = true;
        sentMs = nowMs;
    }
    // The firmware stops. `faults`: the driver's count of restarts because of a fault so far.
    void stopped(uint32_t faults, uint64_t nowMs)
    {
        const bool fault = faults != faultsSeen;
        faultsSeen = faults;
        if (fault && waiting && !tripped() && (nowMs <= sentMs || nowMs - sentMs <= kWindowMs))
            ++hits;
        waiting = false;
    }
};

}  // namespace ItlBtCoex
