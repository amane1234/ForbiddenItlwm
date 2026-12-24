// What Linux sets up on every Intel Bluetooth controller and bluetoothd may leave out, kept free of kernel types for host
// tests. After net/bluetooth/hci_sync.c (hci_le_set_write_def_data_len_sync, hci_le_set_default_phy_sync,
// hci_setup_link_policy_sync, hci_write_ca_timeout_sync, hci_le_set_event_mask_sync) and
// drivers/bluetooth/btintel.c (HCI_QUIRK_BROKEN_LE_CODED). -btleadvnolinux turns all of it off.
//
// - LE packets of up to 251 bytes instead of 27, asked for by the controller itself on every new connection.
// - 1M and 2M as the preferred LE speeds.
// - Classic devices may ask for sniff mode (their battery) and a role switch from the first moment of a connection.
// - 20 s instead of 5 to accept an incoming classic connection.
// - The events that tell about longer packets and another speed are on (onCommand in BTLEAdvHci.hpp).
// - LE Coded PHY hidden on the controllers where it doesn't work, from the features bluetoothd reads.
// The first four are only defaults: they go out before the first scan, connection or advertising after a reset, and only if
// bluetoothd hasn't sent the command itself. The firmware, its DDC settings and Intel's event mask are
// IntelBluetoothFirmware's job, which does them as btintel does.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include "BTLEAdvHci.hpp"
namespace BTLEAdv {
enum : uint16_t { kOpLeReadFeatures = 0x2003, kOpLeWriteDataLength = 0x2024, kOpLeDefaultPhy = 0x2031, kOpLeSetPhy = 0x2032,
                  kOpDefaultLinkPolicy = 0x080f, kOpAcceptTimeout = 0x0c16, kOpWriteScanEnable = 0x0c1a };
enum : uint8_t { kEvtHardwareError = 0x10, kEvtComplete = 0x0e, kEvtStatus = 0x0f, kLeMetaConnection = 0x01,
                 kLeMetaDataLength = 0x07, kLeMetaEnhancedConnection = 0x0a, kLeMetaPhyUpdate = 0x0c };
enum : unsigned { kSetupCommands = 4, kSetupLinks = 8 };
// Suggested_Max_TX_Octets 251, Suggested_Max_TX_Time 2120 us; All_PHYs 0, TX and RX 1M and 2M; role switch and sniff
// (Linux adds hold and park, which no longer exist or aren't used); 0x7d00 slots.
static const uint8_t kSetupCommand[kSetupCommands][7] = {
    {0x24, 0x20, 4, 0xfb, 0x00, 0x48, 0x08}, {0x31, 0x20, 3, 0, 3, 3}, {0x0f, 0x08, 2, 5, 0}, {0x16, 0x0c, 2, 0x00, 0x7d}};
static const uint8_t kSetupLength[kSetupCommands] = {7, 6, 5, 5};
static constexpr uint64_t kSetupExpiryNs = 1000000000ULL;
static constexpr uint32_t kSetupWaitMS = 30;
// Linux's other setup commands, only noted when bluetoothd sends them (bit n of `seen`).
static const uint16_t kSetupNoted[] = {0x0c01, 0x0c63, 0x080f, 0x0c18, 0x0c16, 0x0c47, 0x0c1c, 0x0c45, 0x0c56, 0x0c7a,
                                       0x0c5b, 0x0c6d, 0x2001, 0x2024, 0x2031, 0x202e};

struct SetupLink { bool used, haveLength, havePhy; uint16_t handle; uint8_t length[8]; uint8_t phy[2]; };
struct SetupState {
    bool enabled, hideCoded;
    uint8_t next;               // the next of kSetupCommand to send, kSetupCommands: done until the next reset
    uint8_t theirs;             // the ones bluetoothd sent itself
    uint16_t waiting;           // ours without an answer, 0 none
    uint64_t sentNs;
    int status[kSetupCommands]; // the controller's answers to ours, -1 none
    uint32_t seen, codedCommands, codedHidden, codedRemoved, hardwareErrors;
    uint8_t lastHardwareError, replace;
    SetupLink links[kSetupLinks];
};

inline uint16_t setupOpcode(unsigned n) { return uint16_t(kSetupCommand[n][0] | kSetupCommand[n][1] << 8); }
inline void setupReset(SetupState &s) {
    s.next = s.theirs = 0;
    s.waiting = 0;
    for (auto &l : s.links) l = SetupLink{};
}
inline void setupStart(SetupState &s, bool enabled, int product) {
    s = SetupState{};
    s.enabled = enabled;
    // 9260, 9560, AX200, AX201: btintel's JfP, ThP, HrP and CcP.
    s.hideCoded = enabled && (product == 0x0025 || product == 0x0aaa || product == 0x0026 || product == 0x0029);
    for (int &status : s.status) status = -1;
}
// Whether the command asks for LE Coded PHY: what a scan, a connection or advertising may use.
inline bool namesCoded(const uint8_t *hci, size_t length) {
    if (!hci || length < 3) return false;
    switch (uint16_t(hci[0] | hci[1] << 8)) {
    case kOpLeExtScanParams: return length >= 6 && (hci[5] & 4);                    // own type, policy, PHYs
    case kOpLeExtCreateConnection: return length >= 13 && (hci[12] & 4);            // policy, own type, peer (7), PHYs
    case kOpLeDefaultPhy: return length >= 6 && ((hci[4] | hci[5]) & 4);
    case kOpLeSetPhy: return length >= 8 && ((hci[6] | hci[7]) & 4);
    case kOpExtAdvParams: return length >= 26 && (hci[23] == 3 || hci[25] == 3);    // primary and secondary PHY
    default: return false;
    }
}
// The same command without LE Coded PHY, as Linux never asks for it there: true and in `out` (as long as `hci`), with
// *outLength. False: it isn't one of these, is cut short, or names nothing else.
enum : size_t { kCodedCommandMax = 64 };
inline bool withoutCoded(const uint8_t *hci, size_t length, uint8_t out[kCodedCommandMax], size_t *outLength) {
    if (!namesCoded(hci, length) || length > kCodedCommandMax || length != size_t(hci[2]) + 3) return false;
    for (size_t i = 0; i < length; ++i) out[i] = hci[i];
    *outLength = length;
    const uint16_t op = uint16_t(hci[0] | hci[1] << 8);
    if (op == kOpLeDefaultPhy || op == kOpLeSetPhy) {
        // All_PHYs, TX and RX. A direction with nothing left gets 1M.
        const size_t at = op == kOpLeDefaultPhy ? 4 : 6;
        for (size_t i = at; i < at + 2; ++i) {
            const bool was = out[i] != 0;
            out[i] &= 3;
            if (was && !out[i]) out[i] = 1;
        }
        return true;
    }
    if (op == kOpExtAdvParams) return false;
    // A block of parameters for each PHY named, Coded last: 5 bytes for a scan, 16 for a connection.
    const size_t phys = op == kOpLeExtScanParams ? 5 : 12, block = op == kOpLeExtScanParams ? 5 : 16;
    const unsigned rest = hci[phys] & 3u, blocks = (rest & 1) + (rest >> 1) + 1;
    if (!rest || (hci[phys] & ~7u) || length != phys + 1 + blocks * block) return false;
    out[phys] = uint8_t(rest);
    *outLength = length - block;
    out[2] = uint8_t(*outLength - 3);
    return true;
}
// Every command of bluetoothd's, before it goes out.
inline void setupCommand(SetupState &s, const uint8_t *hci, size_t length) {
    if (!hci || length < 3) return;
    const uint16_t op = uint16_t(hci[0] | hci[1] << 8);
    if (op == kOpReset) {
        setupReset(s);
        return;
    }
    for (unsigned i = 0; i < sizeof(kSetupNoted) / sizeof(kSetupNoted[0]); ++i)
        if (kSetupNoted[i] == op) s.seen |= 1U << i;
    for (unsigned i = 0; i < kSetupCommands; ++i)
        if (op == setupOpcode(i)) s.theirs |= uint8_t(1U << i);
    if (namesCoded(hci, length)) ++s.codedCommands;
}
// The last moment before a connection of any kind can begin.
inline bool setupDue(const uint8_t *hci, size_t length) {
    if (!hci || length < 3) return false;
    const uint16_t op = uint16_t(hci[0] | hci[1] << 8);
    return startsActivity(hci, length) || op == 0x0401 || op == 0x0405 || (op == kOpWriteScanEnable && length >= 4 && hci[3]);
}
// The number of the next command to send before one that is setupDue(), or -1. Then setupSendFailed() or setupAnswered().
inline int setupNext(SetupState &s, uint64_t nowNs) {
    if (!s.enabled || s.waiting) return -1;
    while (s.next < kSetupCommands && (s.theirs >> s.next & 1)) ++s.next;
    if (s.next >= kSetupCommands) return -1;
    const unsigned n = s.next++;
    s.waiting = setupOpcode(n);
    s.sentNs = nowNs;
    return int(n);
}
inline void setupSendFailed(SetupState &s) { s.waiting = 0; }

inline SetupLink *setupLink(SetupState &s, uint16_t handle, bool make) {
    SetupLink *free = nullptr;
    for (auto &l : s.links) {
        if (l.used && l.handle == handle) return &l;
        if (!l.used && !free) free = &l;
    }
    if (!make) return nullptr;
    if (!free) free = &s.links[s.replace++ % kSetupLinks];
    *free = SetupLink{};
    free->used = true;
    free->handle = handle;
    return free;
}
// Whether setupEvent() does anything with such an event. Not with advertising reports, which are most of them.
inline bool setupWants(const uint8_t *e, size_t length) {
    if (length < 3) return false;
    if (e[0] == kEvtLeMeta)
        return e[2] == kLeMetaConnection || e[2] == kLeMetaEnhancedConnection || e[2] == kLeMetaDataLength || e[2] == kLeMetaPhyUpdate;
    return e[0] == kEvtComplete || e[0] == kEvtStatus || e[0] == kEvtDisconnectionComplete || e[0] == kEvtHardwareError;
}
// The first bytes (up to 16) of every event from the controller, in order. True: changed, *length is the new length. An
// answer to one of the commands above becomes the empty Command Complete, as FalCommandQueue does: bluetoothd didn't ask.
inline bool setupEvent(SetupState &s, uint8_t *e, size_t *length, uint64_t nowNs) {
    if (!e || !length || *length < 3) return false;
    const size_t have = *length;
    if (e[0] == kEvtHardwareError) {
        ++s.hardwareErrors;
        s.lastHardwareError = e[2];
        return false;
    }
    if (s.waiting && nowNs > s.sentNs && nowNs - s.sentNs > kSetupExpiryNs) s.waiting = 0;
    if ((e[0] == kEvtComplete || e[0] == kEvtStatus) && have >= 6) {
        const bool complete = e[0] == kEvtComplete;
        const uint16_t op = complete ? uint16_t(e[3] | e[4] << 8) : uint16_t(e[4] | e[5] << 8);
        if (s.waiting && op == s.waiting) {
            for (unsigned i = 0; i < kSetupCommands; ++i)
                if (op == setupOpcode(i)) s.status[i] = complete ? e[5] : e[2];
            s.waiting = 0;
            const uint8_t credits = complete ? e[2] : e[3];
            e[0] = kEvtComplete; e[1] = 3; e[2] = credits; e[3] = e[4] = 0;
            *length = 5;
            return true;
        }
        if (s.hideCoded && complete && op == kOpLeReadFeatures && have >= 14 && e[5] == 0 && (e[7] & 0x08)) {
            e[7] &= uint8_t(~0x08);     // feature bit 11
            ++s.codedHidden;
            return true;
        }
        return false;
    }
    if (e[0] == kEvtDisconnectionComplete && have >= 5 && e[2] == 0) {
        if (SetupLink *l = setupLink(s, dataLengthHandle(e[3], e[4]), false)) *l = SetupLink{};
        return false;
    }
    if (e[0] != kEvtLeMeta || have < 6) return false;
    if ((e[2] == kLeMetaConnection || e[2] == kLeMetaEnhancedConnection) && e[3] == 0) {
        if (SetupLink *l = setupLink(s, dataLengthHandle(e[4], e[5]), false)) *l = SetupLink{};
    } else if (e[2] == kLeMetaDataLength && have >= 13) {
        SetupLink *l = setupLink(s, dataLengthHandle(e[3], e[4]), true);
        for (unsigned i = 0; i < 8; ++i) l->length[i] = e[5 + i];
        l->haveLength = true;
    } else if (e[2] == kLeMetaPhyUpdate && have >= 8 && e[3] == 0) {
        SetupLink *l = setupLink(s, dataLengthHandle(e[4], e[5]), true);
        l->phy[0] = e[6];
        l->phy[1] = e[7];
        l->havePhy = true;
    }
    return false;
}
// One of rewriteEvent()'s made-up events: if the controller has told the link's real values, they go in.
inline void setupRealValues(SetupState &s, uint8_t *e, size_t length) {
    if (length == kDataLengthEventLength && e[2] == kLeMetaDataLength) {
        const SetupLink *l = setupLink(s, dataLengthHandle(e[3], e[4]), false);
        if (l && l->haveLength)
            for (unsigned i = 0; i < 8; ++i) e[5 + i] = l->length[i];
    } else if (length == kPhyUpdateEventLength && e[2] == kLeMetaPhyUpdate) {
        const SetupLink *l = setupLink(s, dataLengthHandle(e[4], e[5]), false);
        if (l && l->havePhy) {
            e[6] = l->phy[0];
            e[7] = l->phy[1];
        }
    }
}
}
