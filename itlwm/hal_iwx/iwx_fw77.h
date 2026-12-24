// The commands that firmware 77 has in place of older ones (the default; -itlwmfw68 goes back: the AX200's iwlwifi-cc-a0-77, and
// iwlwifi-QuZ-a0-hr-b0-77 of the AX201 on Comet Lake boards, which names the same versions). The driver, AirDrop's code
// included, fills in the old commands; iwx_send_cmd(), iwx_send_cmd_pdu() and iwx_send_cmd_pdu_status() turn them into
// these when the firmware names a version for the new one. Firmware 68 names none of them, so nothing changes there.
//
//   SCD_QUEUE_CFG (0x1d)          -> SCD_QUEUE_CONFIG_CMD version 3: by station mask, and a queue ends only when told so
//   ADD_STA with a Block Ack TID  -> RX_BAID_ALLOCATION_CONFIG_CMD version 2: the same for receive sessions
//   ADD_STA_KEY                   -> SEC_KEY_CMD version 1: the same for keys, found by station, key number and flags
//
// This firmware also sets the capability bit of the MLD commands (MAC, link and station by address), but on the AX200
// they don't work: OpenBSD's iwx(4), which runs this firmware on it, keeps the old MAC_CONTEXT, BINDING and ADD_STA there.
//
// Every command has its answer in iwx_rx_pkt()'s switch: without a case there it never completes (tests/iwx_fw77.py).
// Pure code, host-tested; the layouts are in iwx_mld_data.h.
#pragma once

#include "iwx_mld_data.h"

namespace IwxFw77 {

// The cards with a firmware 77 in the driver: from its name to 68's and back, null for the others.
inline const char *counterpart(const char *name, bool newer)
{
    static const char *const files[][2] = {
        {"iwlwifi-cc-a0-68.ucode", "iwlwifi-cc-a0-77.ucode"},
        {"iwlwifi-QuZ-a0-hr-b0-68.ucode", "iwlwifi-QuZ-a0-hr-b0-77.ucode"},
    };
    for (const auto &file : files)
        if (name && !__builtin_strcmp(name, file[newer ? 0 : 1]))
            return file[newer ? 1 : 0];
    return nullptr;
}

// Firmware 77 and its MLD commands are what Linux uses, and the default here. A card on which they don't work steps back by
// itself, first to the older commands, then to firmware 68: after three firmware faults, or when no join got as far as a
// frame from the access point that decrypts (or any data without encryption). For the rest of the boot.
struct Trial {
    static constexpr uint32_t kFaults = 3;
    static constexpr unsigned kJoins = 6;      // a wrong password counts too, and costs nothing but one restart

    uint32_t faultsBefore;
    uint8_t joins;
    bool worked;

    void begin(uint32_t faults) { faultsBefore = faults; joins = 0; worked = false; }
    // A join begins. False: the ones before all failed, so the firmware has to restart another way.
    bool join()
    {
        if (!worked && joins >= kJoins)
            return false;
        if (!worked)
            ++joins;
        return true;
    }
    bool failed(uint32_t faults) const { return faults - faultsBefore >= kFaults || (!worked && joins >= kJoins); }
};

// What the firmware holds for each station and has to be told to give up before the station goes. A command waits in the
// command gate, and AirDrop may remove the peer meanwhile: so a queue or session counts from the moment it is asked for
// (the firmware takes commands in order), and as gone from the moment its end is asked for.
struct Held {
    static constexpr unsigned kStations = 32;
    uint16_t queues[kStations];     // TIDs with a transmit queue
    uint16_t sessions[kStations];   // TIDs with a receive Block Ack session
    uint8_t keys[8];                // the flags of the router's keys, 0 none: 0 to 3 pairwise, 4 to 7 group

    void clear() { *this = Held(); }
    static unsigned keySlot(unsigned id, uint32_t flags) { return (id & 3) + ((flags & IWX_MLD_KEY_MCAST) ? 4 : 0); }
};

inline bool queueCommand(struct iwx_mld_txq_cfg_cmd *out, bool enable, uint32_t station, uint32_t tid, uint32_t cbSize,
                         uint64_t byteCounts, uint64_t descriptors)
{
    if (enable)
        return iwx_mld_build_txq_add(out, station, tid, cbSize, byteCounts, descriptors) != 0;
    struct iwx_mld_txq_cfg_cmd cmd = {};
    uint32_t mask;
    if (tid > 15 || !iwx_mld_station_mask(station, &mask))
        return false;
    iwx_mld_put_le32(&cmd.operation, IWX_MLD_TXQ_REMOVE);
    iwx_mld_put_le32(&cmd.u.remove.sta_mask, mask);
    iwx_mld_put_le32(&cmd.u.remove.tid, tid);
    *out = cmd;
    return true;
}

inline bool sessionCommand(struct iwx_mld_rx_baid_cfg_cmd *out, bool start, uint32_t station, uint32_t tid, uint16_t ssn,
                           uint16_t window)
{
    struct iwx_mld_rx_baid_cfg_cmd cmd = {};
    uint32_t mask;
    if (tid > 15 || !iwx_mld_station_mask(station, &mask) || (start && (ssn > 0xfff || window == 0)))
        return false;
    iwx_mld_put_le32(&cmd.action, start ? IWX_MLD_BAID_ADD : IWX_MLD_BAID_REMOVE);
    if (start) {
        iwx_mld_put_le32(&cmd.u.alloc.sta_id_mask, mask);
        cmd.u.alloc.tid = uint8_t(tid);
        iwx_mld_put_le16(&cmd.u.alloc.ssn, ssn);
        iwx_mld_put_le16(&cmd.u.alloc.win_size, window);
    } else {
        iwx_mld_put_le32(&cmd.u.remove.sta_id_mask, mask);
        iwx_mld_put_le32(&cmd.u.remove.tid, tid);
    }
    *out = cmd;
    return true;
}

// The answer in the words of ADD_STA: 1 success, bit 15 a session number follows, bits 8 to 14 the number; 4 no session.
constexpr uint32_t kAddStaSuccess = 1, kAddStaBaFailure = 4, kAddStaBaidValid = 0x8000;
inline uint32_t sessionStatus(bool start, uint32_t answer)
{
    if (!start)
        return kAddStaSuccess;
    return answer < IWX_MLD_BAID_MAX ? (kAddStaSuccess | kAddStaBaidValid | answer << 8) : kAddStaBaFailure;
}

inline uint32_t keyFlags(bool group, bool protectsManagement)
{
    return IWX_MLD_KEY_CIPHER_CCMP | (group ? IWX_MLD_KEY_MCAST : protectsManagement ? IWX_MLD_KEY_MFP : 0);
}

inline bool keyAdd(struct iwx_mld_sec_key_cmd *out, uint32_t station, unsigned id, uint32_t flags, const uint8_t *key,
                   unsigned length, uint64_t transmitCounter)
{
    struct iwx_mld_sec_key_cmd cmd = {};
    uint32_t mask;
    if (!key || length != 16 || id > 3 || !iwx_mld_station_mask(station, &mask))
        return false;
    iwx_mld_put_le32(&cmd.action, IWX_MLD_KEY_ADD);
    iwx_mld_put_le32(&cmd.u.add.sta_mask, mask);
    iwx_mld_put_le32(&cmd.u.add.key_id, id);
    iwx_mld_put_le32(&cmd.u.add.key_flags, flags);
    for (unsigned i = 0; i < 16; ++i)
        cmd.u.add.key[i] = key[i];
    iwx_mld_put_le64(&cmd.u.add.tx_seq, transmitCounter);
    *out = cmd;
    return true;
}

inline bool keyRemove(struct iwx_mld_sec_key_cmd *out, uint32_t station, unsigned id, uint32_t flags)
{
    struct iwx_mld_sec_key_cmd cmd = {};
    uint32_t mask;
    if (id > 3 || !iwx_mld_station_mask(station, &mask))
        return false;
    iwx_mld_put_le32(&cmd.action, IWX_MLD_KEY_REMOVE);
    iwx_mld_put_le32(&cmd.u.remove.sta_mask, mask);
    iwx_mld_put_le32(&cmd.u.remove.key_id, id);
    iwx_mld_put_le32(&cmd.u.remove.key_flags, flags);
    *out = cmd;
    return true;
}

}  // namespace IwxFw77
