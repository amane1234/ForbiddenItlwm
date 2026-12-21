// Fixed synchronization prefix encoder, not a clock or channel scheduler.
// Wire offsets follow the reference documented in AWDLFrameParser.hpp.
#pragma once
#include <AWDLFrameBuilder.hpp>

namespace ItlAWDL {
struct SyncPrefix {
    uint8_t nextChannel, masterChannel, guardTime;
    uint16_t txDownCounter, awPeriod, afPeriod, flags;
    uint16_t extensionLength, commonLength, remainingAW;
    uint8_t minExtension, multicastExtension, unicastExtension, actionExtension;
    uint8_t master[6];
};

#if defined(ITL_RUST)
static_assert(sizeof(SyncPrefix) == sizeof(itl_awdl_sync_prefix) &&
              offsetof(SyncPrefix, nextChannel) == offsetof(itl_awdl_sync_prefix, next_channel) &&
              offsetof(SyncPrefix, masterChannel) == offsetof(itl_awdl_sync_prefix, master_channel) &&
              offsetof(SyncPrefix, guardTime) == offsetof(itl_awdl_sync_prefix, guard_time) &&
              offsetof(SyncPrefix, txDownCounter) == offsetof(itl_awdl_sync_prefix, tx_down_counter) &&
              offsetof(SyncPrefix, awPeriod) == offsetof(itl_awdl_sync_prefix, aw_period) &&
              offsetof(SyncPrefix, afPeriod) == offsetof(itl_awdl_sync_prefix, af_period) &&
              offsetof(SyncPrefix, flags) == offsetof(itl_awdl_sync_prefix, flags) &&
              offsetof(SyncPrefix, extensionLength) == offsetof(itl_awdl_sync_prefix, extension_length) &&
              offsetof(SyncPrefix, commonLength) == offsetof(itl_awdl_sync_prefix, common_length) &&
              offsetof(SyncPrefix, remainingAW) == offsetof(itl_awdl_sync_prefix, remaining_aw) &&
              offsetof(SyncPrefix, minExtension) == offsetof(itl_awdl_sync_prefix, min_extension) &&
              offsetof(SyncPrefix, multicastExtension) == offsetof(itl_awdl_sync_prefix, multicast_extension) &&
              offsetof(SyncPrefix, unicastExtension) == offsetof(itl_awdl_sync_prefix, unicast_extension) &&
              offsetof(SyncPrefix, actionExtension) == offsetof(itl_awdl_sync_prefix, action_extension) &&
              offsetof(SyncPrefix, master) == offsetof(itl_awdl_sync_prefix, master), "SyncPrefix layout (itl_core ABI)");
#endif

// Encode only the known 27-byte prefix. Channel sequence/election/static
// templates and a calibrated transmit time must be supplied separately.
// Inputs/output must be disjoint. Validate before changing either output.
inline BuildResult buildSyncPrefix(const SyncPrefix &p, uint8_t *output,
                                  size_t available, size_t *written)
{
#if defined(ITL_RUST)
    return BuildResult(itl_awdl_build_sync_prefix(reinterpret_cast<const itl_awdl_sync_prefix *>(&p), {output, available}, written));
#else
    bool masterSet = false;
    for (unsigned i = 0; i < 6; ++i) masterSet |= p.master[i] != 0;
    if (!output || !written || !masterSet || (p.master[0] & 1) ||
        !p.nextChannel || !p.masterChannel || !p.awPeriod || !p.afPeriod)
        return BuildResult::Invalid;
    if (available < 27) return BuildResult::NoSpace;
    output[0] = p.nextChannel;
    write16(output+1, p.txDownCounter);
    output[3] = p.masterChannel; output[4] = p.guardTime;
    write16(output+5, p.awPeriod); write16(output+7, p.afPeriod);
    write16(output+9, p.flags); write16(output+11, p.extensionLength);
    write16(output+13, p.commonLength); write16(output+15, p.remainingAW);
    output[17] = p.minExtension; output[18] = p.multicastExtension;
    output[19] = p.unicastExtension; output[20] = p.actionExtension;
    for (unsigned i = 0; i < 6; ++i) output[21+i] = p.master[i];
    *written = 27;
    return BuildResult::Ready;
#endif
}
} // namespace ItlAWDL
