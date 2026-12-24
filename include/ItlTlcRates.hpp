// The rates the firmware's rate control (TLC_MNG_CONFIG_CMD) may use towards the access point, where Linux has a rule
// this driver lacked.
//
// HT: an access point in static SM power save receives on one chain only, so iwlwifi's rs_fw_set_supp_rates() offers
// the firmware no two-stream HT rates for it (ht_rates[NSS_2] = 0 when link_sta->smps_mode is IEEE80211_SMPS_STATIC,
// which mac80211 takes from the SM power save field of the HT capabilities). Two-stream frames sent to it are lost, and
// rate control only learns that by failing.
//
// (VHT needs nothing here: the access point's MCS map is already cut to what this card sends, as mac80211 does, when
// the node takes in its VHT capabilities, ieee80211_node.c.)
#pragma once

#include <stdint.h>

namespace ItlTlc {

// The SM power save field of the HT capabilities (bits 2 and 3): 0 is static, 1 dynamic, 3 disabled.
inline bool htStaticSmps(uint32_t htcaps)
{
    return ((htcaps >> 2) & 3) == 0;
}

inline bool htDynamicSmps(uint32_t htcaps, bool ht) { return ht && ((htcaps >> 2) & 3) == 1; }

// Whether two-stream HT rates may be offered to the access point.
inline bool htTwoStreams(uint32_t htcaps, unsigned rxNss)
{
    return rxNss > 1 && !htStaticSmps(htcaps);
}

}  // namespace ItlTlc
