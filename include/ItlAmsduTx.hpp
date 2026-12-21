// The two rules of an A-MSDU sent to the access point that are easy to get wrong.
#pragma once

#include <stdint.h>
#include <string.h>

namespace ItlAmsduTx {

// Which LMAC's TX FIFO sizes apply, as iwl_mvm_get_lmac_id(): the first one, except for a band other than 2.4 GHz on
// firmware that runs two bands at once (CDB). Other firmware has one LMAC, and the second's sizes are all 0.
inline unsigned fifoLmac(bool cdb, bool band24)
{
    return (!cdb || band24) ? 0 : 1;
}

// The addresses of an A-MSDU's outer header, from those of its first MSDU (To DS: address 1 is the BSSID, address 3 the
// destination). Each subframe carries its own destination, so the outer address 3 is the BSSID (802.11-2020 table
// 9-30, mac80211's ieee80211_amsdu_prepare_head()).
inline void outerAddress3(uint8_t addr3[6], const uint8_t addr1[6])
{
    memcpy(addr3, addr1, 6);
}

}  // namespace ItlAmsduTx
