// How long an A-MPDU to an access point may be and how far apart its frames have to start, after
// iwl_mvm_get_sta_ampdu_dens() of Linux's iwlwifi. Both are what the access point says it can receive.
#pragma once

#include <stdint.h>

namespace ItlAmpdu {

constexpr unsigned kLongest = 9;   // 4 MB (2^(13 + 9)), the most the firmware takes

struct Limits {
    uint8_t length;    // 2^(13 + length) bytes, the firmware's STA_FLG_MAX_AGG_SIZE_*
    uint8_t spacing;   // 0 none, 4 to 7: 2, 4, 8 or 16 us, its STA_FLG_AGG_MPDU_DENS_*
};

// `htParam`: the A-MPDU Parameters field of its HT capabilities (bits 0 and 1 the length, 2 to 4 the spacing).
// `vhtExponent`: the maximum A-MPDU length exponent of its VHT capabilities. `heExtension`: of its HE capabilities, how
// much longer it may be than the VHT limit, or at 2.4 GHz, where there is no VHT, than the HT limit.
inline Limits limits(uint8_t htParam, bool vht, unsigned vhtExponent, bool he, unsigned heExtension)
{
    unsigned length = htParam & 3;
    if (vht)
        length = vhtExponent & 7;
    if (he)
        length += heExtension & 3;
    return {uint8_t(length > kLongest ? kLongest : length), uint8_t(htParam >> 2 & 7)};
}

}  // namespace ItlAmpdu
