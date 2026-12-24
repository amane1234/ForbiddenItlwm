// Which transmit power command (REDUCE_TX_POWER_CMD) this driver can fill in with the BIOS's limits.
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace ItlSar {

// Version 5 (TX_REDUCED_POWER_API_S_VER_5): five sub-bands per chain, what the AX200, AX201 and AX101 firmware has. As in
// iwl_mvm_sar_select_profile() the firmware's API bit 45 says that the command has at least this layout; a firmware
// without a version for it (99) means the same. Version 6, on the AX210 and AX211, has eleven sub-bands: not filled in here.
inline bool commandV5(uint8_t version, bool apiReduceTxPower)
{
    return apiReduceTxPower && (version == 5 || version == 99);
}

// The BIOS's corrections of those limits for the part of the world the Mac is in (ACPI WGDS), which the firmware picks
// from the country it learned. Without them the plain limits apply everywhere. In 1/8 dBm.
struct Geo {
    static constexpr unsigned kProfiles = 8, kBands = 3;   // 2.4, 5 and 6 GHz
    struct Band { uint8_t max, chain[2]; };
    uint8_t revision;
    uint8_t count;
    Band profiles[kProfiles][kBands];
};

// The package of WGDS for Wi-Fi: its numbers after each other, the domain (7) first, as iwl_acpi_get_wgds_table().
// Revisions 0 and 1 have 3 profiles of 2 bands, 2 has 3 bands; from 3 on the number of profiles (3 to 8) comes first and
// all 8 have their place, and 4 has a fourth band that isn't used here.
inline bool parseGeo(uint64_t revision, const uint64_t *values, unsigned count, Geo *out)
{
    if (revision > 4 || count < 2 || values[0] != 7)
        return false;
    const bool counted = revision >= 3;
    const unsigned bands = revision < 2 ? 2 : revision == 4 ? 4 : 3, room = counted ? 8 : 3;
    const unsigned head = counted ? 2 : 1;
    if (count != head + room * bands * 3 || (counted && (values[1] < 3 || values[1] > room)))
        return false;
    Geo geo = {};
    geo.revision = uint8_t(revision);
    geo.count = uint8_t(counted ? values[1] : room);
    const uint64_t *value = values + head;
    for (unsigned profile = 0; profile < geo.count; profile++) {
        for (unsigned band = 0; band < bands; band++, value += 3) {
            if (value[0] > 255 || value[1] > 255 || value[2] > 255)
                return false;
            if (band < Geo::kBands)
                geo.profiles[profile][band] = {uint8_t(value[0]), {uint8_t(value[1]), uint8_t(value[2])}};
        }
        if (bands == 2)   // 6 GHz as 5 GHz
            geo.profiles[profile][2] = geo.profiles[profile][1];
    }
    *out = geo;
    return true;
}

// PER_CHAIN_LIMIT_OFFSET_CMD in the version the firmware names: 2 (3 profiles, 2 bands), 4 (8, 2) or 5 (8, 3).
// Returns its length, 0 for another version.
constexpr size_t kGeoCommandMax = 4 + Geo::kProfiles * Geo::kBands * 4 + 4;
inline size_t geoCommand(uint8_t version, const Geo &geo, uint8_t *out)
{
    if (version != 2 && version != 4 && version != 5)
        return 0;
    const unsigned profiles = version == 2 ? 3 : 8, bands = version == 5 ? 3 : 2;
    uint8_t *at = out;
    for (unsigned i = 0; i < 4; i++)
        *at++ = 0;                          // set the tables
    for (unsigned profile = 0; profile < profiles; profile++)
        for (unsigned band = 0; band < bands; band++) {
            const Geo::Band &b = geo.profiles[profile][band];
            *at++ = b.max;
            *at++ = 0;
            *at++ = b.chain[0];
            *at++ = b.chain[1];
        }
    *at++ = geo.revision == 1;              // "South Korea", as iwlwifi
    for (unsigned i = 0; i < 3; i++)
        *at++ = 0;
    return size_t(at - out);
}

}  // namespace ItlSar
