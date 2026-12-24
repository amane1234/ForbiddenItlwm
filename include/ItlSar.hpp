// Which transmit power command (REDUCE_TX_POWER_CMD) this driver can fill in with the BIOS's limits.
#pragma once

#include <stddef.h>
#include <stdint.h>
#if defined(ITL_RUST)
#include <ItlCore.h> // the tables are read in ForbiddenCoreRust (sar.rs); the C++ stays under #else
#endif

namespace ItlSar {

// Version 5 (TX_REDUCED_POWER_API_S_VER_5): five sub-bands per chain, what the AX200, AX201 and AX101 firmware has. As in
// iwl_mvm_sar_select_profile() the firmware's API bit 45 says that the command has at least this layout; a firmware
// without a version for it (99) means the same. Version 6, on the AX210 and AX211, has eleven sub-bands: not filled in here.
inline bool commandV5(uint8_t version, bool apiReduceTxPower)
{
    return apiReduceTxPower && (version == 5 || version == 99);
}

// The BIOS's limits (ACPI WRDS), as iwl_acpi_get_wrds_table(): the package's first number is the domain, 7 for Wi-Fi, the
// second the flags, bit 0 for "in use", then come the values of each chain in 1/8 dBm. The number of values says which
// revision the package has the shape of: 2 chains of 5 sub-bands, 2 of 11, 4 of 11, 4 of 12. -1: none.
constexpr uint64_t kNotANumber = ~0ULL;   // what stands for a member of a package that isn't a number
constexpr unsigned kLimitsMax = 50;
inline int limitsShape(unsigned count) { return count == 12 ? 0 : count == 24 ? 1 : count == 46 ? 2 : count == 50 ? 3 : -1; }

// The BIOS's corrections of those limits for the part of the world the Mac is in (ACPI WGDS), which the firmware picks
// from the country it learned. Without them the plain limits apply everywhere. In 1/8 dBm.
struct Geo {
    static constexpr unsigned kProfiles = 8, kBands = 3;   // 2.4, 5 and 6 GHz
    struct Band { uint8_t max, chain[2]; };
    uint8_t revision;
    uint8_t count;
    Band profiles[kProfiles][kBands];
};

constexpr size_t kGeoCommandMax = 4 + Geo::kProfiles * Geo::kBands * 4 + 4;

#if defined(ITL_RUST)
static_assert(sizeof(Geo) == sizeof(itl_sar_geo) && sizeof(Geo::Band) == sizeof(itl_sar_geo_band) &&
              offsetof(Geo, count) == offsetof(itl_sar_geo, count) && offsetof(Geo, profiles) == offsetof(itl_sar_geo, profiles) &&
              offsetof(Geo::Band, chain) == offsetof(itl_sar_geo_band, chain) && kGeoCommandMax == 104, "ItlSar layouts (itl_core ABI)");
inline bool parseLimits(uint64_t revision, const uint64_t *values, unsigned count, uint8_t (*sub)[2][5])
{
    return itl_sar_limits_read(revision, {values, count}, sub);
}
inline bool parseGeo(uint64_t revision, const uint64_t *values, unsigned count, Geo *out)
{
    return itl_sar_geo_read(revision, {values, count}, reinterpret_cast<itl_sar_geo *>(out));
}
// `out`: kGeoCommandMax initialised bytes. Returns the command's length, 0 for a version that isn't known.
inline size_t geoCommand(uint8_t version, const Geo &geo, uint8_t *out)
{
    return itl_sar_geo_command(version, reinterpret_cast<const itl_sar_geo *>(&geo), {out, kGeoCommandMax});
}
#else
// The first two chains' first five sub-bands, as Linux's version 5 command takes them. False: not the Wi-Fi package of
// this revision, not in use, or with something that isn't a byte.
inline bool parseLimits(uint64_t revision, const uint64_t *values, unsigned count, uint8_t (*sub)[2][5])
{
    const int shape = limitsShape(count);
    if (shape < 0 || revision != uint64_t(shape) || values[0] != 7 || values[1] == kNotANumber || !(values[1] & 1))
        return false;
    static const uint8_t kBands[] = {5, 11, 11, 12};
    uint8_t read[2][5] = {};
    for (unsigned n = 2; n < count; n++) {
        const unsigned chain = (n - 2) / kBands[shape], band = (n - 2) % kBands[shape];
        if (values[n] > 255)
            return false;
        if (chain < 2 && band < 5)
            read[chain][band] = uint8_t(values[n]);
    }
    for (unsigned chain = 0; chain < 2; chain++)
        for (unsigned band = 0; band < 5; band++)
            (*sub)[chain][band] = read[chain][band];
    return true;
}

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
#endif

}  // namespace ItlSar
