// The name of the platform NVM file (PNVM: SKU-specific radio data for AX210 and later) that belongs to a firmware.
//
// Linux names it after the firmware without its API number: iwlwifi-so-a0-gf-a0-68.ucode goes with
// iwlwifi-so-a0-gf-a0.pnvm.
#pragma once

#include <stddef.h>
#include <string.h>

namespace ItlPnvm {

// Writes the PNVM file name for firmwareName into out (size bytes). False, with out empty, if firmwareName has no
// "-<api>" part or the name doesn't fit.
inline bool fileName(const char *firmwareName, char *out, size_t size)
{
    static const char suffix[] = ".pnvm";
    if (!out || !size)
        return false;
    out[0] = 0;
    if (!firmwareName)
        return false;
    size_t stem = 0;    // everything before the last hyphen
    for (size_t i = 0; firmwareName[i]; ++i)
        if (firmwareName[i] == '-')
            stem = i;
    if (!stem || stem + sizeof(suffix) > size)
        return false;
    memcpy(out, firmwareName, stem);
    memcpy(out + stem, suffix, sizeof(suffix));
    return true;
}

}  // namespace ItlPnvm
