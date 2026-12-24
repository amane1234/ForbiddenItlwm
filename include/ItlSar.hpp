// Which transmit power command (REDUCE_TX_POWER_CMD) this driver can fill in with the BIOS's limits.
#pragma once

#include <stdint.h>

namespace ItlSar {

// Version 5 (TX_REDUCED_POWER_API_S_VER_5): five sub-bands per chain, what the AX200, AX201 and AX101 firmware has. As in
// iwl_mvm_sar_select_profile() the firmware's API bit 45 says that the command has at least this layout; a firmware
// without a version for it (99) means the same. Version 6, on the AX210 and AX211, has eleven sub-bands: not filled in here.
inline bool commandV5(uint8_t version, bool apiReduceTxPower)
{
    return apiReduceTxPower && (version == 5 || version == 99);
}

}  // namespace ItlSar
