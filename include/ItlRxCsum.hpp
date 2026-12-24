// The IP, TCP and UDP checksums that the card checked in a received frame, as iwl_mvm_rx_csum() in Linux's iwlwifi: macOS
// then doesn't add up every byte of a download again. For the descriptors before AX210 (AX200, AX201, AX101); the later
// ones have a raw sum in place of the verdict. -itlwmnorxcsum turns it off.
#pragma once

#include <stdint.h>

namespace ItlRxCsum {

// l3l4_flags of the receive descriptor (IWL_RX_L3L4_*)
constexpr uint16_t kIpHeaderOk = 1 << 0, kTcpUdpOk = 1 << 1;
constexpr unsigned kIpv4 = 1, kIpv6 = 4;   // bits 4 to 7: also fragments (2, 3), tunnels, ARP and EAPOL

struct Verdict { bool ip, data; };   // the IPv4 header; the TCP or UDP checksum

// A fragment has no checksum of its own, so only whole packets count (Linux takes IPv6 fragments as well).
inline Verdict checked(uint16_t flags)
{
    const unsigned protocol = flags >> 4 & 0xf;
    const bool ip = protocol == kIpv4 && (flags & kIpHeaderOk);
    return {ip, (flags & kTcpUdpOk) && (ip || protocol == kIpv6)};
}

}  // namespace ItlRxCsum
