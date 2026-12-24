// What macOS leaves to the card when it sends (iwl_mvm_tx_csum() and iwl_mvm_tx_tso() in Linux's iwlwifi):
//
//  - the TCP and UDP checksum, which the card fills in (-itlwmnotxcsum: macOS does it);
//  - cutting up to 16 KB of TCP data into packets (-itlwmnotso: macOS does it). The card can't: as in Linux the driver
//    makes the packets, with a header for each, and the card their checksums. macOS then runs its network stack once for all.
//
// Offsets are from the start of the Ethernet frame. Pure code, host-tested (tests/tx_offload.cpp).
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace ItlTxOffload {

constexpr size_t kEthernet = 14;
constexpr size_t kMaxHeader = kEthernet + 60 + 60;      // the longest IPv4 and TCP headers
constexpr uint32_t kTsoBytes = 16 * 1024;               // the most macOS hands over at once: about an A-MSDU or two
constexpr unsigned kIpWords = 4;                        // from the end of the MAC header over LLC/SNAP to the IP header

struct Layout {
    bool v6, tcp;
    uint16_t transport;     // the TCP or UDP header
    uint16_t checksum;      // its checksum field
    uint16_t payload;       // what follows it
};

inline unsigned be16(const uint8_t *p) { return unsigned(p[0]) << 8 | p[1]; }
inline void putBe16(uint8_t *p, unsigned v) { p[0] = uint8_t(v >> 8); p[1] = uint8_t(v); }

// `bytes`: the first `have` bytes of a frame of `length` bytes. False: not a whole TCP or UDP packet over plain IPv4 or
// IPv6 (macOS doesn't leave the checksum of one with IPv6 extension headers to the card).
inline bool parse(const uint8_t *bytes, size_t have, size_t length, Layout *out)
{
    if (have < kEthernet + 20 || length < have)
        return false;
    const unsigned type = be16(bytes + 12);
    const uint8_t *ip = bytes + kEthernet;
    Layout l = {};
    unsigned protocol;
    size_t transport;
    if (type == 0x0800 && ip[0] >> 4 == 4) {
        const size_t header = size_t(ip[0] & 15) * 4;
        if (header < 20 || (be16(ip + 6) & 0x3fff))     // a fragment
            return false;
        transport = kEthernet + header;
        protocol = ip[9];
    } else if (type == 0x86dd && ip[0] >> 4 == 6) {
        transport = kEthernet + 40;
        protocol = ip[6];
        l.v6 = true;
    } else
        return false;
    if (protocol == 17) {
        if (have < transport + 8)
            return false;
        l.checksum = uint16_t(transport + 6);
        l.payload = uint16_t(transport + 8);
    } else if (protocol == 6) {
        if (have < transport + 20)
            return false;
        const size_t header = size_t(bytes[transport + 12] >> 4) * 4;
        if (header < 20 || length < transport + header)
            return false;
        l.tcp = true;
        l.checksum = uint16_t(transport + 16);
        l.payload = uint16_t(transport + header);
    } else
        return false;
    l.transport = uint16_t(transport);
    *out = l;
    return true;
}

// The checksum of an IPv4 header, whose field is 0.
inline uint16_t ipChecksum(const uint8_t *header, size_t length)
{
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < length; i += 2)
        sum += be16(header + i);
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return uint16_t(~sum);
}

// Makes `header`, a copy of the l.payload bytes in front of the data, the header of the packet with `size` bytes of it
// from `offset` on. The TCP checksum is left 0.
inline void segmentHeader(uint8_t *header, const Layout &l, unsigned index, uint32_t offset, uint32_t size, bool last)
{
    uint8_t *ip = header + kEthernet, *tcp = header + l.transport;
    const unsigned ipLength = unsigned(l.payload - kEthernet) + size;
    if (l.v6)
        putBe16(ip + 4, ipLength - 40);
    else {
        putBe16(ip + 2, ipLength);
        if (const unsigned id = be16(ip + 4))   // 0 with "don't fragment" stays 0 (RFC 6864)
            putBe16(ip + 4, (id + index) & 0xffff);
        putBe16(ip + 10, 0);
        putBe16(ip + 10, ipChecksum(ip, l.transport - kEthernet));
    }
    const uint32_t sequence = (uint32_t(be16(tcp + 4)) << 16 | be16(tcp + 6)) + offset;
    putBe16(tcp + 4, sequence >> 16);
    putBe16(tcp + 6, sequence & 0xffff);
    if (index)
        tcp[13] &= uint8_t(~0x80);              // CWR belongs to the first
    if (!last)
        tcp[13] &= uint8_t(~(0x01 | 0x08));     // FIN and PSH to the last
    putBe16(tcp + 16, 0);
}

// Whether the card really fills the checksums in. If it didn't, nobody would answer: every TCP connection would hang. So
// after enough of them went out without a single TCP answer from the access point, the driver computes them itself for the
// rest of the boot. An answer settles it for good.
struct Proof {
    static constexpr uint32_t kSent = 25;
    static constexpr uint64_t kWaitUS = 12 * 1000000ULL;

    bool proven = false, failed = false;
    uint32_t sent = 0;
    uint64_t firstUS = 0;

    // A TCP packet is about to go out with a checksum from the card. False: compute it.
    bool use(uint64_t nowUS)
    {
        if (proven || failed)
            return !failed;
        if (!sent++)
            firstUS = nowUS;
        if (sent > kSent && nowUS > firstUS && nowUS - firstUS >= kWaitUS)
            failed = true;
        return !failed;
    }
    void answered() { proven = proven || (sent && !failed); }
};

// A TCP packet with ACK set, from the IP header on.
inline bool tcpAnswer(const uint8_t *ip, size_t have)
{
    if (have < 40)
        return false;
    if (ip[0] >> 4 == 4) {
        const size_t header = size_t(ip[0] & 15) * 4;
        return ip[9] == 6 && header >= 20 && have >= header + 14 && (ip[header + 13] & 0x10);
    }
    return ip[0] >> 4 == 6 && ip[6] == 6 && have >= 54 && (ip[53] & 0x10);
}

}  // namespace ItlTxOffload
