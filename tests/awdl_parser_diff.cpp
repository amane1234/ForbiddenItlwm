// Compares the Rust AWDL action-frame decoder (ForbiddenCoreRust, include/ItlCore.h) with the C++ it replaced
// (include/AWDLFrameParser.hpp, built here without ITL_RUST): the same result, the same decoded fields, an output
// that stays untouched on failure, and the same trimZeroPadding() length, on generated and mutated frames.
// Build: tools/test_awdl.py links ForbiddenCoreRust/target/obj/itl_core.o (host build).
#define ItlAWDL ItlAWDLRef
#include <AWDLFrameParser.hpp>
#undef ItlAWDL
#include <ItlCore.h>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

static uint64_t state = 0x9e3779b97f4a7c15ull;
static uint32_t rnd() {
    state ^= state << 13; state ^= state >> 7; state ^= state << 17;
    return uint32_t(state >> 16);
}
static uint32_t below(uint32_t n) { return n ? rnd() % n : 0; }

static std::vector<uint8_t> baseFrame() {
    std::vector<uint8_t> f(40, 0);
    f[0] = 0xd0;
    const uint8_t bssid[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};
    memcpy(&f[16], bssid, 6);
    const uint8_t hdr[5] = {0x7f, 0, 0x17, 0xf2, 8};
    memcpy(&f[24], hdr, 5);
    f[29] = 0x10;
    f[30] = below(4) ? 3 : 0;
    for (int i = 32; i < 40; ++i) f[i] = uint8_t(rnd());
    return f;
}

static void addTlv(std::vector<uint8_t> &f, uint8_t type, size_t len, bool lie) {
    f.push_back(type);
    size_t declared = lie ? (below(3) ? len + below(40) : len - (len ? below(len) : 0)) : len;
    if (below(50) == 0) declared = below(65536);
    f.push_back(uint8_t(declared)); f.push_back(uint8_t(declared >> 8));
    for (size_t i = 0; i < len; ++i) f.push_back(uint8_t(rnd()));
}

static std::vector<uint8_t> randomFrame() {
    auto f = baseFrame();
    uint32_t n = below(6);
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t k = below(10);
        uint8_t type = (k < 4 && i == 0) ? 4 : (k < 6 ? 0 : (k < 8 ? uint8_t(rnd()) : 7));
        size_t len = type == 4 ? (below(4) ? 27 + below(30) : below(30)) : below(24);
        addTlv(f, type, len, below(12) == 0);
    }
    // zero padding, as seen on some setups
    if (below(4) == 0) f.insert(f.end(), below(12), 0);
    // half of the frames stay as generated (only their TLV lengths may lie); the rest are damaged
    if (below(2)) return f;
    // mutations anywhere
    for (uint32_t m = below(3); m; --m)
        if (!f.empty()) f[below(uint32_t(f.size()))] = below(2) ? uint8_t(rnd()) : uint8_t(below(2) ? 0 : 0xff);
    // header-specific ones: protected bit, HT control, subtype, category fields
    switch (below(12)) {
        case 0: f[1] |= uint8_t(1 << below(8)); break;
        case 1: f[22] |= uint8_t(1 << below(4)); break;
        case 2: f[29] = uint8_t(rnd()); break;
        case 3: f[30] = uint8_t(below(5)); break;
        case 4: f[0] = uint8_t(rnd()); break;
        case 5: f[16 + below(6)] ^= 1; break;
        case 6: f[24 + below(5)] ^= uint8_t(1 << below(8)); break;
        default: break;
    }
    // cut
    if (below(3) == 0) f.resize(below(uint32_t(f.size() + 1)));
    return f;
}

static unsigned long checks, valid, malformed, unsupported, notawdl, trimmed;

static void compare(const uint8_t *data, size_t length) {
    ItlAWDLRef::ActionFrame a, b;
    memset(&a, 0x5a, sizeof(a));
    memset(&b, 0x5a, sizeof(b));
    ItlAWDLRef::ActionFrame sentinel = a;
    auto ra = ItlAWDLRef::parseAction(data, length, &a);
    auto rb = itl_awdl_parse_action({data, length}, reinterpret_cast<itl_awdl_action_frame *>(&b));
    assert(uint32_t(ra) == rb);
    if (ra == ItlAWDLRef::ParseResult::Valid) {
        // padding bytes are not part of the result
        assert(a.subtype == b.subtype && a.phyTxTime == b.phyTxTime && a.targetTxTime == b.targetTxTime &&
               a.hasSync == b.hasSync && a.nextChannel == b.nextChannel && a.masterChannel == b.masterChannel &&
               a.txDownCounter == b.txDownCounter && a.awPeriod == b.awPeriod && a.afPeriod == b.afPeriod &&
               a.remainingAW == b.remainingAW && memcmp(a.masterAddress, b.masterAddress, 6) == 0);
        ++valid;
    } else {
        // the caller's output stays untouched on any failure
        assert(memcmp(&a, &sentinel, sizeof(a)) == 0 && memcmp(&b, &sentinel, sizeof(b)) == 0);
        if (ra == ItlAWDLRef::ParseResult::Malformed) ++malformed;
        else if (ra == ItlAWDLRef::ParseResult::Unsupported) ++unsupported;
        else ++notawdl;
    }
    size_t ta = ItlAWDLRef::trimZeroPadding(data, length);
    size_t tb = itl_awdl_trim_zero_padding({data, length});
    assert(ta == tb);
    if (ta != length) ++trimmed;
    ++checks;
}

int main(int argc, char **argv) {
    unsigned long cases = argc > 1 ? strtoul(argv[1], nullptr, 10) : 300000;
    // null pointers and empty frames
    ItlAWDLRef::ActionFrame o;
    assert(uint32_t(ItlAWDLRef::parseAction(nullptr, 100, &o)) == itl_awdl_parse_action({nullptr, 100}, (itl_awdl_action_frame *)&o));
    uint8_t one = 0;
    assert(uint32_t(ItlAWDLRef::parseAction(&one, 0, &o)) == itl_awdl_parse_action({&one, 0}, (itl_awdl_action_frame *)&o));
    assert(uint32_t(ItlAWDLRef::parseAction(&one, 1, nullptr)) == itl_awdl_parse_action({&one, 1}, nullptr));
    assert(ItlAWDLRef::trimZeroPadding(nullptr, 64) == itl_awdl_trim_zero_padding({nullptr, 64}));
    for (unsigned long i = 0; i < cases; ++i) {
        auto f = randomFrame();
        // an exact-size heap copy, so the sanitizer sees any read past the end
        uint8_t *copy = static_cast<uint8_t *>(malloc(f.size() ? f.size() : 1));
        memcpy(copy, f.data(), f.size());
        compare(copy, f.size());
        // every shorter cut of the same frame, too (only for a few, to keep the run short)
        if (i % 16 == 0)
            for (size_t n = 0; n < f.size(); ++n) compare(copy, n);
        free(copy);
    }
    printf("awdl parser: %lu checks, 0 differences (valid %lu, malformed %lu, unsupported %lu, not AWDL %lu, trimmed %lu)\n",
           checks, valid, malformed, unsupported, notawdl, trimmed);
    assert(valid > checks / 20 && malformed > checks / 20 && trimmed > 100);
}
