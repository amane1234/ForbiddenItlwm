// Compares the Rust Block Ack frame readers and the service update indicator reader (ForbiddenCoreRust, include/ItlCore.h)
// with the C++ they replaced (include/AWDLBlockAck.hpp, include/AWDLServiceMerge.hpp, built here without ITL_RUST): the
// same result and fields, and outputs that stay untouched on failure, on generated and damaged frames.
// Build: tools/test_awdl.py links ForbiddenCoreRust/target/obj/itl_core.o (host build), with ASan/UBSan.
#define ItlAWDL ItlAWDLRef
#include <AWDLBlockAck.hpp>
#include <AWDLServiceMerge.hpp>
#undef ItlAWDL
#include <ItlCore.h>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

static uint64_t state = 0x2545f4914f6cdd1dull;
static uint32_t rnd() {
    state ^= state << 13; state ^= state >> 7; state ^= state << 17;
    return uint32_t(state >> 16);
}
static uint32_t below(uint32_t n) { return n ? rnd() % n : 0; }

static const uint8_t kOwn[6] = {2, 4, 6, 8, 10, 12};

// a Block Ack action frame of about the right shape, then damaged
static std::vector<uint8_t> blockAckFrame() {
    std::vector<uint8_t> f(below(5) ? 33 : (below(2) ? 28 : 20 + below(20)), 0);
    for (auto &b : f) b = below(3) ? 0 : uint8_t(rnd());
    if (f.size() > 0 && below(10)) f[0] = 0xd0;
    if (f.size() >= 10 && below(8)) memcpy(&f[4], kOwn, 6);
    if (f.size() > 25 && below(8)) { f[24] = 3; f[25] = uint8_t(below(4)); }
    return f;
}

static unsigned long requests, answers, delbas, lengths, indicators;

static void testBlockAck() {
    std::vector<uint8_t> v = blockAckFrame();
    const size_t n = v.size();
    uint8_t *f = static_cast<uint8_t *>(malloc(n ? n : 1));   // exact size: ASan sees any read past it
    memcpy(f, v.data(), n);
    const uint8_t *own = below(10) ? kOwn : (const uint8_t *)"\0\0\0\0\0\0";
    {
        ItlAWDLRef::AddbaRequest a, c;
        memset(&a, 0xa5, sizeof(a)); memset(&c, 0xa5, sizeof(c));
        const bool ra = ItlAWDLRef::parseAddbaRequest(f, n, own, &a);
        const bool rc = itl_ba_parse_addba_request({f, n}, own, reinterpret_cast<itl_ba_addba_request *>(&c));
        assert(ra == rc);
        if (ra) {
            ++requests;
            assert(!memcmp(a.peer, c.peer, 6) && !memcmp(a.bssid, c.bssid, 6) && a.token == c.token && a.tid == c.tid &&
                   a.immediate == c.immediate && a.amsdu == c.amsdu && a.window == c.window && a.ssn == c.ssn);
        } else {
            uint8_t untouched[sizeof(a)]; memset(untouched, 0xa5, sizeof(untouched));
            assert(!memcmp(&c, untouched, sizeof(c)));
        }
    }
    {
        ItlAWDLRef::AddbaAnswer a, c;
        memset(&a, 0xa5, sizeof(a)); memset(&c, 0xa5, sizeof(c));
        const bool ra = ItlAWDLRef::parseAddbaAnswer(f, n, own, &a);
        const bool rc = itl_ba_parse_addba_answer({f, n}, own, reinterpret_cast<itl_ba_addba_answer *>(&c));
        assert(ra == rc);
        if (ra) {
            ++answers;
            assert(a.token == c.token && a.tid == c.tid && a.status == c.status && a.window == c.window &&
                   a.immediate == c.immediate && a.amsdu == c.amsdu);
        } else {
            uint8_t untouched[sizeof(a)]; memset(untouched, 0xa5, sizeof(untouched));
            assert(!memcmp(&c, untouched, sizeof(c)));
        }
    }
    {
        bool sa = true, sc = true; uint8_t ta = 0xee, tc = 0xee;
        const bool ra = ItlAWDLRef::parseDelba(f, n, own, &sa, &ta);
        const bool rc = itl_ba_parse_delba({f, n}, own, &sc, &tc);
        assert(ra == rc && sa == sc && ta == tc);
        if (ra) ++delbas;
    }
    assert(ItlAWDLRef::isAddbaFrame(f, n) == itl_ba_is_addba_frame({f, n}));
    assert(ItlAWDLRef::isDelbaFrame(f, n) == itl_ba_is_delba_frame({f, n}));
    if (ItlAWDLRef::isAddbaFrame(f, n) || ItlAWDLRef::isDelbaFrame(f, n)) ++lengths;
    // null arguments: the C++ refuses them all
    ItlAWDLRef::AddbaRequest r;
    assert(!itl_ba_parse_addba_request({nullptr, n}, own, reinterpret_cast<itl_ba_addba_request *>(&r)));
    assert(!itl_ba_parse_addba_request({f, n}, nullptr, reinterpret_cast<itl_ba_addba_request *>(&r)));
    assert(!itl_ba_parse_addba_request({f, n}, own, nullptr));
    assert(!itl_ba_is_addba_frame({nullptr, 33}) && !itl_ba_is_delba_frame({nullptr, 30}));
    free(f);
}

// the indicator is in TLV 6; TLVs before it may lie about their length
static void testIndicator() {
    std::vector<uint8_t> v(40, 0);
    const uint32_t tlvs = below(6);
    for (uint32_t i = 0; i < tlvs; ++i) {
        const uint8_t type = below(3) ? 6 : uint8_t(below(10));
        size_t len = type == 6 ? (below(4) ? 5 + below(6) : below(6)) : below(12);
        size_t declared = below(10) ? len : len + below(40);
        v.push_back(type); v.push_back(uint8_t(declared)); v.push_back(uint8_t(declared >> 8));
        for (size_t k = 0; k < len; ++k) v.push_back(uint8_t(rnd()));
    }
    if (below(6) == 0) v.resize(below(uint32_t(v.size() + 1)));
    if (below(8) == 0 && !v.empty()) v[below(uint32_t(v.size()))] = uint8_t(rnd());
    const size_t n = v.size();
    uint8_t *f = static_cast<uint8_t *>(malloc(n ? n : 1));
    memcpy(f, v.data(), n);
    uint16_t a = 0xbeef, c = 0xbeef;
    const bool ra = ItlAWDLRef::readServiceUpdateIndicator(f, n, &a);
    const bool rc = itl_awdl_read_service_update_indicator({f, n}, &c);
    assert(ra == rc && a == c);
    if (ra) ++indicators;
    assert(!itl_awdl_read_service_update_indicator({nullptr, n}, &c) && !itl_awdl_read_service_update_indicator({f, n}, nullptr));
    free(f);
}

int main() {
    for (unsigned i = 0; i < 1500000; ++i) {
        testBlockAck();
        testIndicator();
    }
    // the generators must reach the interesting paths
    assert(requests > 1000 && answers > 1000 && delbas > 1000 && lengths > 1000 && indicators > 1000);
    printf("Rust Block Ack and service indicator readers against the C++: passed (%lu requests, %lu answers, %lu DELBAs, %lu frames, %lu indicators)\n",
           requests, answers, delbas, lengths, indicators);
    return 0;
}
