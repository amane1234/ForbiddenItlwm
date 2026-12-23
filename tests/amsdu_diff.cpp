// The Rust A-MSDU helpers (ForbiddenCoreRust amsdu.rs) against the C++ they replaced (AWDLAmsdu.hpp built here without
// ITL_RUST): the same lengths, the same verdicts, the same bytes written (the whole output buffer, so also nothing
// written on a refusal), on generated and damaged input, under ASan/UBSan. Frames and outputs are in buffers of exactly
// their size.
#define ItlAWDL ItlAWDLRef
#include <AWDLAmsdu.hpp>
#undef ItlAWDL
#include <ItlCore.h>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

using namespace ItlAWDLRef;
typedef std::vector<uint8_t> Bytes;
static uint64_t state = 0x0123456789abcdefull;
static uint32_t rnd() { state ^= state << 13; state ^= state >> 7; state ^= state << 17; return uint32_t(state >> 16); }
static uint32_t below(uint32_t n) { return n ? rnd() % n : 0; }
static unsigned long checks, built, refusedBuild, allowedYes, roomYes, wellYes, wellNo;

static size_t randomLength() {
    switch (below(6)) { case 0: return below(30); case 1: return 24 + below(3); case 2: return 25 + below(2000); default: return 25 + below(300); }
}

static void testLengths() {
    size_t lengths[10]; unsigned count = below(10);
    for (unsigned i = 0; i < count; ++i) lengths[i] = randomLength();
    assert(amsduMpduLength(lengths, count) == itl_amsdu_mpdu_length({lengths, count}));
    assert(amsduBodyLength(lengths, count) == (itl_amsdu_mpdu_length({lengths, count}) ? itl_amsdu_mpdu_length({lengths, count}) - 30 : 0));
    AmsduLimits l;
    l.peerAgreed = below(8) != 0; l.firmwareTids = below(4) ? 0xffu : rnd(); l.firmwareSize = below(10) ? below(9000) : 0;
    l.maxMpdu = below(3) ? kAmsduBaselineMpdu : below(12000); l.txBuffer = below(3) ? 4000 + below(2000) : below(9000);
    uint8_t tid = below(10) ? uint8_t(below(8)) : uint8_t(rnd());
    unsigned n2 = below(4) ? 2 : below(4);
    bool a = amsduAllowed(l, tid, lengths, n2 <= count ? n2 : count), b = itl_amsdu_allowed(reinterpret_cast<itl_amsdu_limits *>(&l), tid, {lengths, n2 <= count ? n2 : count});
    assert(a == b); allowedYes += a;
    unsigned n1 = below(4) ? 1 : below(3);
    if (n1 > count) n1 = count;
    size_t ra = amsduRoomForNext(l, tid, lengths, n1), rb = itl_amsdu_room_for_next(reinterpret_cast<itl_amsdu_limits *>(&l), tid, {lengths, n1});
    assert(ra == rb); roomYes += ra != 0;
    checks += 3;
}

static Bytes makeFrame(const Bytes &hdr, size_t len, bool candidate = true) {
    Bytes f(len);
    for (auto &x : f) x = uint8_t(rnd());
    if (len >= 22) memcpy(&f[4], &hdr[0], 18);
    if (len > 0) f[0] = candidate ? 0x08 : uint8_t(below(2) ? 0x88 : rnd());
    if (len > 1) f[1] = candidate ? uint8_t(f[1] & 0xfc) : f[1];
    if (candidate && len > 4) f[4] &= 0xfe;
    return f;
}

static void testBuild() {
    Bytes hdr(18); for (auto &x : hdr) x = uint8_t(rnd()); hdr[0] &= 0xfe;
    unsigned count = below(12) ? 1 + below(3) : below(12);
    std::vector<Bytes> frames;
    for (unsigned i = 0; i < count; ++i) {
        size_t len = below(10) ? 25 + below(200) : randomLength();
        Bytes h = hdr;
        if (below(20) == 0) h[below(18)] ^= 1;
        frames.push_back(makeFrame(h, len, below(20) != 0));
    }
    // each in its own heap block, exactly sized
    std::vector<uint8_t *> blocks; std::vector<const uint8_t *> ptrs(count); std::vector<size_t> lens(count);
    for (unsigned i = 0; i < count; ++i) { uint8_t *p = static_cast<uint8_t *>(malloc(frames[i].size() ? frames[i].size() : 1)); memcpy(p, frames[i].data(), frames[i].size()); blocks.push_back(p); ptrs[i] = p; lens[i] = frames[i].size(); }
    uint8_t tid = below(12) ? uint8_t(below(8)) : uint8_t(rnd());
    uint16_t seq = uint16_t(rnd());
    size_t need = amsduMpduLength(lens.data(), count);
    size_t cap = below(4) ? (need ? need - 4 : 100) + below(3) : below(2200);
    Bytes oa(cap + 8, 0xA5), ob(cap + 8, 0xA5);
    const uint8_t *const *fp = count ? ptrs.data() : nullptr;
    size_t ra = buildAmsdu(fp, lens.data(), count, tid, seq, oa.data(), cap);
    std::vector<itl_bytes> list(count);
    for (unsigned i = 0; i < count; ++i) list[i] = {ptrs[i], lens[i]};
    size_t rb = itl_amsdu_build({count ? list.data() : nullptr, count}, tid, seq, {ob.data(), cap});
    assert(ra == rb && oa == ob);
    if (ra) {
        built++;
        // well-formedness of the result, whole and damaged
        for (unsigned mode = 0; mode < 3; ++mode) {
            Bytes w(oa.begin(), oa.begin() + ra);
            if (mode == 1) w[below(unsigned(w.size()))] ^= uint8_t(1 << below(8));
            if (mode == 2) w.resize(below(unsigned(w.size() + 1)));
            uint8_t *p = static_cast<uint8_t *>(malloc(w.size() ? w.size() : 1)); memcpy(p, w.data(), w.size());
            unsigned maxSub = 1 + below(3);
            bool a = amsduWellFormed(p, w.size(), maxSub), b = itl_amsdu_well_formed({p, w.size()}, maxSub);
            assert(a == b); (a ? wellYes : wellNo)++;
            free(p);
        }
    } else refusedBuild++;
    for (auto p : blocks) free(p);
    checks++;
}

static void testRandomWellFormed() {
    size_t len = below(4) ? below(120) : below(600);
    Bytes b(len);
    for (auto &x : b) x = uint8_t(rnd());
    if (len > 24) { b[0] = 0x88; b[1] &= 0xfc; b[24] |= 0x80; b[4] &= 0xfe; }
    // a plausible subframe layout: addresses copied, small lengths
    size_t at = 26;
    while (len > 26 && at + 14 < len && below(5)) {
        memcpy(&b[at], &b[4], 6); memcpy(&b[at + 6], &b[10], 6);
        size_t body = 1 + below(40); b[at + 12] = uint8_t(body >> 8); b[at + 13] = uint8_t(body);
        at += 14 + body + (below(3) ? ((4 - ((14 + body) & 3)) & 3) : 0);
    }
    uint8_t *p = static_cast<uint8_t *>(malloc(len ? len : 1)); memcpy(p, b.data(), len);
    unsigned maxSub = 1 + below(3);
    assert(amsduWellFormed(p, len, maxSub) == itl_amsdu_well_formed({p, len}, maxSub));
    free(p);
    checks++;
}

int main(int argc, char **argv) {
    unsigned long cases = argc > 1 ? strtoul(argv[1], nullptr, 10) : 300000;
    for (unsigned long i = 0; i < cases; ++i) { testLengths(); testBuild(); testRandomWellFormed(); }
    // lengths that would overflow are refused by the Rust (the C++ would wrap around)
    size_t huge[2] = {SIZE_MAX - 10, SIZE_MAX - 10};
    assert(itl_amsdu_mpdu_length({huge, 2}) == 0);
    printf("amsdu: %lu checks, 0 differences (allowed %lu, room for next %lu, built %lu, build refused %lu, well formed %lu, not well formed %lu)\n",
           checks, allowedYes, roomYes, built, refusedBuild, wellYes, wellNo);
    assert(allowedYes > 1000 && roomYes > 1000 && built > 1000 && refusedBuild > 1000 && wellYes > 1000 && wellNo > 1000);
}
