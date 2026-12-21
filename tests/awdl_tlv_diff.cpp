// The Rust TLV readers for AWDL action frames (ForbiddenCoreRust awdl_tlv.rs) against the C++ they replaced
// (AWDLObservation.hpp, AWDLPeerSchedule.hpp, AWDLPeerProbe.hpp, built here without ITL_RUST): the same result, the same
// outputs, nothing written on a refusal, on generated and damaged frames, under ASan/UBSan. Each frame is in a buffer of
// exactly its size.
#define ItlAWDL ItlAWDLRef
#include <AWDLObservation.hpp>
#include <AWDLPeerProbe.hpp>
#include <AWDLPeerSchedule.hpp>
#undef ItlAWDL
#include <ItlCore.h>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

using namespace ItlAWDLRef;
typedef std::vector<uint8_t> Bytes;
static uint64_t state = 0xdeadbeefcafef00dull;
static uint32_t rnd() { state ^= state << 13; state ^= state >> 7; state ^= state << 17; return uint32_t(state >> 16); }
static uint32_t below(uint32_t n) { return n ? rnd() % n : 0; }

static void addTlv(Bytes &b, uint8_t type, const Bytes &v, bool lie = false) {
    unsigned n = unsigned(v.size());
    if (lie) n = below(2) ? n + 1 + below(30) : below(65536);
    b.push_back(type); b.push_back(uint8_t(n)); b.push_back(uint8_t(n >> 8));
    b.insert(b.end(), v.begin(), v.end());
}
static Bytes randomValue(size_t n) { Bytes v(n); for (auto &x : v) x = uint8_t(rnd()); return v; }

static Bytes syncValue() {
    Bytes v = randomValue(31 + below(8));
    v[27] = below(8) ? 4 : uint8_t(rnd());
    unsigned period = below(8) ? 8 + below(57) : below(200);
    v[5] = uint8_t(period); v[6] = uint8_t(period >> 8);
    unsigned down = below(6) ? below(period * 4 + 1) : below(70000);
    v[1] = uint8_t(down); v[2] = uint8_t(down >> 8);
    return v;
}
static Bytes sequenceValue() {
    Bytes v(6 + 32 + below(3) * below(2));
    v[0] = below(12) ? 15 : uint8_t(rnd());
    v[1] = below(10) ? (below(2) ? 1 : 3) : uint8_t(rnd());
    v[2] = below(14) ? 0 : 1; v[3] = below(14) ? 3 : 2; v[4] = v[5] = below(14) ? 0xff : 0;
    static const uint8_t channels[] = {6, 149, 44, 36, 0, 1, 11, 14, 165, 177, 178, 200, 13, 15};
    for (unsigned k = 0; k < 16 + (v.size() - 38) / 2; ++k) {
        uint8_t ch = below(8) ? channels[below(sizeof(channels))] : uint8_t(rnd());
        uint8_t cl = below(3) ? uint8_t(v[1] == 3 ? (ch <= 14 ? 81 + below(4) : 115 + below(16)) : 0) : uint8_t(rnd());
        uint8_t first, second;
        if (below(12) == 0) first = second = 0xff;
        else if (v[1] == 1) { first = cl; second = ch; } else { first = ch; second = cl; }
        if (6 + 2 * k + 1 < v.size()) { v[6 + 2 * k] = first; v[7 + 2 * k] = second; }
    }
    return v;
}
static Bytes tlvBody(bool offset40) {
    Bytes b;
    if (offset40) b = randomValue(40);
    if (offset40 && below(3) == 0) {   // a plausible peer frame: sync and a sequence, other TLVs around them
        if (below(3) == 0) addTlv(b, 2, randomValue(below(20)));
        Bytes sync = syncValue(); sync[27] = 4;
        unsigned period = 8 + below(57); sync[5] = uint8_t(period); sync[6] = 0; unsigned down = below(period * 4 + 1); sync[1] = uint8_t(down); sync[2] = uint8_t(down >> 8);
        addTlv(b, 4, sync);
        Bytes seq = sequenceValue();
        if (below(2)) { seq[0] = 15; seq[1] = below(2) ? 1 : 3; seq[2] = 0; seq[3] = 3; seq[4] = seq[5] = 0xff; }
        addTlv(b, 18, seq);
        if (below(3) == 0) addTlv(b, 24, randomValue(28 + below(20)));
        if (below(8) == 0) addTlv(b, 18, sequenceValue());
        if (below(2)) return b;
    }
    for (unsigned n = below(8); n; --n) {
        static const uint8_t types[] = {2, 2, 4, 4, 5, 6, 7, 12, 16, 18, 18, 24, 24, 0, 255};
        uint8_t t = below(8) ? types[below(sizeof(types))] : uint8_t(rnd());
        Bytes v = t == 4 ? syncValue() : t == 18 ? sequenceValue() : t == 24 ? randomValue(below(6) ? 28 + below(20) : below(40)) : randomValue(below(40));
        addTlv(b, t, v, below(14) == 0);
    }
    switch (below(8)) {
        case 0: b.resize(40 * offset40 + below(unsigned(b.size() - 40 * offset40 + 1))); break;
        case 1: if (b.size() > 0) b[below(unsigned(b.size()))] ^= uint8_t(1 << below(8)); break;
        case 2: for (unsigned i = below(5); i; --i) b.push_back(uint8_t(rnd())); break;
        case 3: if (offset40) b.resize(below(48)); break;
        default: break;
    }
    return b;
}

static unsigned long checks, slotsOk, syncOk, syncBad, wellFormed, digests;

static void testFrame() {
    Bytes b = tlvBody(true);
    uint8_t *f = static_cast<uint8_t *>(malloc(b.size() ? b.size() : 1));
    memcpy(f, b.data(), b.size());
    size_t len = b.size();
    // counts
    { uint32_t a[256], c[256];
      for (int i = 0; i < 256; ++i) a[i] = c[i] = below(4) ? 0 : rnd();
      countActionTLVs(a, f, len); itl_awdl_count_action_tlvs(c, {f, len});
      assert(memcmp(a, c, sizeof(a)) == 0);
      itl_awdl_count_action_tlvs(nullptr, {f, len}); itl_awdl_count_action_tlvs(c, {nullptr, len}); }
    // digest
    for (uint8_t type : {uint8_t(2), uint8_t(18), uint8_t(below(30))}) {
        uint32_t da = 0x11, ba = 0x22, dc = 0x11, bc = 0x22;
        unsigned ra = digestActionTLVs(f, len, type, &da, &ba), rc = itl_awdl_digest_action_tlvs({f, len}, type, &dc, &bc);
        assert(ra == rc && da == dc && ba == bc);
        digests += ra != 0;
    }
    // slots
    { PeerSlots sa; itl_awdl_peer_slots s; memset(&sa, 0x5a, sizeof(sa)); memset(&s, 0x5a, sizeof(s));
      bool ra = peerSlotsFromAction(f, len, &sa), rc = itl_awdl_peer_slots_from_action({f, len}, &s);
      assert(ra == rc && memcmp(&sa, &s, sizeof(sa)) == 0); slotsOk += ra; }
    // sync, with and without the bad-sequence flag
    for (int withFlag = 0; withFlag < 2; ++withFlag) {
        PeerSyncInfo pa; itl_awdl_peer_sync pc;
        memset(&pa, 0x5a, sizeof(pa)); memset(&pc, 0x5a, sizeof(pc));
        bool fa = below(2), fc = fa;
        bool ra = peerSyncFromAction(f, len, &pa, withFlag ? &fa : nullptr), rc = itl_awdl_peer_sync_from_action({f, len}, &pc, withFlag ? &fc : nullptr);
        assert(ra == rc && fa == fc);
        if (ra) {
            assert(pa.awCounter == pc.aw_counter && pa.downCounterTU == pc.down_counter_tu && pa.awPeriodTU == pc.aw_period_tu &&
                   memcmp(pa.channels, pc.channels, 16) == 0 && pa.awExtTU == pc.aw_ext_tu && pa.awCommonTU == pc.aw_common_tu && pa.presenceMode == pc.presence_mode);
            syncOk++;
        } else {
            assert(memcmp(&pa, &pc, sizeof(pa)) == 0);   // both untouched
            syncBad++;
        }
    }
    free(f);
    // master indication: a run of TLVs without the 40-byte prefix
    Bytes m = tlvBody(false);
    uint8_t *mp = static_cast<uint8_t *>(malloc(m.size() ? m.size() : 1));
    memcpy(mp, m.data(), m.size());
    bool ra = masterIndicationWellFormed(mp, m.size()), rc = itl_awdl_master_indication_well_formed({mp, m.size()});
    assert(ra == rc); wellFormed += ra;
    assert(!itl_awdl_master_indication_well_formed({nullptr, 5}) && !itl_awdl_master_indication_well_formed({mp, 0}));
    free(mp);
    ++checks;
}

int main(int argc, char **argv) {
    unsigned long cases = argc > 1 ? strtoul(argv[1], nullptr, 10) : 300000;
    for (unsigned long i = 0; i < cases; ++i) testFrame();
    printf("awdl tlv readers: %lu frames, 0 differences (digests with TLVs %lu, slots read %lu, sync accepted %lu, refused %lu, master indications well formed %lu)\n",
           checks, digests, slotsOk, syncOk, syncBad, wellFormed);
    assert(digests > 1000 && slotsOk > 1000 && syncOk > 1000 && syncBad > 1000 && wellFormed > 1000);
}
