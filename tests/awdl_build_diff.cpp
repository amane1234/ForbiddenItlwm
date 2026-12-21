// Compares the Rust AWDL frame builders and IPv6 data codec (ForbiddenCoreRust awdl_build.rs, include/ItlCore.h) with the
// C++ they replaced (AWDLFrameBuilder.hpp, AWDLSyncPrefix.hpp, AWDLDataPayload.hpp, AWDLDataFrame.hpp, built here without
// ITL_RUST): the same result, the same bytes written (the whole buffer, so also nothing written on a refusal), the same
// views, on generated and damaged input, under ASan/UBSan.
#define ItlAWDL ItlAWDLRef
#include <AWDLDataFrame.hpp>
#include <AWDLSyncPrefix.hpp>
#undef ItlAWDL
#include <ItlCore.h>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

using namespace ItlAWDLRef;
typedef std::vector<uint8_t> Bytes;
static uint64_t state = 0x9e3779b97f4a7c15ull;
static uint32_t rnd() { state ^= state << 13; state ^= state >> 7; state ^= state << 17; return uint32_t(state >> 16); }
static uint32_t below(uint32_t n) { return n ? rnd() % n : 0; }
static Bytes randomBytes(size_t n) { Bytes b(n); for (auto &x : b) x = uint8_t(rnd()); return b; }
static unsigned long checks, ready, nospace, invalid;

static void note(uint32_t r) { checks++; (r == 2 ? ready : r == 1 ? nospace : invalid)++; }
static void sameBuf(const Bytes &a, const Bytes &b) { assert(a.size() == b.size() && memcmp(a.data(), b.data(), a.size()) == 0); }

static void testProbe() {
    uint8_t src[6];
    for (auto &x : src) x = below(5) ? uint8_t(rnd()) : 0;
    if (below(3) == 0) src[0] &= 0xfe;
    size_t avail = below(5) ? 40 + below(8) : below(41);
    Bytes a(48, 0xA5), b(48, 0xA5);
    size_t wa = 0x1111, wb = 0x1111;
    uint32_t t = rnd();
    auto ra = buildTransportProbe(src, t, a.data(), avail > 48 ? 48 : avail, &wa);
    auto rb = itl_awdl_build_transport_probe(src, t, {b.data(), avail > 48 ? 48 : avail}, &wb);
    assert(uint32_t(ra) == rb); sameBuf(a, b); assert(wa == wb);
    note(rb);
}

static Bytes randomStatic() {
    Bytes b;
    for (unsigned n = below(6); n; --n) {
        uint8_t type = below(8) == 0 ? 4 : uint8_t(below(256));
        unsigned len = below(40);
        b.push_back(type); b.push_back(uint8_t(len)); b.push_back(0);
        for (unsigned i = 0; i < len; ++i) b.push_back(uint8_t(rnd()));
    }
    if (below(6) == 0) b.resize(below(unsigned(b.size() + 1)));
    if (below(10) == 0 && b.size() > 2) { b[1] = uint8_t(rnd()); b[2] = uint8_t(below(2) ? 0 : 255); }
    if (below(40) == 0) b.resize(1830 + below(20), 0);
    return b;
}

static Bytes lastFrame;
static void testLocal() {
    LocalFrame p = {};
    for (auto &x : p.source) x = below(6) ? uint8_t(rnd()) : 0;
    for (auto &x : p.receiver) x = below(6) ? uint8_t(rnd()) : 0;
    if (below(2)) p.source[0] &= 0xfe;
    p.subtype = below(3) ? (below(2) ? 3 : 0) : uint8_t(rnd());
    p.sequence = below(8) ? uint16_t(below(4096)) : uint16_t(rnd());
    p.phyTime = rnd(); p.targetTime = rnd();
    Bytes sync = randomBytes(below(6) ? 27 + below(10) : below(300));
    Bytes tlvs = randomStatic();
    p.sync = below(30) ? sync.data() : nullptr; p.syncLength = sync.size();
    p.staticTLVs = tlvs.empty() ? (below(2) ? nullptr : sync.data()) : (below(30) ? tlvs.data() : nullptr);
    p.staticLength = tlvs.size();
    size_t required = 43 + p.syncLength + p.staticLength;
    size_t avail = below(4) ? required + below(3) : below(required + 4);
    const size_t cap = 2400;
    Bytes a(cap, 0xA5), b(cap, 0xA5);
    if (avail > cap) avail = cap;
    size_t wa = 0x2222, wb = 0x2222;
    auto ra = buildLocalFrame(p, a.data(), avail, &wa);
    auto rb = itl_awdl_build_local_frame(reinterpret_cast<const itl_awdl_local_frame *>(&p), {b.data(), avail}, &wb);
    assert(uint32_t(ra) == rb); sameBuf(a, b); assert(wa == wb);
    note(rb);
    if (rb == 2) {
        // setSyncFrameChannel / setSyncFramePhyTime on the frame, whole or damaged
        Bytes f(a.begin(), a.begin() + wa);
        if (below(3) == 0) f[below(60) % f.size()] = uint8_t(rnd());
        if (below(5) == 0) f.resize(below(unsigned(f.size() + 1)));
        Bytes g = f;
        uint8_t ch = below(4) ? uint8_t(1 + below(200)) : 0;
        bool ba = setSyncFrameChannel(f.data(), f.size(), ch), bb = itl_awdl_set_sync_frame_channel({g.data(), g.size()}, ch);
        assert(ba == bb); sameBuf(f, g);
        uint32_t pt = rnd();
        ba = setSyncFramePhyTime(f.data(), f.size(), pt); bb = itl_awdl_set_sync_frame_phy_time({g.data(), g.size()}, pt);
        assert(ba == bb); sameBuf(f, g);
        checks += 2;
    }
}

static void testPrefix() {
    SyncPrefix p = {};
    p.nextChannel = below(6) ? uint8_t(rnd()) : 0; p.masterChannel = below(6) ? uint8_t(rnd()) : 0; p.guardTime = uint8_t(rnd());
    p.txDownCounter = uint16_t(rnd()); p.awPeriod = below(6) ? uint16_t(rnd()) : 0; p.afPeriod = below(6) ? uint16_t(rnd()) : 0;
    p.flags = uint16_t(rnd()); p.extensionLength = uint16_t(rnd()); p.commonLength = uint16_t(rnd()); p.remainingAW = uint16_t(rnd());
    p.minExtension = uint8_t(rnd()); p.multicastExtension = uint8_t(rnd()); p.unicastExtension = uint8_t(rnd()); p.actionExtension = uint8_t(rnd());
    for (auto &x : p.master) x = below(6) ? uint8_t(rnd()) : 0;
    if (below(2)) p.master[0] &= 0xfe;
    size_t avail = below(4) ? 27 + below(3) : below(30);
    Bytes a(32, 0xA5), b(32, 0xA5);
    size_t wa = 0x3333, wb = 0x3333;
    auto ra = buildSyncPrefix(p, a.data(), avail, &wa);
    auto rb = itl_awdl_build_sync_prefix(reinterpret_cast<const itl_awdl_sync_prefix *>(&p), {b.data(), avail}, &wb);
    assert(uint32_t(ra) == rb); sameBuf(a, b); assert(wa == wb);
    note(rb);
}

static Bytes randomIpv6() {
    size_t payload = below(6) ? below(120) : below(1500);
    Bytes ip(40 + payload, 0);
    for (auto &x : ip) x = uint8_t(rnd());
    ip[0] = uint8_t(0x60 | (ip[0] & 0xf));
    ip[4] = uint8_t(payload >> 8); ip[5] = uint8_t(payload);
    switch (below(10)) {
        case 0: ip[0] = uint8_t(rnd()); break;
        case 1: ip[5] ^= uint8_t(1 + below(255)); break;
        case 2: ip.resize(below(60)); break;
        case 3: ip.resize(1480 + below(60), 0x60); break;
        default: break;
    }
    return ip;
}

static void testIpv6() {
    Bytes ip = randomIpv6();
    bool nulls = below(40) == 0;
    const uint8_t *ipp = nulls ? nullptr : ip.data();
    assert(validIPv6Payload(ipp, ip.size()) == itl_awdl_valid_ipv6_payload({ipp, ip.size()}));
    uint16_t seq = uint16_t(rnd());
    size_t avail = below(4) ? ip.size() + 16 + below(3) : below(ip.size() + 20);
    Bytes a(ip.size() + 40, 0xA5), b(ip.size() + 40, 0xA5);
    if (avail > a.size()) avail = a.size();
    size_t wa = 0x4444, wb = 0x4444;
    auto ra = buildIPv6DataPayload(ipp, ip.size(), seq, a.data(), avail, &wa);
    auto rb = itl_awdl_build_ipv6_data_payload({ipp, ip.size()}, seq, {b.data(), avail}, &wb);
    assert(uint32_t(ra) == rb); sameBuf(a, b); assert(wa == wb);
    note(rb);
    std::fill(a.begin(), a.end(), 0xA5); std::fill(b.begin(), b.end(), 0xA5);
    avail = below(4) ? ip.size() + 8 + below(3) : below(ip.size() + 12);
    if (avail > a.size()) avail = a.size();
    wa = wb = 0x5555;
    ra = buildPlainIPv6DataPayload(ipp, ip.size(), a.data(), avail, &wa);
    rb = itl_awdl_build_plain_ipv6_data_payload({ipp, ip.size()}, {b.data(), avail}, &wb);
    assert(uint32_t(ra) == rb); sameBuf(a, b); assert(wa == wb);
    note(rb);
}

static void compareView(const IPv6PayloadView &a, const itl_awdl_ipv6_view &b, const uint8_t *base) {
    assert(a.bytes - base == b.bytes - base && a.length == b.length && a.sequence == b.sequence &&
           a.minExtension == b.min_extension && a.presence == b.presence && a.lowLatency == b.low_latency);
}

static Bytes randomDataPayload() {
    Bytes ip = randomIpv6();
    Bytes f;
    switch (below(5)) {
        case 0: { f.assign({0xaa,0xaa,3,0,0x17,0xf2,8,0,3,4,0,0,0,0,0x86,0xdd}); f[10] = uint8_t(rnd()); f[11] = uint8_t(rnd()); break; }
        case 1: f.assign({0xaa,0xaa,3,0,0,0,0x86,0xdd}); break;
        case 2: { Bytes inner({0xaa,0xaa,3,0,0x17,0xf2,8,0,3,4,0,0,0,0,0x86,0xdd}); f.assign({0xaa,0xaa,3,0,0,0,0,0}); f.insert(f.end(), inner.begin(), inner.end());
                  size_t rest = inner.size() + ip.size(); f[6] = uint8_t(rest >> 8); f[7] = uint8_t(rest); break; }
        case 3: f = randomBytes(below(30)); break;
        default: f.assign({0xaa,0xaa,3,0,0x17,0xf2,8,0,3,4,0,0,0,0,0x86,0xdd}); break;
    }
    f.insert(f.end(), ip.begin(), ip.end());
    if (below(4) == 0 && !f.empty()) f[below(unsigned(f.size() < 24 ? f.size() : 24))] ^= uint8_t(1 << below(8));
    if (below(5) == 0) f.resize(below(unsigned(f.size() + 1)));
    return f;
}

static unsigned long views, dataValid;
static void testParsePayload() {
    Bytes f = randomDataPayload();
    uint8_t *buf = static_cast<uint8_t *>(malloc(f.size() ? f.size() : 1));
    memcpy(buf, f.data(), f.size());
    assert(hasOuterDataHeader(buf, f.size()) == itl_awdl_has_outer_data_header({buf, f.size()}));
    IPv6PayloadView va; itl_awdl_ipv6_view vb;
    memset(&va, 0x5a, sizeof(va)); memset(&vb, 0x5a, sizeof(vb));
    auto ra = parseIPv6DataPayload(buf, f.size(), &va);
    auto rb = itl_awdl_parse_ipv6_data_payload({buf, f.size()}, &vb);
    assert(uint32_t(ra) == rb);
    if (rb == 3) { compareView(va, vb, buf); views++; }
    else { IPv6PayloadView z; memset(&z, 0x5a, sizeof(z)); assert(memcmp(&va, &z, sizeof(z)) == 0 && memcmp(&vb, &z, sizeof(z)) == 0); }
    checks++;
    free(buf);
}

static void testDataFrame() {
    Bytes payload = randomDataPayload();
    bool qos = below(2), fcs = below(2);
    Bytes f(qos ? 26 : 24, 0);
    f[0] = qos ? 0x88 : 0x08;
    if (below(15) == 0) f[0] = uint8_t(rnd());
    for (int i = 0; i < 6; ++i) { f[4 + i] = below(8) ? uint8_t(rnd() | 1) : 0; f[10 + i] = uint8_t(rnd()); }
    f[10] &= below(8) ? 0xfe : 0xff;
    if (below(8) == 0) memset(&f[10], 0, 6);
    const uint8_t bssid[6] = {0, 0x25, 0, 0xff, 0x94, 0x73};
    memcpy(&f[16], bssid, 6);
    if (below(12) == 0) f[16 + below(6)] ^= 1;
    f[22] = uint8_t(rnd()) & (below(8) ? 0xf0 : 0xff); f[23] = uint8_t(rnd());
    if (below(8) == 0) f[1] = uint8_t(rnd());
    if (qos) f[24] = below(6) ? 0 : 0x80;
    f.insert(f.end(), payload.begin(), payload.end());
    if (fcs) for (int i = 0; i < 4; ++i) f.push_back(uint8_t(rnd()));
    if (below(8) == 0) f.resize(below(unsigned(f.size() + 1)));
    uint8_t *buf = static_cast<uint8_t *>(malloc(f.size() ? f.size() : 1));
    memcpy(buf, f.data(), f.size());
    DataFrameView da; itl_awdl_data_frame_view db;
    memset(&da, 0x5a, sizeof(da)); memset(&db, 0x5a, sizeof(db));
    auto ra = parseDataFrame(buf, f.size(), fcs, &da);
    auto rb = itl_awdl_parse_data_frame({buf, f.size()}, fcs, &db);
    assert(uint32_t(ra) == rb);
    if (rb == 3) {
        compareView(da.ip, db.ip, buf);
        assert(da.source - buf == db.source - buf && da.destination - buf == db.destination - buf && da.wifiSequence == db.wifi_sequence);
        dataValid++;
        // and the Ethernet frame of it
        size_t cap = 14 + da.ip.length + below(3);
        Bytes ea(cap + 16, 0xA5), eb(cap + 16, 0xA5);
        size_t wa = 0x6666, wb = 0x6666;
        size_t avail = below(4) ? cap : below(cap + 1);
        auto ca = copyDataEthernet(da, ea.data(), avail, &wa);
        auto cb = itl_awdl_copy_data_ethernet(&db, {eb.data(), avail}, &wb);
        assert(uint32_t(ca) == cb); sameBuf(ea, eb); assert(wa == wb);
        note(cb);
    }
    checks++;
    free(buf);
}

int main(int argc, char **argv) {
    unsigned long cases = argc > 1 ? strtoul(argv[1], nullptr, 10) : 200000;
    for (unsigned long i = 0; i < cases; ++i) { testProbe(); testLocal(); testPrefix(); testIpv6(); testParsePayload(); testDataFrame(); }
    printf("awdl builders: %lu checks, 0 differences (ready %lu, no space %lu, invalid %lu, IPv6 views %lu, data frames %lu)\n",
           checks, ready, nospace, invalid, views, dataValid);
    assert(ready > checks / 10 && nospace > 1000 && invalid > 1000 && views > 1000 && dataValid > 1000);
}
