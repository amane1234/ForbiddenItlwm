// Compares the Rust readers of 802.11k/v frames, of the BIOS's transmit power tables and of rate words (ForbiddenCoreRust
// roam.rs, sar.rs, iwx_notif.rs) with the C++ they replaced (ItlRoam.hpp, ItlSar.hpp, ItlTxLimit.hpp, built here without
// ITL_RUST): the same result and fields, and outputs that stay untouched on failure, on generated and damaged input.
// Build: tools/test_awdl.py links ForbiddenCoreRust/target/obj/itl_core.o (host build), with ASan/UBSan.
#include <ItlRoam.hpp>
#include <ItlSar.hpp>
#include <ItlTxLimit.hpp>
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
typedef std::vector<uint8_t> Bytes;

template <typename T> struct Exact {   // exact size: ASan sees any read past it
    T *data; size_t size;
    explicit Exact(const std::vector<T> &v) : data(static_cast<T *>(malloc(v.size() * sizeof(T) + !v.size()))), size(v.size()) {
        if (size) memcpy(data, v.data(), size * sizeof(T));
    }
    ~Exact() { free(data); }
};
static void damage(Bytes &f) {
    if (below(6) == 0) f.resize(below(uint32_t(f.size() + 1)));
    if (below(5) == 0 && !f.empty()) f[below(uint32_t(f.size()))] = uint8_t(rnd());
}
static bool same(const ItlRoam::Candidate &a, const itl_roam_candidate &b) {
    return !memcmp(a.bssid, b.bssid, 6) && a.channel == b.channel && a.preference == b.preference;
}
static void addNeighbors(Bytes &f) {
    for (uint32_t n = below(3) ? below(5) : below(24); n; n--) {
        Bytes body;
        for (uint32_t i = 0; i < 13; i++) body.push_back(uint8_t(rnd()));
        if (below(8)) body[0] &= 0xfe;
        if (below(2)) body[10] = uint8_t(129 + below(10));
        for (uint32_t s = below(3); s; s--) {
            const uint32_t length = below(4);
            body.push_back(below(3) ? 3 : uint8_t(rnd()));
            body.push_back(uint8_t(below(10) ? length : rnd()));
            for (uint32_t i = 0; i < length; i++) body.push_back(uint8_t(rnd()));
        }
        if (!below(8)) body.resize(below(uint32_t(body.size() + 1)));
        f.push_back(below(8) ? 52 : uint8_t(rnd()));
        f.push_back(uint8_t(body.size()));
        f.insert(f.end(), body.begin(), body.end());
    }
}

static unsigned long requests, reports, capable, limitTables, geoTables, rates;

static void testRoam() {
    Bytes f = {10, 7, uint8_t(rnd()), uint8_t(rnd() & 31), uint8_t(rnd()), uint8_t(rnd()), 1};
    if (f[3] & 8) for (int i = 0; i < 12; i++) f.push_back(uint8_t(rnd()));
    if (f[3] & 16) { const uint32_t n = below(6); f.push_back(uint8_t(n)); for (uint32_t i = 0; i < n; i++) f.push_back('u'); }
    addNeighbors(f);
    damage(f);
    {
        Exact<uint8_t> e(f);
        ItlRoam::Request a; itl_roam_request b, untouched;
        memset(&a, 0xa5, sizeof(a)); memset(&b, 0xa5, sizeof(b)); memset(&untouched, 0xa5, sizeof(untouched));
        const bool ra = ItlRoam::parseRequest(e.data, e.size, &a), rb = itl_roam_request_read({e.data, e.size}, &b);
        assert(ra == rb);
        if (rb) {
            ++requests;
            assert(a.token == b.token && a.listed == b.listed && a.onlyListed == b.only_listed && a.leaving == b.leaving && a.count == b.count);
            for (unsigned i = 0; i < 16; i++) assert(same(a.candidates[i], b.candidates[i]));
        } else
            assert(!memcmp(&b, &untouched, sizeof(b)));
        assert(!itl_roam_request_read({nullptr, e.size}, &b) && !itl_roam_request_read({e.data, e.size}, nullptr));
    }
    f = {5, 5, uint8_t(below(3))};
    addNeighbors(f);
    damage(f);
    {
        Exact<uint8_t> e(f);
        ItlRoam::Candidate a[16]; itl_roam_candidate b[16], untouched[16];
        unsigned ca = 77; uint32_t cb = 77;
        memset(b, 0xa5, sizeof(b)); memset(untouched, 0xa5, sizeof(b));
        const bool ra = ItlRoam::parseReport(e.data, e.size, 1, a, &ca), rb = itl_roam_report_read({e.data, e.size}, 1, b, &cb);
        assert(ra == rb && ca == cb);
        if (rb) {
            ++reports;
            for (unsigned i = 0; i < ca; i++) assert(same(a[i], b[i]));
        } else
            assert(!memcmp(b, untouched, sizeof(b)));
        assert(!itl_roam_report_read({e.data, e.size}, 1, nullptr, &cb) && !itl_roam_report_read({e.data, e.size}, 1, b, nullptr));
    }
    f.clear();
    for (uint32_t n = below(5); n; n--) {
        const uint32_t length = below(8);
        f.push_back(below(2) ? 70 : uint8_t(rnd())); f.push_back(uint8_t(length));
        for (uint32_t i = 0; i < length; i++) f.push_back(uint8_t(rnd()));
    }
    damage(f);
    Exact<uint8_t> e(f);
    const bool ra = ItlRoam::reportsNeighbors(e.data, e.size);
    assert(ra == itl_roam_reports_neighbors({e.data, e.size}));
    capable += ra;
}

static void testSar() {
    static const uint32_t limitSizes[] = {12, 24, 46, 50}, geoSizes[] = {19, 19, 28, 74, 98};
    uint32_t shape = below(4);
    std::vector<uint64_t> t(below(20) ? limitSizes[shape] : below(60));
    for (auto &v : t) v = below(256);
    if (t.size() > 0 && below(20)) t[0] = 7;
    if (t.size() > 1) t[1] = below(4) ? 1 | rnd() << 1 : rnd();
    if (!t.empty() && !below(6)) t[below(uint32_t(t.size()))] = below(2) ? ~0ULL : 256 + below(9);
    uint64_t revision = below(8) ? shape : below(10) ? below(6) : ~0ULL - below(3);
    {
        Exact<uint64_t> e(t);
        uint8_t a[2][5], b[2][5], untouched[2][5];
        memset(a, 0xa5, 10); memset(b, 0xa5, 10); memset(untouched, 0xa5, 10);
        const bool ra = ItlSar::parseLimits(revision, e.data, unsigned(e.size), &a), rb = itl_sar_limits_read(revision, {e.data, e.size}, &b);
        assert(ra == rb && !memcmp(a, b, 10) && (ra || !memcmp(b, untouched, 10)));
        limitTables += ra;
    }
    shape = below(5);
    t.assign(below(20) ? geoSizes[shape] : below(110), 0);
    for (auto &v : t) v = below(256);
    if (t.size() > 0 && below(20)) t[0] = 7;
    if (t.size() > 1 && shape > 2 && below(8)) t[1] = 3 + below(6);
    if (!t.empty() && !below(6)) t[below(uint32_t(t.size()))] = below(2) ? ~0ULL : 256 + below(9);
    revision = below(8) ? shape : below(10) ? below(7) : ~0ULL - below(3);
    Exact<uint64_t> e(t);
    ItlSar::Geo a; itl_sar_geo b, untouched;
    memset(&b, 0xa5, sizeof(b)); memset(&untouched, 0xa5, sizeof(b));
    const bool ra = ItlSar::parseGeo(revision, e.data, unsigned(e.size), &a), rb = itl_sar_geo_read(revision, {e.data, e.size}, &b);
    assert(ra == rb && sizeof(a) == sizeof(b) && !memcmp(ra ? (void *)&a : &untouched, &b, sizeof(b)));
    if (!ra) return;
    ++geoTables;
    for (unsigned version = 0; version < 256; version = version < 8 ? version + 1 : version + 91) {
        uint8_t ca[ItlSar::kGeoCommandMax], cb[ItlSar::kGeoCommandMax];
        memset(ca, 0xa5, sizeof(ca)); memset(cb, 0xa5, sizeof(cb));
        assert(ItlSar::geoCommand(uint8_t(version), a, ca) == itl_sar_geo_command(uint8_t(version), &b, {cb, sizeof(cb)}) && !memcmp(ca, cb, sizeof(ca)));
    }
}

int main() {
    for (unsigned i = 0; i < 120000; ++i) {
        testRoam();
        testSar();
    }
    // every rate word the format has bits for (0 to 18, 20 to 24, 26), then any
    for (uint32_t i = 0; i < 1u << 21; ++i) {
        const uint32_t rate = (i & 0x1f) | (i >> 5 & 0x3f) << 8 | (i >> 11 & 1) << 18 | (i >> 12 & 0x1f) << 20 | (i >> 17 & 1) << 26 | (i >> 18) << 5;
        assert(ItlTxLimit::rateKbps(rate) == itl_iwx_rate_kbps(rate));
        rates += itl_iwx_rate_kbps(rate) != 0;
        const uint32_t any = rnd();
        assert(ItlTxLimit::rateKbps(any) == itl_iwx_rate_kbps(any));
    }
    // the generators must reach the interesting paths
    assert(requests > 1000 && reports > 1000 && capable > 1000 && limitTables > 1000 && geoTables > 1000 && rates > 1000);
    printf("Rust roaming, BIOS power table and rate readers against the C++: passed (%lu requests, %lu reports, %lu beacons, %lu WRDS, %lu WGDS, %lu rates)\n",
           requests, reports, capable, limitTables, geoTables, rates);
}
