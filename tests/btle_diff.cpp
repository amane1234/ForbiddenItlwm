// Compares the Rust BTLEAdvFixup readers (ForbiddenCoreRust, include/ItlCore.h) with the C++ they replaced (BTLEAdvIrk.hpp,
// BTLEAdvSwIrk.hpp, BTLEAdvKcSymbol.hpp, built here without ITL_RUST): IRK command translation, command completion
// status, advertising report RPAs, the route checks and the Boot KC symbol lookup (on a synthetic KC with random
// damage). Build: tools/test_awdl.py links ForbiddenCoreRust/target/obj/itl_core.o (host build), with ASan/UBSan.
#include <BTLEAdvIrk.hpp>
#include <BTLEAdvSwIrk.hpp>
#define main kcsymbol_test_main
#include "btleadv_kcsymbol.cpp"
#undef main
#include <ItlCore.h>

#ifndef ITERATIONS
#define ITERATIONS 20000
#endif
static uint64_t rng = 0x9e3779b97f4a7c15ull;
static uint32_t rnd() {
    rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
    return uint32_t(rng >> 16);
}
static uint32_t below(uint32_t n) { return n ? rnd() % n : 0; }

static uint8_t *exact(const std::vector<uint8_t> &v) {   // exact size: ASan sees any read past it
    uint8_t *p = static_cast<uint8_t *>(malloc(v.empty() ? 1 : v.size()));
    memcpy(p, v.data(), v.size());
    return p;
}

static unsigned long kinds[6], completions, reports, rpasFound, kcResults[9];

static void testTranslate() {
    std::vector<uint8_t> c = {0xe9, 0xfc, 0};
    const uint32_t sub = below(7);
    size_t plen = sub == 2 ? 24 : sub == 3 ? 8 : sub == 4 ? 1 : below(30);
    if (below(5) == 0) plen = below(30);
    c[2] = uint8_t(below(30) == 0 ? below(256) : plen);
    c.push_back(uint8_t(sub));
    for (size_t i = 1; i < plen; ++i) c.push_back(below(5) ? uint8_t(rnd()) : 0);
    if (below(12) == 0) c[0] = uint8_t(rnd());
    if (below(10) == 0) c.resize(below(uint32_t(c.size() + 1)));
    if (below(8) == 0 && sub == 2) memset(&c[4], 0, c.size() > 20 ? 16 : 0);   // the all-zero IRK
    uint8_t *p = exact(c);
    BTLEAdv::IrkTranslation a = BTLEAdv::translateIrkCommand(p, c.size());
    itl_btle_irk_translation b;
    memset(&b, 0x5a, sizeof(b));
    itl_btle_translate_irk_command({p, c.size()}, &b);
    assert(a.kind == b.kind && a.length == b.length && a.privacyLength == b.privacy_length);
    assert(!memcmp(a.command, b.command, sizeof(a.command)) && !memcmp(a.privacyCommand, b.privacy_command, sizeof(a.privacyCommand)));
    ++kinds[a.kind];
    free(p);
    itl_btle_irk_translation n;
    itl_btle_translate_irk_command({nullptr, 5}, &n);
    assert(n.kind == 0 && n.length == 0 && n.privacy_length == 0);
}

static void testCompletion() {
    std::vector<uint8_t> e(below(10));
    for (auto &b : e) b = below(3) ? 0 : uint8_t(rnd());
    if (e.size() > 4 && below(2)) { e[0] = 0x0e; e[1] = uint8_t(3 + below(4)); }
    const uint16_t op = below(2) && e.size() > 4 ? uint16_t(e[3] | e[4] << 8) : uint16_t(rnd());
    uint8_t *p = exact(e);
    const int a = BTLEAdv::irkCompletionStatus(p, e.size(), op);
    assert(a == itl_btle_irk_completion_status({p, e.size()}, op));
    if (a >= 0) ++completions;
    free(p);
}

static void testReports() {
    const bool ext = below(2);
    std::vector<uint8_t> e = {0x3e, 0, uint8_t(below(20) == 0 ? below(256) : (ext ? 0x0d : 0x02)), uint8_t(below(5))};
    const unsigned size = ext ? 24 : 10;
    for (unsigned r = below(5); r; --r) {
        std::vector<uint8_t> rep(size, 0);
        for (auto &b : rep) b = uint8_t(rnd());
        const unsigned dlen = below(8);
        if (ext) { rep[0] = uint8_t(below(2)); rep[1] = 0; rep[2] = below(4) ? 1 : 0; rep[8] = below(3) ? 0x40 | (rep[8] & 0x3f) : rep[8]; rep[23] = uint8_t(dlen); }
        else { rep[0] = uint8_t(below(4)); rep[1] = below(4) ? 1 : 0; rep[7] = below(3) ? 0x40 | (rep[7] & 0x3f) : rep[7]; rep[8] = uint8_t(dlen); }
        e.insert(e.end(), rep.begin(), rep.begin() + (ext ? 24 : 9));
        for (unsigned k = 0; k < dlen + (ext ? 0 : 1); ++k) e.push_back(uint8_t(rnd()));
    }
    if (below(5) == 0) e.resize(below(uint32_t(e.size() + 1)));
    if (e.empty()) e.push_back(0x3e);   // the C++ reads the first byte before checking the size
    if (below(10) == 0) e[0] = uint8_t(rnd());
    uint8_t *p = exact(e);
    const size_t cap = 1 + below(8);
    std::vector<uint8_t> ra((cap + 1) * 6, 0x77), rc((cap + 1) * 6, 0x77);   // one spare entry: nothing past cap is written
    const size_t na = BTLEAdv::extractAdvRpas(p, e.size(), reinterpret_cast<uint8_t(*)[6]>(ra.data()), cap);
    const size_t nc = itl_btle_extract_adv_rpas({p, e.size()}, {rc.data(), cap});
    assert(na == nc && ra == rc);
    ++reports;
    rpasFound += na;
    assert(itl_btle_extract_adv_rpas({p, e.size()}, {rc.data(), 0}) == 0 && itl_btle_extract_adv_rpas({nullptr, 9}, {rc.data(), 3}) == 0);
    free(p);
}

static void testRoutes() {
    uint8_t code[6];
    for (auto &b : code) b = below(3) ? uint8_t(rnd()) : (below(2) ? 0xe9 : 0xff);
    if (below(3) == 0) { code[0] = 0xff; code[1] = 0x25; }
    if (below(4) == 0) memset(code + 2, 0, 4);
    assert(BTLEAdv::routeByAddressWouldPanic(code) == itl_btle_route_by_address_would_panic(code));
    assert(BTLEAdv::multiRouteWouldPanic(code) == itl_btle_multi_route_would_panic(code));
}

// a synthetic KC (as btleadv_kcsymbol.cpp builds it) with a few damaged bytes and a lookup in it
static void testKc() {
    Layout L;
    Image im = build(L);
    for (unsigned m = below(4); m; --m) {
        size_t at;
        switch (below(6)) {
            case 4: at = L.symtab + 8 + below(16); break;    // symoff, nsyms, stroff, strsize
            case 5: at = L.entryVm + 24 + below(20); break;  // the apfs entry's id offset and name
            case 0: at = below(0x80); break;                 // the KC header and commands
            case 1: at = 0x4000 + below(0x100); break;       // the kext's header and commands
            case 2: at = 0x8000 + below(0x100); break;       // symbols
            default: at = 0x8100 + below(0x60); break;       // names
        }
        im.bytes[at] = below(2) ? uint8_t(rnd()) : uint8_t(im.bytes[at] ^ (1u << below(8)));
        if (below(3) == 0 && at + 3 < im.bytes.size()) im.bytes[at + 3] = below(2) ? 0xff : 0x7f;   // sizes and offsets
    }
    const char *names[] = {kSym, "_other", "_missing", "_apfs_vnop_verif", "_apfs_vnop_verify_x"};
    const char *sym = names[below(5)];
    const char *entry = below(8) ? kApfs : "com.apple.kernel";
    const uint64_t header = below(10) ? kBase : kBase + below(0x9000);
    uint64_t va = 0x1234, vc = 0x1234;
    const uint32_t ra = kcFindSymbol(&im, readImage, header, entry, sym, va);
    const itl_btle_kc_reader reader = {[](void *ctx, uint64_t addr, uint64_t len) -> itl_bytes {
        return {readImage(ctx, addr, len), size_t(len)};
    }, &im};
    const uint32_t rc = itl_btle_kc_find_symbol(reader, header, itl_cstring(entry), itl_cstring(sym), &vc);
    assert(ra == rc && va == vc);
    ++kcResults[ra];
}

int main() {
    assert(kcsymbol_test_main(0, nullptr) == 0);   // the C++ original's own checks
    for (unsigned i = 0; i < ITERATIONS; ++i) {
        testTranslate();
        testCompletion();
        testReports();
        testRoutes();
        testKc();
    }
    assert(kinds[1] > 100 && kinds[2] > 100 && kinds[3] > 100 && kinds[4] > 100 && kinds[5] > 10);
    assert(completions > 100 && rpasFound > 300);
    assert(kcResults[KcFound] > 1000 && kcResults[KcNoHeader] > 100 && kcResults[KcNoEntry] > 20 && kcResults[KcBadEntry] > 100 &&
           kcResults[KcNoSymtab] > 5 && kcResults[KcBadSymtab] > 5 && kcResults[KcNoSymbol] > 100 && kcResults[KcBadSymbol] > 20);
    printf("Rust BTLEAdvFixup readers against the C++: passed (translations %lu/%lu/%lu/%lu/%lu, %lu RPAs, KC lookups found %lu, refused %lu)\n",
           kinds[1], kinds[2], kinds[3], kinds[4], kinds[5], rpasFound, kcResults[KcFound],
           kcResults[0] + kcResults[2] + kcResults[3] + kcResults[4] + kcResults[5] + kcResults[6] + kcResults[7] + kcResults[8]);
    return 0;
}
