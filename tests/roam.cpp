// include/ItlRoam.hpp: what comes from the air is read within its bounds, the answers have the right bytes, and the choice.
#include "../include/ItlRoam.hpp"
#include <cassert>
#include <cstdio>
#include <random>
#include <vector>
using namespace ItlRoam;
typedef std::vector<uint8_t> Bytes;

static Bytes neighbor(uint8_t last, uint8_t opClass, uint8_t channel, int preference)
{
    Bytes b = {kElementNeighbor, 13, 2, 0, 0, 0, 0, last, 0, 0, 0, 0, opClass, channel, 9};
    if (preference >= 0) {
        b.insert(b.end(), {3, 1, uint8_t(preference)});
        b[1] += 3;
    }
    return b;
}
static Bytes operator+(Bytes a, const Bytes &b) { a.insert(a.end(), b.begin(), b.end()); return a; }
// exactly as long as the frame, so ASan sees a read past it
static bool parse(const Bytes &b, Request *r) { Bytes copy(b); copy.shrink_to_fit(); return parseRequest(copy.data(), copy.size(), r); }

int main()
{
    Request r;
    const uint8_t a[6] = {2, 0, 0, 0, 0, 1}, b[6] = {2, 0, 0, 0, 0, 2}, c[6] = {2, 0, 0, 0, 0, 3};
    // hostapd's "bss_tm_req pref=1 abridged=1 neighbor=..."
    assert(parse(Bytes{10, 7, 9, 3, 0, 0, 255} + neighbor(1, 128, 36, 200) + neighbor(2, 81, 6, 0) + neighbor(3, 133, 37, -1), &r));
    assert(r.token == 9 && r.listed && r.onlyListed && !r.leaving && r.count == 3);
    assert(r.candidates[0].channel == 36 && r.candidates[1].channel == 6 && r.candidates[2].channel == 0);
    assert(preference(&r, a) == 200 && preference(&r, b) == 0 && preference(&r, c) == kNoPreference);
    const uint8_t other[6] = {2, 0, 0, 0, 0, 9};
    assert(preference(&r, other) == 0);
    r.onlyListed = false;
    assert(preference(&r, other) == 1 && preference(nullptr, other) == kNoPreference);
    // termination duration and URL in front of the list
    assert(parse(Bytes{10, 7, 1, 0x1f, 5, 0, 1} + Bytes(12, 0xee) + Bytes{3, 'u', 'r', 'l'} + neighbor(1, 115, 40, 7), &r));
    assert(r.leaving && r.count == 1 && r.candidates[0].preference == 7 && r.candidates[0].channel == 40);
    assert(!parse(Bytes{10, 7, 1, 8, 0, 0, 1, 0}, &r) && !parse(Bytes{10, 7, 1, 16, 0, 0, 1}, &r) && !parse(Bytes{10, 7, 1, 16, 0, 0, 1, 4, 'a'}, &r));
    assert(!parse(Bytes{10, 8, 1, 0, 0, 0, 1}, &r) && !parse(Bytes{10, 7, 1, 0, 0, 0}, &r));
    Bytes many = {10, 7, 1, 1, 0, 0, 1};
    for (int i = 0; i < 40; i++) many = many + neighbor(uint8_t(i), 81, 1, 1);
    assert(parse(many, &r) && r.count == kMaxCandidates);

    Candidate list[kMaxCandidates];
    unsigned count;
    Bytes report = Bytes{5, 5, 4} + neighbor(1, 128, 149, -1);
    assert(parseReport(report.data(), report.size(), 4, list, &count) && count == 1 && list[0].channel == 149);
    assert(!parseReport(report.data(), report.size(), 5, list, &count));
    const uint8_t beacon[] = {0, 1, 'x', 70, 5, 2, 0, 0, 0, 0}, none[] = {70, 5, 0x71 & ~2, 0, 0, 0, 0}, cut[] = {70, 5, 2};
    assert(reportsNeighbors(beacon, sizeof(beacon)) && !reportsNeighbors(none, sizeof(none)) && !reportsNeighbors(cut, sizeof(cut)));

    uint8_t out[kResponseSize];
    assert(response(out, 9, kAccept, a) == 11 && !memcmp(out, "\x0a\x08\x09\x00\x00\x02\x00\x00\x00\x00\x01", 11));
    assert(response(out, 9, kNoCandidates, nullptr) == 5 && out[3] == 7);
    assert(neighborRequest(out, 3) == 3 && !memcmp(out, "\x05\x04\x03", 3));

    // on its own: a clear gain; asked: a little worse is fine; about to be thrown out: anything
    Request asked = {}, leaving = {};
    leaving.leaving = true;
    assert(!worthIt(nullptr, 40, 47) && worthIt(nullptr, 40, 48) && worthIt(&asked, 40, 32) && !worthIt(&asked, 40, 31) && worthIt(&leaving, 40, 1));
    // two access points never trade the Mac back and forth
    for (int x = 0; x < 100; x++) for (int y = 0; y < 100; y++) assert(!(worthIt(nullptr, x, y) && worthIt(nullptr, y, x)));
    assert(before(200, 10, 100, 60) && before(5, 11, 5, 10) && !before(5, 10, 5, 10));

    State s = {};
    s.add(36); s.add(0); s.add(165); s.add(300);
    assert(s.knows(36) && s.knows(165) && !s.knows(0) && !s.knows(44) && !s.knows(300));
    s.enabled = true; s.moves = 3;
    s.newAccessPoint();
    assert(!s.knows(36) && s.enabled && s.moves == 3);

    std::mt19937 random(7);
    for (int i = 0; i < 300000; i++) {
        Bytes f(random() % 80);
        for (auto &x : f) x = uint8_t(random());
        if (f.size() > 3) { f[0] = 10; f[1] = 7; f[3] &= 0x1f; }
        if (f.size() > 9 && (random() & 1)) { f[7] = 52; f[8] = uint8_t(random() % 24); }
        parse(f, &r);
        if (f.size() > 3) { f[0] = 5; f[1] = 5; f[2] = 1; }
        parseReport(f.data(), f.size(), 1, list, &count);
        reportsNeighbors(f.data(), f.size());
    }
    puts("roaming with 802.11k and 802.11v, parsing and choice: passed (host only)");
}
