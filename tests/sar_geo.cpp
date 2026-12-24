// include/ItlSar.hpp: the BIOS's power corrections per region (ACPI WGDS) are read in every revision iwlwifi knows, a
// table of another shape is refused, and the firmware gets them in the version of the command it names.
#include "../include/ItlSar.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <random>
#include <vector>
using namespace ItlSar;
typedef std::vector<uint64_t> Table;

static bool parse(uint64_t revision, Table t, Geo *geo) { t.shrink_to_fit(); return parseGeo(revision, t.data(), unsigned(t.size()), geo); }
// domain 7, the header, then (max, chain A, chain B) counting up from 1
static Table table(unsigned bands, unsigned room, int count = 0)
{
    Table t = {7};
    if (count) t.push_back(uint64_t(count));
    for (unsigned i = 0; i < room * bands * 3; i++) t.push_back(i + 1);
    return t;
}

int main()
{
    Geo g;
    assert(parse(0, table(2, 3), &g) && g.revision == 0 && g.count == 3);
    assert(g.profiles[0][0].max == 1 && g.profiles[0][0].chain[0] == 2 && g.profiles[0][0].chain[1] == 3 && g.profiles[0][1].max == 4);
    assert(g.profiles[0][2].max == 4 && g.profiles[0][2].chain[1] == 6);          // 6 GHz as 5 GHz
    assert(g.profiles[1][0].max == 7 && g.profiles[2][1].chain[1] == 18 && g.profiles[3][0].max == 0);

    uint8_t out[kGeoCommandMax + 1];
    memset(out, 0xee, sizeof(out));
    assert(geoCommand(4, g, out) == 72 && out[72] == 0xee);                       // the AX200 and AX201
    const uint8_t start[] = {0, 0, 0, 0, 1, 0, 2, 3, 4, 0, 5, 6, 7, 0, 8, 9, 10, 0, 11, 12};
    assert(!memcmp(out, start, sizeof(start)));
    for (unsigned i = 4 + 3 * 8; i < 72; i++) assert(out[i] == 0);                // five empty profiles, then "not Korea"
    assert(geoCommand(2, g, out) == 32 && geoCommand(5, g, out) == kGeoCommandMax && out[12] == 4);
    assert(geoCommand(3, g, out) == 0 && geoCommand(6, g, out) == 0 && geoCommand(99, g, out) == 0 && geoCommand(0, g, out) == 0);
    assert(parse(1, table(2, 3), &g) && geoCommand(4, g, out) == 72 && out[68] == 1);

    assert(parse(2, table(3, 3), &g) && g.profiles[0][2].max == 7 && g.profiles[1][0].max == 10);
    assert(parse(3, table(3, 8, 5), &g) && g.count == 5 && g.profiles[4][2].chain[1] == 45 && g.profiles[5][0].max == 0);
    assert(parse(4, table(4, 8, 3), &g) && g.profiles[0][2].max == 7 && g.profiles[1][0].max == 13);

    // other shapes: another domain, size or revision, too few or too many regions, a number over a byte
    Table t = table(2, 3);
    t[0] = 1; assert(!parse(0, t, &g));
    t = table(2, 3); t[5] = 256; assert(!parse(0, t, &g));
    assert(!parse(2, table(2, 3), &g) && !parse(0, table(3, 3), &g) && !parse(5, table(4, 8, 3), &g) && !parse(~0ULL, table(2, 3), &g));
    assert(!parse(3, table(3, 8, 2), &g) && !parse(3, table(3, 8, 9), &g) && !parse(3, table(3, 5, 5), &g) && !parse(0, {7}, &g) && !parse(0, {}, &g));
    std::mt19937 random(5);
    for (int i = 0; i < 200000; i++) {
        Table f(random() % 100);
        for (auto &x : f) x = random() % 300;
        if (!f.empty()) f[0] = 7;
        if (parse(random() % 6, f, &g)) assert(g.count >= 3 && g.count <= 8);
    }
    puts("BIOS power corrections per region: passed (host only)");
}
