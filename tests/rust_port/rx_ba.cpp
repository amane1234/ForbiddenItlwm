// ieee80211_input_ba(), ieee80211_ba_move_window(), ieee80211_input_ba_gap_timeout() (ForbiddenCoreRust rx_ba.rs).
#if defined(SIDE)
namespace SIDE {
struct ieee80211_node;
#define CLASS "rx_ba_class.hpp"
#include EXTRACTED
#undef CLASS

static void run(const std::vector<Event> &events) {
    ieee80211_ba_buf *slots = (ieee80211_ba_buf *)calloc(IEEE80211_BA_MAX_WINSZ, sizeof(ieee80211_ba_buf));
    NetStat net = {};
    ieee80211com ic = {};
    ieee80211_node ni = {};
    CTimeout inactivity = {1, false}, gap = {2, false};
    ieee80211_rx_ba *ba = &ni.ni_rx_ba[0];
    ic.ic_if.netStat = &net;
    ni.ni_ic = &ic;
    ba->ba_ni = &ni; ba->ba_to = &inactivity; ba->ba_gap_to = &gap;
    uint64_t id = 0;
    for (const Event &e : events) {
        mbuf_list ml = MBUF_LIST_INITIALIZER();
        note({'E', e.kind});
        switch (e.kind) {
            case START:
                for (int i = 0; i < IEEE80211_BA_MAX_WINSZ; i++)
                    if (slots[i].m) { releaseFrame(slots[i].m); slots[i].m = nullptr; }
                ba->ba_winmiss = 0; ba->ba_missedsn = 0;
                ba->ba_timeout_val = e.window & 1 ? 5000 : 0;
                setup(&ic, ba, e.window << 6 | 2, e.window, e.sn, 0);
                ba->ba_head = 0;
                ba->ba_buf = e.other ? nullptr : slots;
                break;
            case MOVE:
                if (ba->ba_buf) ieee80211_ba_move_window(&ic, &ni, 0, e.sn, &ml);
                break;
            case TIMER:
                if (ba->ba_buf) ieee80211_input_ba_gap_timeout(ba);
                break;
            case FRAME: {
                uint8_t header[26] = {0x88, 2};
                header[22] = uint8_t(e.sn << 4); header[23] = uint8_t(e.sn >> 4);
                ieee80211_rxinfo rxi = {e.window, uint32_t(id) * 7, -int(e.sn & 63), uint8_t(e.sn % 14)};
                ieee80211_input_ba(&ic, newFrame(header, sizeof(header), ++id), &ni, 0, &rxi, &ml);
                break;
            }
        }
        note({uint64_t(ba->ba_timeout_val), ba->ba_params, ba->ba_winstart, ba->ba_winend, ba->ba_winsize, ba->ba_head,
              uint64_t(ba->ba_gapwait), uint64_t(ba->ba_winmiss), ba->ba_missedsn, net.inputErrors});
        noteBytes(&ic.ic_stats, sizeof(ic.ic_stats));
        for (int i = 0; i < IEEE80211_BA_MAX_WINSZ; i++) trace.push_back(slots[i].m ? slots[i].m->id : 0);
    }
    for (int i = 0; i < IEEE80211_BA_MAX_WINSZ; i++)
        if (slots[i].m) releaseFrame(slots[i].m);
    free(slots);
    assert(gFrames == 0);
}
}
#else
#include "world.hpp"
enum : uint8_t { START, TIMER, MOVE, FRAME };
struct Event { uint8_t kind; bool other; uint16_t sn, window; };
struct NetStat { uint32_t inputErrors; };

#define SIDE original
#include "rx_ba.cpp"
#undef SIDE
#define ITL_RUST 1
#define SIDE ported
#include "rx_ba.cpp"
#undef SIDE

static std::vector<Event> makeEvents(Random &r) {
    std::vector<Event> events;
    uint32_t next = r.chance(40) ? 4096 - r.below(100) : r.below(4096), window = 64;
    const uint32_t loss = r.below(25), wild = r.below(4);
    auto add = [&](uint8_t kind, uint32_t sn) { events.push_back({kind, false, uint16_t(sn & 0xfff), uint16_t(window)}); };
    auto start = [&] {
        window = r.chance(60) ? 64 : r.below(80);
        add(START, next);
        events.back().other = r.chance(2);
    };
    start();
    const int count = 50 + int(r.below(400));
    for (int i = 0; i < count; i++) {
        if (r.chance(3)) { add(TIMER, 0); continue; }
        if (r.chance(3)) { next += r.below(r.chance(80) ? 70 : 1500); add(MOVE, next); continue; }
        if (r.below(500) == 0) { start(); continue; }
        if (r.chance(wild)) { add(FRAME, r.next()); continue; }
        if (r.below(100) == 0) {             // the peer goes on far after the window
            next += 65 + r.below(1900);
            for (uint32_t k = r.below(14); k; k--) add(FRAME, next++);
            continue;
        }
        if (r.chance(15)) { add(FRAME, next - r.below(70)); continue; } // late or twice
        if (r.chance(loss)) next += 1 + r.below(r.chance(90) ? 4 : 130);
        add(FRAME, next++);
    }
    return events;
}

int main() {
    size_t events = 0;
    for (uint64_t seed = 1; seed <= 8000; seed++) {
        Random r(seed);
        const std::vector<Event> input = makeEvents(r);
        trace.clear();
        original::run(input);
        const Trace before = trace;
        trace.clear();
        ported::run(input);
        compare(before, trace, "rx_ba", seed);
        events += input.size();
    }
    printf("rx_ba (net80211): %zu events, the same as the C\n", events);
}
#endif
