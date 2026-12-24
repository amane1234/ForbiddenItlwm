// iwm_rx_reorder(), iwm_release_frames(), iwm_reorder_timer_expired() (ForbiddenCoreRust reorder.rs) and the iwx ones.
#if defined(SIDE)
namespace SIDE {
struct ieee80211_node { int refs; };
struct Stats {
    uint32_t is_ht_rx_frame_above_ba_winend, is_ht_rx_frame_below_ba_winstart, is_ht_rx_ba_window_jump, is_ht_rx_ba_no_buf,
        is_ht_rx_ba_window_gap_timeout;
};
struct ieee80211com { Stats ic_stats; ieee80211_node *ic_bss; int ic_if; };
#define IEEE80211_REASON_UNSPECIFIED 1
struct iwm_softc;
#define CLASS "reorder_class.hpp"
#include EXTRACTED
#undef CLASS

static void run(const std::vector<Event> &events) {
    ItlIwm driver;
    iwm_softc *sc = &driver.com;
    memset(sc, 0, sizeof(*sc));
    ieee80211_node node = {1};
    sc->sc_ic.ic_bss = &node;
    CTimeout timers[2] = {{0, false}, {1, false}};
    for (int i = 0; i < 2; i++) {
        sc->sc_rxba_data[i].sc = sc;
        sc->sc_rxba_data[i].reorder_buf.reorder_timer = &timers[i];
    }
    uint64_t id = 0;
    for (const Event &e : events) {
        iwm_rxba_data *rxba = &sc->sc_rxba_data[e.agreement];
        iwm_reorder_buffer *buf = &rxba->reorder_buf;
        mbuf_list ml = MBUF_LIST_INITIALIZER();
        gNow.tv_usec += e.wait;
        gNow.tv_sec += gNow.tv_usec / 1000000;
        gNow.tv_usec %= 1000000;
        note({'E', e.kind});
        switch (e.kind) {
            case START:
                for (auto &entry : rxba->entries)
                    while (mbuf_t m = ml_dequeue(&entry.frames)) releaseFrame(m);
                rxba->tid = e.tid;
                rxba->sta_id = e.other ? IWM_STATION_ID + 1 : IWM_STATION_ID;
                rxba->baid = e.agreement;
                rxba->timeout = e.wait & 1;
                driver.iwm_init_reorder_buffer(buf, e.sn, e.window);
                break;
            case TIMER:
                ItlIwm::iwm_reorder_timer_expired(buf);
                break;
            case REMOVE:
                buf->removed = 1;
                break;
            case FRAME: {
                iwm_rx_mpdu_desc desc = {e.reorder_data, e.mac_flags2, e.amsdu_info};
                ieee80211_rxinfo rxi = {e.gp2 & 1, e.gp2, -50, uint8_t(e.agreement)};
                mbuf_t m = newFrame(e.header, sizeof(e.header), ++id);
                int used = driver.iwm_rx_reorder(sc, m, int(id % 14), &desc, int(id & 1), int(id * 3), e.gp2, &rxi, &ml);
                note({'r', uint64_t(used), rxi.rxi_flags});
                if (!used) releaseFrame(m);
                break;
            }
        }
        note({buf->head_sn, buf->num_stored, buf->buf_size, buf->last_amsdu, buf->last_sub_index, uint64_t(buf->removed),
              uint64_t(buf->valid), buf->consec_oldsn_drops, buf->consec_oldsn_ampdu_gp2, buf->consec_oldsn_prev_drop,
              uint64_t(rxba->last_rx.tv_sec), uint64_t(rxba->last_rx.tv_usec), uint64_t(node.refs)});
        for (auto &entry : rxba->entries) trace.push_back(entry.frames.length);
        noteBytes(&sc->sc_ic.ic_stats, sizeof(Stats));
    }
    for (auto &rxba : sc->sc_rxba_data)
        for (auto &entry : rxba.entries)
            while (mbuf_t m = ml_dequeue(&entry.frames)) releaseFrame(m);
    assert(gFrames == 0);
}
}
#else
#include "world.hpp"
#define container_of(p, type, member) ((type *)((uint8_t *)(p) - offsetof(type, member)))

enum : uint8_t { START, TIMER, REMOVE, FRAME };
struct Event {
    uint8_t kind, agreement, tid;
    bool other;
    uint16_t sn, window;
    uint32_t wait, reorder_data, gp2;
    uint8_t mac_flags2, amsdu_info;
    uint8_t header[36];
};

#define SIDE original
#include "reorder.cpp"
#undef SIDE
#define ITL_RUST 1
#define SIDE ported
#include "reorder.cpp"
#undef SIDE

// A sender with losses, retransmissions and jumps, and the NSSN as the firmware counts it; some of it is wrong.
static std::vector<Event> makeEvents(Random &r) {
#ifdef IWX   // a Wi-Fi 6 access point asks for up to 256
    static const uint16_t windows[] = {256, 256, 200, 128, 64, 64, 8, 0};
#else
    static const uint16_t windows[] = {64, 64, 64, 32, 16, 8, 1, 0};
#endif
    std::vector<Event> events;
    uint32_t gp2 = r.next();
    for (int agreement = 0; agreement < 2; agreement++) {
        const uint16_t window = windows[r.below(8)];
        const uint8_t tid = uint8_t(r.below(16));
        uint32_t next = r.chance(40) ? 4096 - r.below(80) : r.below(4096), nssn = next;
        std::vector<bool> received(1 << 17);
        const uint32_t loss = r.below(30), noise = r.below(8), old = r.chance(30) ? 60 : 3;
        Event e = {};
        e.kind = START; e.agreement = uint8_t(agreement); e.tid = tid; e.sn = next & 0xfff; e.window = window;
        e.wait = r.below(100); e.other = r.chance(3);
        events.push_back(e);
        const int count = 20 + int(r.below(200));
        for (int i = 0; i < count; i++) {
            e = {}; e.agreement = uint8_t(agreement); e.tid = tid;
            if (r.chance(6)) { e.kind = TIMER; e.wait = r.below(120000); events.push_back(e); continue; }
            if (r.below(400) == 0) { e.kind = REMOVE; events.push_back(e); continue; }
            uint32_t sn = next;
            if (r.chance(20)) sn = nssn + r.below(window + 2);
            else if (r.chance(loss)) sn = next += 1 + r.below(3);
            else next++;
            if (r.below(150) == 0) sn = next += r.below(3000);
            received[sn & 0x1ffff] = true;
            if (window && sn >= nssn + window) nssn = sn - window + 1;
            while (received[nssn & 0x1ffff]) nssn++;
            const int subframes = r.chance(15) ? 2 + int(r.below(3)) : 1;
            if (r.chance(35)) gp2 += r.below(500);
            for (int k = 0; k < subframes; k++) {
                e.kind = FRAME; e.wait = r.below(3000); e.gp2 = gp2;
                e.reorder_data = (nssn & 0xfff) | (sn & 0xfff) << 12 | uint32_t(agreement) << 24;
                if (r.chance(old)) e.reorder_data |= 0x80000000;
                if (subframes > 1) {
                    e.mac_flags2 = 0x40;
                    e.amsdu_info = uint8_t(k | (k + 1 == subframes ? 0x80 : 0));
                }
                for (auto &b : e.header) b = uint8_t(r.next());
                e.header[0] = 0x88; e.header[4] &= 0xfe;
                const bool four = r.chance(5);
                e.header[1] = four ? 3 : 2;
                e.header[four ? 30 : 24] = uint8_t((r.next() & 0xf0) | tid);
                if (r.chance(3)) { e.header[0] = 0x84; }
                if (r.chance(noise)) {
                    switch (r.below(6)) {
                        case 0: e.header[0] = uint8_t(r.next()); break;
                        case 1: e.header[4] |= 1; break;
                        case 2: e.reorder_data ^= 1u << r.below(32); break;
                        case 3: e.reorder_data = r.next(); break;
                        case 4: e.amsdu_info = uint8_t(r.next()); break;
                        case 5: e.header[24] ^= 1; break;
                    }
                }
                events.push_back(e);
            }
        }
    }
    return events;
}

int main() {
    size_t events = 0, noted = 0;
    for (uint64_t seed = 1; seed <= 6000; seed++) {
        Random r(seed);
        const std::vector<Event> input = makeEvents(r);
        trace.clear(); gNow = {100, 0};
        original::run(input);
        const Trace before = trace;
        trace.clear(); gNow = {100, 0};
        ported::run(input);
        compare(before, trace, "reorder", seed);
        events += input.size(); noted += before.size();
    }
    // the Rust alone: a window of more than 256 slots or a cut frame isn't touched
    itl_reorder_buffer buf = {};
    itl_reorder_mpdu f = {};
    itl_reorder_step step;
    itl_reorder_init(&buf, 5, 257);
    assert(itl_reorder_window(&buf, &f, &step) == ITL_REORDER_WINDOW_PASS);
    const uint8_t header[25] = {0x88};
    for (size_t n = 0; n <= sizeof(header); n++) {
        std::vector<uint8_t> frame(header, header + n);
        assert(!itl_reorder_read_mpdu({frame.data(), n}, 0, 0, 0, 0, &f));
    }
#ifdef IWX
    printf("reorder (hal_iwx): %zu events, the same as the C\n", events);
#else
    printf("reorder (hal_iwm): %zu events, the same as the C\n", events);
#endif
}
#endif
