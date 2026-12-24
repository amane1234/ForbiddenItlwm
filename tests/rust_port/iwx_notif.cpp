// The readers of the iwx firmware's reports and the command with an access point's Wi-Fi 6 parameters (ForbiddenCoreRust
// iwx_notif.rs, iwx_he.rs): iwx_read_ba_notif(), iwx_ba_notif_queue(), iwx_read_tx_fifos(), iwx_read_rate() and
// iwx_build_he_sta(), on generated input.
#if defined(SIDE)
namespace SIDE {
#define CLASS "iwx_notif_class.hpp"
#include EXTRACTED
#undef CLASS

static bool report(const std::vector<uint8_t> &packet) {
    const iwx_rx_packet *pkt = (const iwx_rx_packet *)packet.data();
    itl_iwx_ba_notif ba;
    if (!iwx_read_ba_notif(pkt, &ba)) { note({0}); return false; }
    note({ba.flags, ba.airtime, ba.rate, ba.txed, ba.done, ba.query_frames, ba.queue_count, ba.station, ba.retries, ba.queues.length,
          uint64_t(ba.queues.data - packet.data())});
    for (unsigned n = 0; n < ba.queue_count; n++) {
        uint16_t queue = 0, index = 0;
        note({iwx_ba_notif_queue(&ba, n, &queue, &index), queue, index});
    }
    uint16_t none = 0;
    note({iwx_ba_notif_queue(&ba, ba.queue_count, &none, &none), iwx_ba_notif_queue(&ba, ~0u, &none, &none), none});
    return ba.queue_count != 0;
}
static bool fifos(const std::vector<uint8_t> &packet) {
    uint32_t sizes[2][15];
    memset(sizes, 0x5a, sizeof(sizes));
    const bool ok = iwx_read_tx_fifos((const iwx_rx_packet *)packet.data(), &sizes);
    note({ok});
    noteBytes(sizes, sizeof(sizes));
    return ok;
}
static void rate(uint32_t word) {
    itl_iwx_rate r;
    iwx_read_rate(word, &r);
    note({r.he_kbps, r.has_mcs, r.mcs, r.he_streams, r.legacy});
}
static void station(const std::vector<uint8_t> &random) {
    ieee80211_node *ni = new ieee80211_node;   // for ASan
    memcpy(ni, random.data(), sizeof(*ni));
    iwx_he_sta_context_cmd cmd;
    iwx_build_he_sta(ni, &cmd);
    noteBytes(&cmd, sizeof(cmd));
    delete ni;
}
}
#else
#include "world.hpp"
typedef uint64_t bus_addr_t;
typedef uint64_t __le64;
typedef uint32_t __le32;
typedef uint16_t __le16;
typedef uint16_t __be16;
typedef uint32_t u32;
typedef uint16_t u16;
#define BIT(n) (1u << (n))
#define IEEE80211_NWID_LEN 32
#define IEEE80211_RATE_VAL 0x7f
enum ieee80211_edca_ac { EDCA_AC_BE, EDCA_AC_BK, EDCA_AC_VI, EDCA_AC_VO };
struct ieee80211_frame { uint8_t bytes[24]; };
struct ieee80211_rateset { uint8_t rs_nrates, rs_rates[15]; };
#include RATESETS

#define SIDE original
#include "iwx_notif.cpp"
#undef SIDE
#define ITL_RUST 1
#define SIDE ported
#include "iwx_notif.cpp"
#undef SIDE

template <typename T, typename F, typename G> static bool both(F c, G rust, const T &in, const char *what, uint64_t seed) {
    trace.clear();
    const bool good = c(in);
    Trace before;
    before.swap(trace);
    assert(rust(in) == good);
    compare(before, trace, what, seed);
    return good;
}
static std::vector<uint8_t> packet(Random &r, size_t payload) {
    std::vector<uint8_t> p(8 + payload);   // exact, for ASan
    for (uint8_t &b : p) b = uint8_t(r.next());
    const uint32_t word = uint32_t(payload + 4) | r.next() << 14;
    memcpy(&p[0], &word, 4);
    return p;
}

int main() {
    size_t reports = 0, answers = 0;
    const uint64_t rounds = 200000;
    for (uint64_t seed = 1; seed <= rounds; seed++) {
        Random r(seed);
        const uint16_t queues = uint16_t(r.below(r.chance(90) ? 5 : 40));
        std::vector<uint8_t> p = packet(r, r.chance(85) ? 32 + 8 * queues + r.below(3) * r.below(9) : r.below(32 + 8 * queues + 1));
        if (p.size() >= 40) { p[8 + 28] = uint8_t(queues); p[8 + 29] = r.chance(98) ? 0 : 0xff; }
        reports += both(original::report, ported::report, p, "block ack report", seed);
        p = packet(r, r.chance(45) ? 252 : r.chance(80) ? 260 : r.below(260));
        const uint32_t lmacs = r.chance(90) ? r.below(4) : r.next();
        if (p.size() >= 8 + 36) memcpy(&p[8 + 32], &lmacs, 4);
        answers += both(original::fifos, ported::fifos, p, "FIFO sizes", seed);
        std::vector<uint8_t> random(sizeof(original::ieee80211_node));
        for (uint8_t &b : random) b = uint8_t(r.next());
        both([](const std::vector<uint8_t> &v) { original::station(v); return true; },
             [](const std::vector<uint8_t> &v) { ported::station(v); return true; }, random, "HE station", seed);
    }
    for (uint32_t i = 0; i < 1u << 21; i++) {
        const uint32_t word = (i & 0x1f) | (i >> 5 & 0x3f) << 8 | (i >> 11 & 1) << 18 | (i >> 12 & 0x1f) << 20 | (i >> 17 & 1) << 26 | (i >> 18) << 28;
        both([](uint32_t w) { original::rate(w); return true; }, [](uint32_t w) { ported::rate(w); return true; }, word, "rate", word);
    }
    assert(reports > rounds / 2 && answers > rounds / 2);
    printf("iwx_notif: %zu block ack reports, %zu FIFO answers, %llu HE stations and all rates, the same as the C\n", reports, answers,
           (unsigned long long)rounds);
}
#endif
