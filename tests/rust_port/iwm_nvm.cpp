// iwm_parse_nvm_sections(), iwm_nvm_read_chunk() and what they call (ForbiddenCoreRust iwm_nvm.rs).
#if defined(SIDE)
namespace SIDE {
struct ieee80211com { ieee80211_channel ic_channels[256]; };
#define CLASS "iwm_nvm_class.hpp"
#include EXTRACTED
#undef CLASS

static void run(const Input &in) {
    ItlIwm driver;
    iwm_softc *sc = &driver.com;
    memset(sc, 0, sizeof(*sc));
    sc->sc_nvm.lar_enabled = 5; sc->sc_nvm.valid_tx_ant = 9; sc->sc_nvm.valid_rx_ant = 8;
    sc->sc_device_family = in.family;
    sc->nvm_type = in.sdp ? IWM_NVM_SDP : IWM_NVM;
    gIn = &in;
    iwm_nvm_section sections[IWM_NVM_NUM_OF_SECTIONS] = {};
    for (int i = 0; i < IWM_NVM_NUM_OF_SECTIONS; i++)
        if (in.present[i]) sections[i] = {uint16_t(in.sections[i].size()), (uint8_t *)in.sections[i].data()};
    note({'S', uint64_t(driver.iwm_parse_nvm_sections(sc, sections))});
    const iwm_nvm_data &d = sc->sc_nvm;
    note({uint64_t(d.n_hw_addrs), uint64_t(d.sku_cap_band_24GHz_enable), uint64_t(d.sku_cap_band_52GHz_enable),
          uint64_t(d.sku_cap_11n_enable), uint64_t(d.sku_cap_11ac_enable), uint64_t(d.sku_cap_mimo_disable), d.radio_cfg_type,
          d.radio_cfg_step, d.radio_cfg_dash, d.radio_cfg_pnum, d.valid_tx_ant, d.valid_rx_ant, d.vht160_supported, d.nvm_version,
          uint64_t(d.lar_enabled), d.calib_version});
    noteBytes(d.hw_addr, 6);
    for (const ieee80211_channel &c : sc->sc_ic.ic_channels) note({c.ic_flags, c.ic_freq});

    std::vector<uint8_t> data(2048, 0xee);
    uint16_t len = 0x1234;
    note({'C', uint64_t(driver.iwm_nvm_read_chunk(sc, 1, 100, in.asked, data.data(), &len)), len});
    noteBytes(data.data(), data.size());
}
}
#else
#include "world.hpp"
struct Input {
    int family;
    bool sdp, locked;
    bool present[13];
    std::vector<uint8_t> sections[13];
    uint32_t wfmp[2];
    uint16_t asked;
    std::vector<uint8_t> packet;
    int sendError;
};
static const Input *gIn;
struct ieee80211_channel { uint32_t ic_freq, ic_flags; };
static uint32_t ieee80211_ieee2mhz(uint32_t channel, uint32_t flags) { return channel * 1000003u ^ flags; }
static const uint8_t etherbroadcastaddr[6] = {255, 255, 255, 255, 255, 255}, etheranyaddr[6] = {};
typedef uint64_t bus_addr_t;
#define IEEE80211_NWID_LEN 32
enum { EDCA_AC_BE, EDCA_AC_BK, EDCA_AC_VI, EDCA_AC_VO };
struct ieee80211_frame { uint8_t bytes[24]; };
#undef PAGE_SIZE
#define PAGE_SIZE 4096

#define SIDE original
#include "iwm_nvm.cpp"
#undef SIDE
#define ITL_RUST 1
#define SIDE ported
#include "iwm_nvm.cpp"
#undef SIDE

static Input makeInput(Random &r) {
    Input in = {};
    in.family = r.chance(40) ? IWM_DEVICE_FAMILY_7000 : r.chance(50) ? IWM_DEVICE_FAMILY_8000 : IWM_DEVICE_FAMILY_9000;
    in.sdp = r.chance(40);
    in.locked = r.chance(90);
    in.wfmp[0] = r.next(); in.wfmp[1] = r.next();
    for (int i = 0; i < 13; i++) {
        in.present[i] = !r.chance(8);
        // Long enough for every field: the C doesn't know the length. A regulatory section can be shorter than its channels.
        in.sections[i].resize(3000);
        const bool dense = r.chance(50);
        for (auto &b : in.sections[i]) b = uint8_t(dense ? r.next() | r.next() : r.next());
    }
    if (r.chance(30)) {
        static const uint8_t special[][6] = {{2, 0xcc, 0xaa, 0xff, 0xee, 0}, {255, 255, 255, 255, 255, 255}, {}, {1, 2, 3, 4, 5, 6}};
        memcpy(&in.sections[11][2], special[r.below(4)], 6);
    } else if (r.chance(80)) in.sections[11][2] &= 0xfe;
    if (r.chance(30)) { in.sections[1][0] = uint8_t(r.next()); in.sections[1][1] = 0x0e; }
    in.asked = uint16_t(r.below(2049));
    in.packet.resize(4096);
    for (auto &b : in.packet) b = uint8_t(r.next());
    // struct iwm_rx_packet: 4 bytes, the command header (flags at 5), then struct iwm_nvm_access_resp
    if (r.chance(95)) in.packet[5] &= 0xbf;
    const uint16_t head[] = {uint16_t(r.chance(95) ? 0 : r.next()), uint16_t(r.chance(80) ? r.below(in.asked + 2) : r.next()), 1,
                             uint16_t(r.chance(95) ? 0 : r.next())};
    memcpy(&in.packet[8], head, 8);
    in.sendError = r.chance(2) ? 5 : 0;
    return in;
}

int main() {
    const uint64_t inputs = 30000;
    for (uint64_t seed = 1; seed <= inputs; seed++) {
        Random r(seed);
        const Input in = makeInput(r);
        trace.clear();
        original::run(in);
        const Trace before = trace;
        trace.clear();
        ported::run(in);
        compare(before, trace, "nvm", seed);
    }
    for (uint64_t seed = 1; seed <= 3000; seed++) { // the Rust alone, on sections of any length: no read after their end
        Random r(seed);
        Input in = makeInput(r);
        for (auto &section : in.sections) section = std::vector<uint8_t>(section.begin(), section.begin() + r.below(r.chance(50) ? 40 : 2100));
        trace.clear();
        ported::run(in);
    }
    printf("iwm_nvm: %llu NVMs and read responses, the same as the C\n", (unsigned long long)inputs);
}
#endif
