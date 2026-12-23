// iwx_nvm_get(), iwx_init_channel_map(), iwx_mcc_request() and iwx_send_update_mcc_cmd() (ForbiddenCoreRust iwx_nvm.rs), on
// generated answers of the firmware.
#if defined(SIDE)
namespace SIDE {
#define CLASS "iwx_nvm_class.hpp"
#include EXTRACTED
#undef CLASS

static ItlIwx driver;

static void run(const Input &in) {
    gIn = &in;
    iwx_softc *sc = &driver.com;
    memset(sc, 0, sizeof(*sc));
    memset(&sc->sc_ic, 0x55, sizeof(sc->sc_ic));
    memset(awdlCoexIrConcurrent, 0x5a, sizeof(awdlCoexIrConcurrent));
    memcpy(sc->sc_ucode_api, in.api, 16);
    memcpy(sc->sc_enabled_capa, in.capa, 16);
    sc->sc_uhb_supported = in.uhb;
    sc->sc_flags = in.flags;
    int err;
    ItlAWDL::MccSample sample = {};
    if (in.what == 0) {
        memset(&sc->sc_nvm, 0x11, sizeof(sc->sc_nvm));
        sc->sc_nvm.vht160_supported = false;
        err = driver.iwx_nvm_get(sc);
    } else {
        sc->sc_nvm.sku_cap_band_52GHz_enable = in.sku & 1;
        sc->sc_nvm.sku_cap_11n_enable = in.sku >> 1 & 1;
        sc->sc_nvm.sku_cap_11ac_enable = in.sku >> 2 & 1;
        err = in.what == 1 ? driver.iwx_mcc_request(sc, 0x5553, 3, &sample, in.apply) :
            driver.iwx_send_update_mcc_cmd(sc, in.apply ? "ZZ" : "KR");
    }
    const iwx_nvm_data &n = sc->sc_nvm;
    note({uint64_t(err), uint64_t(n.n_hw_addrs), uint64_t(n.sku_cap_band_24GHz_enable), uint64_t(n.sku_cap_band_52GHz_enable),
          uint64_t(n.sku_cap_11n_enable), uint64_t(n.sku_cap_11ac_enable), uint64_t(n.sku_cap_11ax_enable),
          uint64_t(n.sku_cap_amt_enable), uint64_t(n.sku_cap_ipan_enable), uint64_t(n.sku_cap_mimo_disable), uint64_t(n.lar_enabled),
          n.vht160_supported, n.valid_tx_ant, n.valid_rx_ant, n.nvm_version});
    noteBytes(n.hw_addr, 6);
    noteBytes(&sample, sizeof(sample));
    noteBytes(awdlCoexIrConcurrent, sizeof(awdlCoexIrConcurrent));
    for (const ieee80211_channel &c : sc->sc_ic.ic_channels) note({c.ic_freq, c.ic_flags});
    gApplied += !err && in.what == 0;
}
}
#else
#include "world.hpp"
#include <AWDLRegulatory.hpp>
struct Input {
    int what, sendError, flags, sku;
    bool newGeneration, uhb, apply;
    uint8_t api[16], capa[16], address[6];
    std::vector<uint8_t> packet;
};
static const Input *gIn;
static size_t gApplied;
typedef uint64_t bus_addr_t;
typedef uint64_t __le64;
typedef uint32_t __le32;
typedef uint16_t __le16;
typedef uint16_t __be16;
typedef uint32_t u32;
typedef uint16_t u16;
#define BIT(n) (1u << (n))
#define DPRINTFN(n, x)
#define IEEE80211_NWID_LEN 32
#ifndef PAGE_SIZE
#define PAGE_SIZE 4096
#endif
#ifndef offsetofend
#define offsetofend(type, field) (offsetof(type, field) + sizeof(((type *)0)->field))
#endif
#undef setbit
#undef clrbit
#undef isset
#define setbit(a, i) ((a)[(i) / 8] |= 1 << (i) % 8)
#define clrbit(a, i) ((a)[(i) / 8] &= ~(1 << (i) % 8))
#define isset(a, i) ((a)[(i) / 8] & 1 << (i) % 8)
enum { EDCA_AC_BE, EDCA_AC_BK, EDCA_AC_VI, EDCA_AC_VO };
struct ieee80211_frame { uint8_t bytes[24]; };
struct ieee80211_channel { uint16_t ic_freq; uint32_t ic_flags; };
struct ieee80211com { ieee80211_channel ic_channels[256]; };
static uint16_t ieee80211_ieee2mhz(uint32_t channel, uint32_t flags) { return uint16_t(channel * 1003u ^ flags); }
struct IORegistryEntry {
    static IORegistryEntry *getRegistryRoot() { static IORegistryEntry root; return &root; }
    void setProperty(const char *name, const char *value) { noteText(name); noteText(value); }
};

#define SIDE original
#include "iwx_nvm.cpp"
#undef SIDE
#define ITL_RUST 1
#define SIDE ported
#include "iwx_nvm.cpp"
#undef SIDE
using original::iwx_nvm_get_info_rsp;
using original::iwx_nvm_get_info_rsp_v3;
using original::iwx_mcc_update_resp;

int main() {
    const uint64_t answers = 200000;
    size_t none = 0;
    for (uint64_t seed = 1; seed <= answers; seed++) {
        Random r(seed);
        Input in = {};
        in.what = int(r.below(3));
        in.sendError = r.chance(2) ? 5 : 0;
        in.flags = r.chance(5) ? IWX_FLAG_SHUTDOWN : 0;
        in.sku = int(r.below(8)); in.newGeneration = r.chance(5); in.uhb = r.chance(50); in.apply = r.chance(70);
        for (uint8_t &b : in.api) b = uint8_t(r.next());
        for (uint8_t &b : in.capa) b = uint8_t(r.next());
        in.address[0] = r.chance(98) ? 2 : 0;
        const bool v4 = isset(in.api, IWX_UCODE_TLV_API_REGULATORY_NVM_INFO);
        size_t size;
        uint32_t channels = 0;
        if (in.what == 0) size = v4 ? sizeof(iwx_nvm_get_info_rsp) : sizeof(iwx_nvm_get_info_rsp_v3);
        else { channels = r.below(r.chance(50) ? 60 : 115); size = sizeof(iwx_mcc_update_resp) + 4 * channels; }
        if (r.chance(3)) size = r.below(uint32_t(size) + 9);
        in.packet.resize(8 + size); // exact, for ASan
        for (uint8_t &b : in.packet) b = uint8_t(r.next());
        const uint32_t word = uint32_t(size + 4) | r.next() << 14;
        memcpy(&in.packet[0], &word, 4);
        in.packet[5] = r.chance(3) ? 0x80 : 0;
        uint8_t *resp = &in.packet[8];
        if (in.what == 0 && size > 24) { if (r.chance(80)) resp[8] |= 2; if (r.chance(30)) memset(resp + 20, 0, 4); }
        if (in.what != 0 && size >= 20) {
            if (r.chance(2)) channels = r.chance(50) ? channels + 1 : channels | 0x40000000;
            memcpy(resp + 16, &channels, 4);
            const uint32_t status = r.chance(70) ? r.below(3) : r.next();
            memcpy(resp, &status, 4);
        }
        if (r.chance(2)) in.packet.clear(); // the driver drops an answer that doesn't fit
        // iwx_nvm_get() read its answer without looking whether there is one
        const bool fair = in.what != 0 || !in.packet.empty() || in.sendError;
        trace.clear();
        if (fair) original::run(in);
        Trace before;
        before.swap(trace);
        ported::run(in);
        if (fair) compare(before, trace, "answer", seed);
        else { none++; assert(std::count(trace.begin(), trace.end(), uint64_t(EIO))); }
    }
    assert(gApplied > answers / 4);
    printf("iwx_nvm: %llu answers to NVM_GET_INFO and MCC_UPDATE, the same as the C (%zu without an answer not compared)\n",
           (unsigned long long)answers, none);
}
#endif
