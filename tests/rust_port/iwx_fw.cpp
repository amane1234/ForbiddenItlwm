// iwx_read_firmware() and iwx_read_pnvm() (ForbiddenCoreRust iwx_fw.rs), on the firmware files of this repository and on
// generated and damaged ones.
#if defined(SIDE)
namespace SIDE {
#define CLASS "iwx_fw_class.hpp"
#include EXTRACTED
#undef CLASS

static ItlIwx driver; // too big for the stack

// false: it went on with a negative number that it should have refused, so there is nothing to compare
static bool run(const Bytes &image, int family) {
    iwx_softc *sc = &driver.com;
    memset(sc, 0, sizeof(*sc));
    memset(sc->sc_default_calib, 7, sizeof(sc->sc_default_calib));
    memset(sc->cmd_versions, 9, sizeof(sc->cmd_versions));
    memset(sc->sc_iml, 3, sizeof(sc->sc_iml));
    sc->sc_capa_max_probe_len = 100; sc->sc_fw_phy_config = 5; sc->sc_capa_num_stations = 4; sc->sc_iml_len = 6;
    sc->sc_uc.uc_lmac_error_event_table[0] = 11; sc->sc_uc.uc_lmac_error_event_table[1] = 12;
    sc->sc_uc.uc_umac_error_event_table = 13; sc->sc_uc.error_event_table_tlv_status = 0x100;
    sc->sc_device_family = family;
    awdlFirmwareStations = 77;
    gImage = &image; gWrongIndex = false; gFseq.clear(); gUnknown = 0; gLastUnknown = 0;
    const int err = driver.iwx_read_firmware(sc);
    if (gWrongIndex) { free(sc->sc_fw.fw_rawdata); return false; }
    const iwx_fw_info &fw = sc->sc_fw;
    // After an error the image is freed and the C leaves the debug pointers as they were: compared as "set or not".
    auto place = [&](const void *p) { return !p ? 0 : err ? 1 : uint64_t((const uint8_t *)p - (const uint8_t *)fw.fw_rawdata); };
    note({'R', uint64_t(err), uint64_t(fw.fw_status), uint64_t(sc->sc_capaflags), uint64_t(sc->sc_capa_max_probe_len),
          uint64_t(sc->sc_capa_n_scan_channels), uint64_t(sc->sc_fw_phy_config), uint64_t(sc->n_cmd_versions),
          uint64_t(sc->sc_capa_num_stations), awdlFirmwareStations, sc->sc_iml_len, fw.fw_rawdata != nullptr, fw.fw_rawsize,
          sc->sc_uc.uc_lmac_error_event_table[0], sc->sc_uc.uc_lmac_error_event_table[1], sc->sc_uc.uc_umac_error_event_table,
          sc->sc_uc.error_event_table_tlv_status, gUnknown, gLastUnknown, uint64_t(fw.dbg_dest_tlv_init), place(fw.dbg_dest_ver),
          fw.n_dest_reg, place(fw.dbg_dest_tlv_v1)});
    for (size_t i = 0; i < nitems(fw.dbg_conf_tlv); i++) note({place(fw.dbg_conf_tlv[i]), fw.dbg_conf_tlv_len[i]});
    noteText(sc->sc_fwver); noteText(gFseq.c_str());
    noteBytes(sc->sc_ucode_api, sizeof(sc->sc_ucode_api));
    noteBytes(sc->sc_enabled_capa, sizeof(sc->sc_enabled_capa));
    noteBytes(sc->sc_default_calib, sizeof(sc->sc_default_calib));
    noteHash(sc->cmd_versions, sizeof(sc->cmd_versions));
    noteHash(sc->sc_iml, sc->sc_iml_len); // after a second, shorter one the C has the end of the first behind it
    for (const iwx_fw_sects &sects : fw.fw_sects) {
        note({'I', sects.fw_totlen, uint64_t(sects.fw_count)});
        for (const iwx_fw_onesect &s : sects.fw_sect) note({place(s.fws_data), s.fws_len, s.fws_devoff});
    }
    free(sc->sc_fw.fw_rawdata);
    return true;
}

// The logs differ: the Rust version doesn't tell about every TLV
static int runPnvm(const Bytes &file, const uint32_t *sku, int rev, int rf, bool scratch) {
    iwx_softc *sc = &driver.com;
    memset(sc, 0, sizeof(*sc));
    memcpy(sc->sku_id, sku, sizeof(sc->sku_id));
    strcpy(sc->sc_fwname, "iwlwifi-so-a0-gf-a0-68.ucode");
    sc->sc_hw_rev = rev; sc->sc_hw_rf_id = rf;
    iwx_prph_scratch prph;
    memset(&prph, 0, sizeof(prph));
    if (scratch) sc->prph_scratch_dma.vaddr = &prph;
    gImage = &file; gQuiet = true;
    const int err = driver.iwx_read_pnvm(sc);
    gQuiet = false;
    note({'P', uint64_t(err), sc->sc_fw.pnvm_rawsize, prph.ctrl_cfg.pnvm_cfg.pnvm_base_addr, prph.ctrl_cfg.pnvm_cfg.pnvm_size});
    if (sc->pnvm_dram.vaddr) noteHash(sc->pnvm_dram.vaddr, sc->pnvm_dram.size);
    iwx_dma_contig_free(&sc->pnvm_dram);
    free(sc->sc_fw.pnvm_rawdata);
    return err;
}
}
#else
#include "world.hpp"
#include <ItlPnvm.hpp>
#include <array>
typedef std::vector<uint8_t> Bytes;
static const Bytes *gImage;
static bool gWrongIndex, gNoMemory, gQuiet;
static std::string gFseq;
static uint64_t gUnknown, gLastUnknown;
extern "C" const char *__asan_default_options() { return "detect_leaks=0"; } // the C PNVM reader leaks an empty section
static void noteHash(const void *p, size_t n) {
    uint64_t hash = n;
    for (size_t i = 0; i < n; i++) hash = hash * 1099511628211ull + ((const uint8_t *)p)[i];
    note({hash});
}
typedef uint64_t bus_addr_t;
typedef uint32_t u32;
typedef uint16_t u16;
typedef uint32_t __le32;
typedef uint16_t __le16;
typedef uint64_t __le64;
#define htole64(x) ((uint64_t)(x))
#define BIT(n) (1u << (n))
typedef uint16_t __be16;
struct ieee80211_frame { uint8_t bytes[24]; };
#define KASSERT(x, text) assert(x)
#define DPRINTFN(n, x)
#define IEEE80211_NWID_LEN 32
#define OSSafeReleaseNULL(x) ((x) = NULL)
#define wakeupOn(x) note({'w'})
struct iwx_dma_info { void *vaddr; uint64_t paddr; size_t size; };
#undef setbit
template <size_t N> static void setbit(uint8_t (&bits)[N], int n) {
    if (n < 0 || size_t(n) >= N * 8) gWrongIndex = true;
    else bits[n / 8] |= 1 << n % 8;
}
// The Rust version logs the last FSEQ TLV and the last unknown one, and how many there were; the C logs each.
#define XYLog(format, ...) logLine(format, ##__VA_ARGS__)
template <typename... T> static void logLine(const char *format, T... values) { if (!gQuiet) (XYLog)(format, values...); }
static void logLine(const char *format, const char *text) {
    if (!strncmp(format, "TLV_FW_FSEQ", 11)) gFseq.assign(text, strnlen(text, 32));
    else if (!gQuiet) (XYLog)(format, text);
}
static void logLine(const char *format, uint8_t *text) { logLine(format, (const char *)text); }
static void logLine(const char *format, const char *name, uint32_t type) {
    if (strstr(format, "unhandle")) { gUnknown++; gLastUnknown = type; }
    else if (!gQuiet) (XYLog)(format, name, type);
}
static void logLine(const char *, size_t, size_t) { } // the length of the image loader, only in the C
static void logLine(const char *, const char *, uint32_t type, uint32_t count) { gUnknown = count; gLastUnknown = type; }

#define SIDE original
#include "iwx_fw.cpp"
#undef SIDE
#define ITL_RUST 1
#define SIDE ported
#include "iwx_fw.cpp"
#undef SIDE

static void put32(Bytes &b, uint32_t v) { for (int i = 0; i < 4; i++) b.push_back(uint8_t(v >> 8 * i)); }
static void fill(Random &r, Bytes &b, size_t n) { while (n--) b.push_back(uint8_t(r.next())); }
static void putTlv(Bytes &b, uint32_t type, const Bytes &v) {
    put32(b, type); put32(b, uint32_t(v.size()));
    b.insert(b.end(), v.begin(), v.end());
    while (b.size() & 3) b.push_back(0);
}
static Bytes makeImage(Random &r) {
    static const uint32_t types[] = {6, 7, 18, 27, 28, 19, 19, 19, 20, 21, 34, 22, 23, 29, 30, 48, 31, 32, 36, 38, 38, 39, 39, 39,
                                     52, 54, 55, 60, 0x100, 35, 50, 51, 57, 58, 61, 0x1000000, 0x1000003, 0x100000b};
    Bytes b;
    put32(b, 0); put32(b, 0x0a4c5749);
    fill(r, b, 80);
    const int count = int(r.below(25));
    const bool many = r.chance(1); // more sections than fit
    for (int i = 0; i < count + (many ? 60 : 0); i++) {
        const uint32_t type = many ? 19 : r.chance(3) ? r.below(300) + (r.chance(30) ? 0x1000000 : 0) : types[r.below(nitems(types))];
        Bytes v;
        switch (type) {
            case 6: put32(v, r.chance(95) ? r.below(513) : r.next()); break;
            case 7: if (r.chance(5)) put32(v, 1); break;
            case 27: put32(v, r.chance(95) ? 1 + r.below(2) : r.next()); break;
            case 28: { const uint32_t n = r.below(4); v.push_back(uint8_t(n)); v.resize(1 + n * 64 + r.below(8), 3); break; }
            case 19: case 20: case 21: case 34: fill(r, v, 4 + r.below(60)); break;
            case 22: put32(v, r.chance(95) ? r.below(4) : r.next()); put32(v, r.next()); put32(v, r.next()); break;
            case 29: case 30: put32(v, r.chance(95) ? r.below(4) : r.chance(50) ? r.below(9) : r.next()); put32(v, r.next()); break;
            case 48: fill(r, v, r.below(r.chance(90) ? 300 : 3300)); break;
            case 31: put32(v, r.chance(95) ? r.below(r.chance(50) ? 257 : 259) : r.next()); break;
            case 36: for (int k = 0; k < 3; k++) put32(v, r.chance(50) ? r.below(50) : r.next()); break;
            case 38: fill(r, v, 22 + r.below(r.chance(90) ? 60 : 600)); v[0] = r.chance(3); break;
            case 39: fill(r, v, r.below(20)); if (!v.empty()) v[0] = uint8_t(r.below(34)); break;
            case 52: fill(r, v, r.chance(97) ? r.below(500) : 20470 + r.below(20)); break;
            case 54: fill(r, v, 8); break;
            case 55: fill(r, v, 32); break;
            case 60: v.resize(52); for (auto &x : v) x = uint8_t('a' + r.below(26)); if (r.chance(80)) v[r.below(32)] = 0; break;
            case 0x100: put32(v, r.chance(95) ? r.below(17) : r.next()); break;
            default: put32(v, r.next()); break;
        }
        if (r.below(150) == 0) v.resize(r.below(uint32_t(v.size()) + 5));
        putTlv(b, type, v);
    }
    if (r.chance(20)) b[r.chance(5) ? r.below(8) : 72 + r.below(uint32_t(b.size()) - 72)] ^= 1 << r.below(8);
    if (r.chance(10)) b.resize(88 + r.below(uint32_t(b.size()) - 87));
    return b;
}

// Calls f(type, length, first word or 0) for each TLV
template <typename F> static bool anyTlv(const Bytes &b, size_t at, F f) {
    uint32_t tlv[3];
    for (; at + 8 <= b.size(); at += 8 + roundup(size_t(tlv[1]), 4)) {
        tlv[2] = 0;
        memcpy(tlv, &b[at], std::min(sizeof(tlv), b.size() - at));
        if (f(tlv[0], tlv[1], tlv[2])) return true;
    }
    return false;
}
// A length, a number or an index that is negative as an int: the C takes it
static bool negative(const Bytes &b) {
    return anyTlv(b, 88, [](uint32_t type, uint32_t length, uint32_t v) {
        return (type == 6 || type == 31 || type == 29 || type == 30 || type == 0x100) && length >= 4 && v >> 31;
    });
}

static size_t gSkipped, gPassed;
static void check(const Bytes &image, int family, const char *what, uint64_t seed) {
    trace.clear();
    const bool fair = !negative(image) && original::run(image, family);
    const Trace before = trace;
    trace.clear();
    const bool rust = ported::run(image, family);
    assert(rust); // never a bad index
    gPassed += ported::driver.com.sc_fw.fw_status == IWX_FW_STATUS_DONE;
    if (fair) compare(before, trace, what, seed);
    else gSkipped++;
}

static Bytes makePnvm(Random &r) {
    Bytes b;
    const int count = int(r.below(30));
    for (int i = 0; i < count; i++) {
        Bytes v;
        static const uint32_t types[] = {64, 64, 62, 58, 58, 19, 19, 19, 19, 7};
        const uint32_t type = types[r.below(nitems(types))];
        switch (type) {
            case 64: for (uint32_t k = 1; k < 4; k++) put32(v, r.chance(85) ? k : r.next()); break;
            case 62: put32(v, r.next()); break;
            case 58: { const uint32_t match = 0x37u | 0x10au << 16; put32(v, r.chance(60) ? match : match ^ 1u << r.below(32)); break; }
            case 19: put32(v, r.chance(10) ? 0xddddeeee : r.next()); fill(r, v, r.chance(10) ? 0 : r.below(60)); break;
            default: fill(r, v, r.below(9)); break;
        }
        if (r.chance(3)) v.resize(r.below(uint32_t(v.size()) + 5));
        putTlv(b, type, v);
    }
    if (r.chance(10) && !b.empty()) b[r.below(uint32_t(b.size()))] ^= 1 << r.below(8);
    if (r.chance(10)) b.resize(r.below(uint32_t(b.size()) + 1));
    return b;
}

static size_t gLoaded, gShortSku;
static void checkPnvm(const Bytes &file, const uint32_t *sku, uint32_t mac, uint32_t rf, bool scratch, const char *what, uint64_t seed) {
    // the C reads the three words of a SKU without looking at its length
    const bool fair = !anyTlv(file, 0, [](uint32_t type, uint32_t length, uint32_t) { return type == 64 && length < 12; });
    Trace before;
    trace.clear();
    if (fair) original::runPnvm(file, sku, int(mac << 4), int(rf << 12), scratch);
    before.swap(trace);
    gLoaded += ported::runPnvm(file, sku, int(mac << 4), int(rf << 12), scratch) == 0;
    if (fair) compare(before, trace, what, seed);
    else gShortSku++;
}

static Bytes load(const std::string &path) {
    std::ifstream file(path, std::ios::binary);
    return Bytes((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
}

int main(int, char **argv) {
    const std::string firmware = std::string(argv[1]) + "/itlwm/firmware/iwlwifi-";
    static const char *const files[] = {"Qu-b0-hr-b0", "Qu-b0-jf-b0", "Qu-c0-hr-b0", "Qu-c0-jf-b0", "QuZ-a0-hr-b0", "QuZ-a0-jf-b0",
                                        "cc-a0", "so-a0-gf-a0", "so-a0-gf4-a0", "so-a0-hr-b0", "so-a0-jf-b0", "ty-a0-gf-a0"};
    for (const char *name : files) {
        const Bytes image = load(firmware + name + "-68.ucode");
        assert(image.size() > 500000);
        check(image, IWX_DEVICE_FAMILY_22000, name, 0);
        assert(ported::driver.com.sc_fw.fw_status == IWX_FW_STATUS_DONE);
    }
    // The AX200's and AX201's newer ones (-itlwmfw77), which have records the driver doesn't know
    for (const char *name : {"cc-a0-77", "QuZ-a0-hr-b0-77"}) {
        check(load(firmware + name + ".ucode"), IWX_DEVICE_FAMILY_22000, name, 0);
        assert(ported::driver.com.sc_fw.fw_status == IWX_FW_STATUS_DONE && ported::driver.com.n_cmd_versions == 192);
    }
    // Every section of the PNVM files, for the card that it is for
    size_t sections = 0;
    static const char *const pnvms[] = {"so-a0-gf-a0", "so-a0-gf4-a0", "ty-a0-gf-a0"};
    for (const char *name : pnvms) {
        const Bytes file = load(firmware + name + ".pnvm");
        uint32_t sku[3] = {};
        size_t at = 0;
        std::vector<std::array<uint32_t, 5>> cards;
        while (at + 8 <= file.size()) {
            uint32_t tlv[5] = {};
            memcpy(tlv, &file[at], std::min(sizeof(tlv), file.size() - at));
            if (tlv[0] == 64) memcpy(sku, tlv + 2, sizeof(sku));
            if (tlv[0] == 58) cards.push_back({sku[0], sku[1], sku[2], tlv[2] & 0xffff, tlv[2] >> 16});
            at += 8 + roundup(size_t(tlv[1]), 4);
        }
        assert(!cards.empty());
        for (const auto &card : cards) {
            const size_t loaded = gLoaded;
            checkPnvm(file, card.data(), card[3], card[4], true, name, sections++);
            assert(gLoaded == loaded + 1);
            checkPnvm(file, card.data(), card[3], card[4] ^ 1, true, name, sections);
        }
    }
    gPassed = gLoaded = 0;
    const uint64_t images = 300000;
    for (uint64_t seed = 1; seed <= images; seed++) {
        Random r(seed);
        check(makeImage(r), r.chance(80) ? IWX_DEVICE_FAMILY_22000 + int(r.below(2)) : IWX_DEVICE_FAMILY_22000 - 1, "firmware", seed);
        const uint32_t sku[] = {1, 2, 3};
        gNoMemory = r.chance(3);
        const Bytes file = makePnvm(r);
        checkPnvm(file, sku, 0x37, 0x10a, r.chance(97), "pnvm", seed);
    }
    assert(gPassed > images / 10 && gLoaded > images / 10);
    for (size_t n = 0; n < 88; n++) { // shorter than its header: the C read after its end
        Bytes image = {0, 0, 0, 0, 0x49, 0x57, 0x4c, 0x0a};
        image.resize(n);
        ported::run(image, IWX_DEVICE_FAMILY_22000);
        assert(ported::driver.com.sc_fw.fw_status == IWX_FW_STATUS_NONE);
    }
    printf("iwx_fw: 14 firmware files, %zu PNVM sections, %llu images (%zu accepted) and PNVM files (%zu loaded), the same as the C "
           "(not compared: %zu images with a negative number, %zu files with a short SKU)\n",
           sections, (unsigned long long)images, gPassed, gLoaded, gSkipped, gShortSku);
}
#endif
