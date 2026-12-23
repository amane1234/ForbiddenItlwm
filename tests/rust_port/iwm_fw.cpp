// iwm_read_firmware() and iwm_fill_paging_mem() (ForbiddenCoreRust iwm_fw.rs), on the firmware files of this repository
// and on generated and damaged images.
#if defined(SIDE)
namespace SIDE {
#define CLASS "iwm_fw_class.hpp"
#include EXTRACTED
#undef CLASS

// false: it went on with a negative number that it should have refused, so there is nothing to compare
static bool run(const Bytes &image, bool paging) {
    ItlIwm driver;
    iwm_softc *sc = &driver.com;
    memset(sc, 0, sizeof(*sc));
    memset(sc->sc_default_calib, 7, sizeof(sc->sc_default_calib));
    memset(sc->cmd_versions, 9, sizeof(sc->cmd_versions));
    sc->sc_capa_max_probe_len = 100;
    sc->sc_fw_phy_config = 5;
    gImage = &image; gWrongIndex = false; gFseq.clear();
    const int err = driver.iwm_read_firmware(sc, IWM_UCODE_TYPE_REGULAR);
    if (gWrongIndex || (!err && (sc->sc_capa_max_probe_len < 0 || sc->sc_capa_n_scan_channels < 0))) {
        free(sc->sc_fw.fw_rawdata);
        return false;
    }
    note({'R', uint64_t(err), uint64_t(sc->sc_fw.fw_status), uint64_t(sc->sc_capaflags), uint64_t(sc->sc_capa_max_probe_len),
          uint64_t(sc->sc_capa_n_scan_channels), uint64_t(sc->sc_fw_phy_config), uint64_t(sc->n_cmd_versions),
          sc->sc_fw.fw_rawdata != nullptr, sc->sc_fw.fw_rawsize});
    noteText(sc->sc_fwver); noteText(gFseq.c_str());
    noteBytes(sc->sc_ucode_api, sizeof(sc->sc_ucode_api));
    noteBytes(sc->sc_enabled_capa, sizeof(sc->sc_enabled_capa));
    noteBytes(sc->cmd_versions, sizeof(sc->cmd_versions));
    noteBytes(sc->sc_default_calib, sizeof(sc->sc_default_calib));
    for (const iwm_fw_sects &sects : sc->sc_fw.fw_sects) {
        note({'I', sects.fw_totlen, uint64_t(sects.fw_count), sects.paging_mem_size});
        for (const iwm_fw_onesect &s : sects.fw_sect)
            note({s.fws_data ? uint64_t((uint8_t *)s.fws_data - (uint8_t *)sc->sc_fw.fw_rawdata) : 0, s.fws_len, s.fws_devoff});
    }
    if (paging && !err)
        for (const iwm_fw_sects &sects : sc->sc_fw.fw_sects) {
            if (!sects.paging_mem_size || !sects.fw_count) continue;
            const int pages = sects.paging_mem_size / IWM_FW_PAGING_SIZE;
            sc->num_of_paging_blk = (pages - 1) / 8 + 1;
            sc->num_of_pages_in_last_blk = pages - 8 * (sc->num_of_paging_blk - 1);
            std::vector<Bytes> blocks(sc->num_of_paging_blk + 1, Bytes(32768));
            for (size_t i = 0; i < blocks.size(); i++) {
                sc->fw_paging_db[i].fw_paging_block.vaddr = blocks[i].data();
                sc->fw_paging_db[i].fw_paging_size = i ? 32768 : 4096;
            }
            note({kPaging, uint64_t(driver.iwm_fill_paging_mem(sc, &sects))});
            for (const Bytes &b : blocks) {
                uint64_t hash = 0;
                for (uint8_t v : b) hash = hash * 1099511628211ull + v;
                note({hash});
            }
        }
    free(sc->sc_fw.fw_rawdata);
    return true;
}
}
#else
#include "world.hpp"
typedef std::vector<uint8_t> Bytes;
static const Bytes *gImage;
static const uint64_t kPaging = 0x676e69676150;
static bool gWrongIndex;
static std::string gFseq;
typedef uint64_t bus_addr_t;
#define IEEE80211_NWID_LEN 32
enum { EDCA_AC_BE, EDCA_AC_BK, EDCA_AC_VI, EDCA_AC_VO };
struct ieee80211_frame { uint8_t bytes[24]; };
struct OSData { };
static OSData gData;
#define OSSafeReleaseNULL(x) ((x) = NULL)
#define INFSLP 0
#define tsleep_nsec(a, b, c, d) abort()
#define wakeupOn(x) note({'w'})
#undef setbit
template <size_t N> static void setbit(uint8_t (&bits)[N], int n) {
    if (n < 0 || size_t(n) >= N * 8) gWrongIndex = true;
    else bits[n / 8] |= 1 << n % 8;
}
// iwm_read_firmware() logs the text of every FSEQ TLV, the Rust version that of the last: the test keeps the last.
#define XYLog(format, ...) logLine(format, ##__VA_ARGS__)
template <typename... T> static void logLine(const char *format, T... values) { (XYLog)(format, values...); }
static void logLine(const char *format, const char *text) {
    if (!strncmp(format, "TLV_FW_FSEQ", 11)) gFseq.assign(text, strnlen(text, 32));
    else (XYLog)(format, text);
}
static void logLine(const char *format, uint8_t *text) { logLine(format, (const char *)text); }

#define SIDE original
#include "iwm_fw.cpp"
#undef SIDE
#define ITL_RUST 1
#define SIDE ported
#include "iwm_fw.cpp"
#undef SIDE

static void put32(Bytes &b, uint32_t v) { for (int i = 0; i < 4; i++) b.push_back(uint8_t(v >> 8 * i)); }
static Bytes makeImage(Random &r) {
    static const uint32_t types[] = {6, 7, 18, 27, 28, 19, 19, 19, 20, 20, 21, 22, 23, 29, 30, 48, 31, 34, 32, 36, 37, 38, 39, 51, 52,
                                     53, 57, 59, 60, 0x1000, 0x1000003, 58, 61, 35};
    Bytes b;
    put32(b, 0); put32(b, 0x0a4c5749);
    for (int i = 0; i < 64; i++) b.push_back(uint8_t(r.next()));
    for (int i = 0; i < 4; i++) put32(b, r.next());
    const int count = int(r.below(25));
    for (int i = 0; i < count; i++) {
        const uint32_t type = r.chance(1) ? r.below(70) + (r.chance(30) ? 0x1000000 : 0) : types[r.below(nitems(types))];
        Bytes v;
        switch (type) {
            case 6: put32(v, r.chance(95) ? r.below(513) : r.next()); break;
            case 7: if (r.chance(5)) put32(v, 1); break;
            case 28: { const uint32_t n = r.below(4); v.push_back(uint8_t(n)); v.resize(1 + n * 64 + r.below(8), 3); break; }
            case 27: put32(v, r.chance(95) ? 1 + r.below(2) : r.next()); break;
            case 19: case 20: case 21: case 34:
                put32(v, r.chance(20) ? 0xaaaabbbb : r.next());
                for (uint32_t n = r.below(60); n; n--) v.push_back(uint8_t(r.next()));
                break;
            case 22: put32(v, r.chance(95) ? r.below(4) : r.next()); put32(v, r.next()); put32(v, r.next()); break;
            case 29: case 30: put32(v, r.chance(95) ? r.below(4) : r.next()); put32(v, r.next()); break;
            case 48: v.resize(r.below(r.chance(90) ? 257 : 300)); for (auto &x : v) x = uint8_t(r.next()); break;
            case 31: put32(v, r.chance(95) ? r.below(53) : r.next()); break;
            case 32: put32(v, r.chance(95) ? r.below(257) * 4096 : r.next()); break;
            case 36: for (int k = 0; k < 3; k++) put32(v, r.chance(50) ? r.below(50) : r.next()); break;
            case 60: v.resize(52); for (auto &x : v) x = uint8_t('a' + r.below(26)); if (r.chance(80)) v[r.below(32)] = 0; break;
            default: put32(v, r.next()); break;
        }
        if (r.below(100) == 0) v.resize(r.below(uint32_t(v.size()) + 5));
        put32(b, type); put32(b, uint32_t(v.size()));
        b.insert(b.end(), v.begin(), v.end());
        while (b.size() & 3) b.push_back(0);
    }
    if (r.chance(20)) b[r.chance(5) ? r.below(8) : 72 + r.below(uint32_t(b.size()) - 72)] ^= 1 << r.below(8);
    if (r.chance(10)) b.resize(88 + r.below(uint32_t(b.size()) - 87));
    return b;
}

// A probe request length, a number of scan channels or an index that is negative as an int: the C takes it
static bool negative(const Bytes &b) {
    uint32_t tlv[3];
    for (size_t at = 88; at + sizeof(tlv) <= b.size(); at += 8 + roundup(size_t(tlv[1]), 4)) {
        memcpy(tlv, &b[at], sizeof(tlv));
        if ((tlv[0] == 6 || tlv[0] == 31 || tlv[0] == 29 || tlv[0] == 30) && tlv[1] >= 4 && tlv[2] >> 31) return true;
    }
    return false;
}

static size_t gSkipped;
static void check(const Bytes &image, bool paging, const char *what, uint64_t seed) {
    trace.clear();
    const bool fair = original::run(image, paging) && !negative(image);
    const Trace before = trace;
    trace.clear();
    const bool rust = ported::run(image, paging);
    assert(rust); // never a bad index or a negative size
    if (fair) compare(before, trace, what, seed);
    else gSkipped++;
}

int main(int, char **argv) {
    static const char *const files[] = {"3160-17", "3168-29", "7260-17", "7265-17", "8000C-36", "8265-36", "9000-46", "9260-46"};
    for (const char *name : files) {
        std::ifstream file(std::string(argv[1]) + "/itlwm/firmware/iwm-" + name, std::ios::binary);
        const Bytes image((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
        assert(image.size() > 500000);
        check(image, true, name, 0);
        const size_t at = std::find(trace.begin(), trace.end(), kPaging) - trace.begin();
        const bool paged = atoi(name) >= 8000;
        assert(paged == (at < trace.size()) && (!paged || trace[at + 1] == 0)); // the pages are found and copied
    }
    const uint64_t images = 300000;
    for (uint64_t seed = 1; seed <= images; seed++) {
        Random r(seed);
        check(makeImage(r), false, "firmware", seed);
    }
    for (size_t n = 0; n < 88; n++) { // shorter than its header: the C read after its end
        Bytes image = {0, 0, 0, 0, 0x49, 0x57, 0x4c, 0x0a};
        image.resize(n);
        itl_iwm_fw fw = {};
        itl_iwm_fw_image images4[ITL_IWM_FW_IMAGES] = {};
        assert(itl_iwm_fw_parse({image.data(), n}, &fw, images4) == EINVAL && fw.stop == ITL_IWM_FW_STOP_HEADER);
    }
    printf("iwm_fw: 8 firmware files and %llu images, the same as the C (%zu where the C uses a bad index not compared)\n",
           (unsigned long long)images, gSkipped);
}
#endif
