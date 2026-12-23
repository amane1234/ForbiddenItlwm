// iwm_rx_pkt(), iwm_rx_mpdu_mq(), iwm_rx_mpdu(), iwm_detect_duplicate() and those of hal_iwx (ForbiddenCoreRust rx_desc.rs).
// The hal_iwx functions have the iwm names here.
#if defined(SIDE)
namespace SIDE {
#define CLASS "rx_desc_class.hpp"
#include EXTRACTED
#undef CLASS

static ItlIwm driver;
static iwm_node bss;
static NetStat stats;
#if defined(IWX)
static const size_t kDescriptor = IWM_RX_DESC_SIZE_V1, kDescriptorNew = sizeof(iwm_rx_mpdu_desc);
#else
static const size_t kDescriptor = sizeof(iwm_rx_mpdu_desc), kDescriptorNew = kDescriptor;
#endif

static void reset() {
    memset(&driver, 0, sizeof(driver));
    memset(&bss, 0, sizeof(bss));
    memcpy(bss.in_ni.ni_macaddr, kPeers[0], 6);
    awdlRxDup.clear();
    awdlCoexPromiscEarlyShort = awdlAmsduRxSubframes = 0;
    stats.inputErrors = 0;
    iwm_softc *sc = &driver.com;
    sc->sc_ic.ic_if.netStat = &stats;
    sc->sc_ic.ic_bss = &bss.in_ni;
    sc->txq[0].ring_count = 256;
    for (int i = 0; i < 256; i += 3) sc->txq[0].data[i].flags = ~0;
}
static void setup(bool newCard, bool monitor, uint32_t phyCount) {
    iwm_softc *sc = &driver.com;
#if defined(IWX)
    sc->sc_device_family = newCard ? IWM_DEVICE_FAMILY_AX210 : IWM_DEVICE_FAMILY_22000;
#else
    sc->sc_mqrx_supported = newCard;
    sc->sc_last_phy_info.cfg_phy_cnt = phyCount;
#endif
    sc->sc_ic.ic_opmode = monitor ? IEEE80211_M_MONITOR : IEEE80211_M_STA;
}
static void noteCounters() {
    note({'e', stats.inputErrors, driver.com.sc_ic.ic_stats.is_rx_tooshort, awdlCoexPromiscEarlyShort, awdlAmsduRxSubframes});
    noteBytes(bss.dup_data.last_seq, sizeof(bss.dup_data.last_seq));
    noteBytes(bss.dup_data.last_sub_frame, sizeof(bss.dup_data.last_sub_frame));
}
// One frame with its descriptor, in memory of exactly its size
static void frame(const Bytes &payload, bool newCard) {
    uint8_t *copy = (uint8_t *)malloc(payload.size() ? payload.size() : 1);
    if (!payload.empty()) memcpy(copy, payload.data(), payload.size());
    mbuf_t m = newBuffer(nullptr);
#if defined(IWX)
    driver.iwm_rx_mpdu_mq(&driver.com, m, copy, payload.size(), nullptr);
#else
    if (newCard) driver.iwm_rx_mpdu_mq(&driver.com, m, copy, payload.size(), nullptr);
    else driver.iwm_rx_mpdu(&driver.com, m, copy, payload.size(), nullptr);
#endif
    free(copy);
    noteCounters();
}
static void buffer(const Bytes &bytes) {
    iwm_rx_data data = {newBuffer(nullptr), &bytes};
    data.m->cluster = std::make_shared<Bytes>(4096, 0xa5);
    data.m->data = data.m->cluster->data();
    data.m->length = data.m->packetLength = 4096;
    driver.data = &data;
    mbuf_t first = data.m;
    gSpare = newBuffer(nullptr);
    mbuf_t spare = gSpare;
    driver.iwm_rx_pkt(&driver.com, &data, nullptr);
    if (data.m == first) mbuf_freem(first);
    mbuf_freem(spare);
    assert(gBuffers == 0); // nothing leaked, nothing freed twice
    noteCounters();
}
}
#else
#include "world.hpp"
#include <AWDLRxDup.hpp>
#include <memory>
typedef std::vector<uint8_t> Bytes;
typedef uint16_t __le16;
typedef uint32_t __le32;
typedef uint64_t __le64;
typedef uint16_t __be16;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t bus_addr_t;
#define BIT(n) (1u << (n))
#define IEEE80211_NWID_LEN 32
#define IEEE80211_ADDR_EQ(a, b) (memcmp(a, b, 6) == 0)
#define IEEE80211_ADDR_COPY(a, b) memcpy(a, b, 6)
#define IEEE80211_IS_MULTICAST(a) (*(a) & 1)
#define DPRINTFN(n, x)
#define KASSERT(x, text) assert(x)
#ifndef offsetofend
#define offsetofend(type, field) (offsetof(type, field) + sizeof(((type *)0)->field))
#endif
enum { EDCA_AC_BE, EDCA_AC_BK, EDCA_AC_VI, EDCA_AC_VO };
struct mbuf_list;
static const uint8_t kPeers[6][6] = {{2, 0, 0, 0, 0, 1}, {2, 0, 0, 0, 0, 2}, {2, 0, 0, 0, 0, 3}, {2, 0, 0, 0, 0, 4}, {2, 0, 0, 0, 0, 5},
                                     {2, 0, 0, 0, 0, 6}};

// Received buffers share their memory when they are copied, as clusters do
struct Buffer { std::shared_ptr<Bytes> cluster; uint8_t *data; size_t length, packetLength; };
static int gBuffers;
static Buffer *gSpare;
static bool gListener, gNoBuffer, gNoCopy, gRust;
static Buffer *newBuffer(const Buffer *from) { gBuffers++; return from ? new Buffer(*from) : new Buffer(); }
static void bufferFree(Buffer *b) { gBuffers--; delete b; }
static void bufferSetData(Buffer *b, void *data, size_t n) { b->data = (uint8_t *)data; b->length = n; }
static void bufferAdj(Buffer *b, int n) { assert(n >= 0 && size_t(n) <= b->length); b->data += n; b->length -= n; b->packetLength -= n; }
static void bufferCopy(Buffer *from, Buffer **to) { *to = gNoCopy ? nullptr : newBuffer(from); }
typedef Buffer *Packet;
#define mbuf_t Packet
#define mbuf_freem bufferFree
#define mbuf_len(m) ((m)->length)
#define mbuf_data(m) ((void *)(m)->data)
#define mbuf_setdata bufferSetData
#define mbuf_setlen(m, n) ((m)->length = (n))
#define mbuf_pkthdr_setlen(m, n) ((m)->packetLength = (n))
#define mbuf_adj bufferAdj
#define mbuf_copym(from, offset, length, wait, to) bufferCopy(from, to)
#define mbuf_type(m) 1
#define MBUF_TYPE_FREE 0
#undef mtod
#define mtod(m, t) ((t)(m)->data)
#define bus_dmamap_rx_data(map, size) (map)->data()
static bool bus_dmamap_read_used(const Bytes *map, Buffer *m, size_t used, size_t size) {
    note({'u', used});
    memcpy(m->data, map->data(), used);
    memset(m->data + used, 0, size - used);
    return true;
}
static bool bus_dmamap_read(const Bytes *map, Buffer *m, size_t size) { memcpy(m->data, map->data(), size); return true; }
// Whether the frame has the fields that the duplicate check reads
static bool wholeHeader(const uint8_t *f, size_t n) {
    const bool qos = (f[0] & 0x8c) == 0x88, addr4 = (f[1] & 3) == 3;
    return n >= 24 && (!qos || n >= (addr4 ? 32u : 26u));
}

#define SIDE original
#include "rx_desc.cpp"
#undef SIDE
#define ITL_RUST 1
#define SIDE ported
#include "rx_desc.cpp"
#undef SIDE

static size_t gSeen, gMulti;
// A frame and its descriptor. `clean`: nothing is wrong with it.
static Bytes makePayload(Random &r, bool newCard, bool clean) {
#if defined(IWX)
    const size_t descriptor = newCard ? ported::kDescriptorNew : ported::kDescriptor;
    const bool old = false;
#else
    const size_t descriptor = newCard ? ported::kDescriptor : 4;
    const bool old = !newCard;
#endif
    Bytes frame(clean || r.chance(85) ? 24 + r.below(80) : r.below(40));
    for (uint8_t &b : frame) b = uint8_t(r.next());
    if (frame.size() >= 24) {
        static const uint8_t controls[] = {0x88, 0x88, 0x88, 0x88, 0x08, 0xc8, 0x80, 0xc4, 0xd4, 0xb4, 0x40};
        frame[0] = controls[r.below(sizeof(controls))];
        frame[1] = uint8_t((r.chance(80) ? r.below(3) : 3) | (r.chance(40) ? 8 : 0) | (r.chance(30) ? 0x40 : 0) | (r.chance(5) ? 0x80 : 0));
        memset(&frame[4], r.chance(5) ? 0xff : 2, 6);
        memcpy(&frame[10], kPeers[r.below(6)], 6);
        if (r.chance(20)) { static const uint8_t awdl[] = {0, 0x25, 0, 0xff, 0x94, 0x73}; memcpy(&frame[16], awdl, 6); }
        frame[22] = uint8_t(r.below(3) << 4); frame[23] = 0;
        if (frame.size() >= 26) frame[24] = uint8_t(r.below(10) | (r.chance(50) ? 0x80 : 0));
    }
    Bytes b(descriptor);
    for (uint8_t &x : b) x = uint8_t(r.next());
    size_t length = frame.size();
    if (!clean && r.chance(5)) length += r.below(5);
    if (!clean && r.chance(1)) length = r.next() & 0xffff;
    b[0] = uint8_t(length); b[1] = uint8_t(length >> 8);
    const uint8_t received = clean || r.chance(95) ? 3 : uint8_t(r.next());
    if (!old) {
        b[3] = uint8_t(r.next()) & uint8_t(r.chance(70) ? 0x9f : 0xff);
        b[4] = uint8_t(r.chance(50) ? 0 : r.below(4)) | uint8_t(r.next() & 0x80);
        b[12] = received; b[13] = uint8_t(r.chance(50) ? 2 : r.next());
    }
    b.insert(b.end(), frame.begin(), frame.end());
    if (old) { b.push_back(received); for (int i = 0; i < 3; i++) b.push_back(uint8_t(r.next())); }
    if (!clean && r.chance(5)) b.resize(b.size() + r.below(6));
    if (!clean && r.chance(3)) b.resize(r.below(uint32_t(b.size()) + 1));
    return b;
}

// Up to 4096 bytes of packets
static Bytes makeBuffer(Random &r, bool newCard, bool clean) {
    Bytes b(4096);
    if (r.chance(50)) for (uint8_t &x : b) x = uint8_t(r.next());
    size_t at = 0;
    for (int n = int(r.below(r.chance(90) ? 6 : 40)); n >= 0; n--) {
        const bool mpdu = r.chance(60);
        Bytes v = mpdu ? makePayload(r, newCard, clean) : Bytes(r.below(r.chance(90) ? 100 : 4200));
        if (at + 8 + v.size() > b.size()) {
            if (clean || r.chance(50) || at + 8 > b.size()) break;
            v.resize(b.size() - at - 8);
        }
        uint32_t word = uint32_t(v.size() + 4) | r.next() << 16;
        if (!clean && r.chance(3)) word = (word & ~0x3fffu) | r.below(r.chance(50) ? 8 : 0x4000);
        if (!clean && r.chance(1)) word = 0x55550000;
        const uint8_t queue = mpdu || r.chance(50) ? 0x80 : 0;
        const bool empty = !clean && r.chance(2); // no command: the walk ends
        const uint8_t header[] = {uint8_t(word), uint8_t(word >> 8), uint8_t(word >> 16), uint8_t(word >> 24),
                                  uint8_t(empty ? 0 : mpdu ? 0xc1 : 0x20 + r.below(8)),
                                  uint8_t(mpdu || empty ? 0 : r.below(3)), uint8_t(empty ? 0 : r.next()), queue};
        memcpy(&b[at], header, 8);
        if (!v.empty()) memcpy(&b[at + 8], v.data(), v.size());
        at += roundup(8 + v.size(), 0x40);
        if (at + 8 > b.size()) return b;
    }
    if (r.chance(60)) memset(&b[at], 0, 8);
    else if (clean || r.chance(70)) { const uint32_t invalid = 0x55550000; memcpy(&b[at], &invalid, 4); }
    return b;
}

int main() {
    uint64_t frames = 0, buffers = 0;
    for (uint64_t seed = 1; seed <= 12000; seed++) {
        Random r(seed);
        original::reset(); ported::reset();
        for (int step = 0; step < 40; step++) {
            const bool newCard = r.chance(50), monitor = r.chance(20), whole = r.chance(30);
            const bool clean = whole && r.chance(50);
            const uint32_t phyCount = r.chance(97) ? r.below(21) : 21;
            gListener = r.chance(30); gNoBuffer = r.chance(3);
            gNoCopy = clean && r.chance(10); // for the others the two versions don't copy equally often
            const Bytes bytes = whole ? makeBuffer(r, newCard, clean) : makePayload(r, newCard, false);
            Trace before;
            trace.clear(); gRust = false;
            original::setup(newCard, monitor, phyCount);
            if (whole) original::buffer(bytes); else original::frame(bytes, newCard);
            before.swap(trace); gRust = true;
            ported::setup(newCard, monitor, phyCount);
            if (whole) ported::buffer(bytes); else ported::frame(bytes, newCard);
            compare(before, trace, whole ? "buffer" : "frame", seed * 1000 + step);
            (whole ? buffers : frames)++;
            const size_t got = size_t(std::count(trace.begin(), trace.end(), uint64_t('2')));
            gSeen += got != 0; gMulti += got > 1;
        }
    }
    assert(gSeen > 100000 && gMulti > 10000);
    printf("rx_desc (%s): %llu frames and %llu receive buffers, the same as the C\n",
#if defined(IWX)
           "iwx",
#else
           "iwm",
#endif
           (unsigned long long)frames, (unsigned long long)buffers);
}
#endif
