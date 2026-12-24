// The frames that net80211 reads itself: protected frames, data to Ethernet, A-MSDUs, management and control frames, the
// elements of an access point, EAPOL-Key headers (ForbiddenCoreRust rx_crypto.rs, msdu.rs, mgmt.rs, caps.rs, eapol.rs).
// As the driver, without the access point mode (IEEE80211_STA_ONLY).
#if defined(SIDE)
namespace SIDE {
#define CLASS "net80211_class.hpp"
#include EXTRACTED
#undef CLASS

static mbuf_t frame(const Input &in) { return newChain(in.bytes.data(), in.bytes.size(), in.contiguous, 1); }

static void run(const Input &in) {
    static CTimeout timers[16 * 3 + 1];
    std::unique_ptr<ieee80211com> com(new ieee80211com());
    std::unique_ptr<ieee80211_node> node(new ieee80211_node());
    ieee80211com *ic = com.get();
    ieee80211_node *ni = node.get();
    Random r(in.setup);
    ieee80211_rxinfo rxi = {};
    ieee80211_bip_ctx ctx;
    ieee80211_key key = {};
    static ieee80211_node other;
    mbuf_list ml = MBUF_LIST_INITIALIZER();

    ic->ic_if.if_xname = "itlwm";
    ic->ic_if.if_flags = r.chance(20) ? IFF_DEBUG : 0;
    ic->ic_opmode = r.chance(80) ? IEEE80211_M_STA : IEEE80211_M_MONITOR;
    ic->ic_state = r.chance(75) ? IEEE80211_S_RUN : int(r.below(5));
    ic->ic_flags = (r.chance(50) ? IEEE80211_F_RSNON : 0) | (r.chance(15) ? IEEE80211_F_BGSCAN : 0) |
        (r.chance(50) ? IEEE80211_F_DISABLE_BG_AUTO_CONNECT : 0) | (r.chance(10) ? IEEE80211_F_PBAR : 0) |
        (r.chance(80) ? IEEE80211_F_QOS : 0);
    ic->ic_xflags = r.chance(30) ? IEEE80211_F_TX_MGMT_ONLY : 0;
    ic->ic_userflags = r.chance(20) ? IEEE80211_F_STAYAUTH : 0;
    ic->ic_caps = (r.chance(50) ? IEEE80211_C_AMSDU_IN_AMPDU : 0) | (r.chance(50) ? IEEE80211_C_SUPPORTS_VHT_EXT_NSS_BW : 0);
    ic->ic_vhtcaps = r.next() | (r.chance(40) ? ~0u : 0);
    ic->ic_htcaps = r.next() | (r.chance(40) ? 0xffff : 0);
    ic->ic_vht_rx_mcs_map = r.next(); ic->ic_vht_tx_mcs_map = r.next();
    ic->ic_roam.enabled = r.chance(50);
    ic->ic_rx_ba_max = r.chance(50) ? 256 : r.chance(50) ? 64 : 0;   // a driver that reorders longer windows itself
    ic->ic_tid_noack = r.chance(10) ? r.next() & 0xffff : 0;
    ic->ic_edca_updtcount = r.below(16);
    ic->ic_csa_pending = r.below(2);
    ic->ic_updateedca = [](ieee80211com *) { note({'u'}); };
    ic->ic_chanswitch = [](ieee80211com *c, ieee80211_channel *to, uint8_t count, uint8_t mode) {
        note({'c', to ? uint64_t(to - c->ic_channels) : ~0ull, count, mode}); };
    ic->ic_event_handler = [](ieee80211com *, int event, void *) { note({'e', uint64_t(event)}); };
    ic->ic_send_mgmt = [](ieee80211com *, ieee80211_node *, int type, int a, int b) {
        note({'>', uint64_t(type), uint64_t(a), uint64_t(b)}); return 0; };
    gDriverAnswer = r.chance(70) ? 0 : r.chance(50) ? EBUSY : EIO;
    ic->ic_ampdu_rx_start = [](ieee80211com *, ieee80211_node *, uint8_t tid) { note({'R', tid}); return gDriverAnswer; };
    ic->ic_ampdu_tx_start = [](ieee80211com *, ieee80211_node *, uint8_t tid) { note({'T', tid}); return gDriverAnswer; };
    ic->ic_ampdu_rx_stop = [](ieee80211com *, ieee80211_node *, uint8_t tid) { note({'Q', tid}); };
    ic->ic_ampdu_tx_stop = [](ieee80211com *, ieee80211_node *, uint8_t tid) { note({'q', tid}); };
    memcpy(ic->ic_myaddr, ME, 6);
    memcpy(ni->ni_macaddr, PEER, 6);
    memcpy(ni->ni_bssid, PEER, 6);
    for (int i = 0; i < 256; i++) {
        ieee80211_channel *c = &ic->ic_channels[i];
        c->ic_flags = i <= 14 ? IEEE80211_CHAN_2GHZ : IEEE80211_CHAN_5GHZ;
        c->ic_freq = r.chance(4) ? 0 : i <= 14 ? 2407 + 5 * i : 5000 + 5 * i;
        c->ic_center_freq1 = r.chance(85) ? c->ic_freq + (r.below(4) * 20 - 30) : r.below(2) * 5500;
        if (r.chance(90)) ic->ic_chan_active[i / 8] |= 1 << (i % 8);
    }
    ic->ic_bss = r.chance(80) ? ni : &other;
    ic->ic_bss->ni_chan = &ic->ic_channels[r.chance(50) ? 1 + r.below(13) : 36 + 4 * r.below(30)];
    ic->ic_bss->ni_chw = r.chance(45) ? IEEE80211_CHAN_WIDTH_20 : r.chance(80) ? IEEE80211_CHAN_WIDTH_80 : IEEE80211_CHAN_WIDTH_40;
    ni->ni_ic = ic;
    ni->ni_flags = (r.chance(90) ? IEEE80211_NODE_HT : 0) | (r.chance(50) ? IEEE80211_NODE_MFP : 0) |
        (r.chance(50) ? IEEE80211_NODE_SA_QUERY : 0) | (r.chance(50) ? IEEE80211_NODE_HECAP | IEEE80211_NODE_HEOP : 0) |
        (r.chance(50) ? IEEE80211_NODE_HE : 0);
    ni->ni_state = r.chance(50) ? IEEE80211_STA_ASSOC : IEEE80211_STA_CACHE;
    ni->ni_port_valid = r.below(2);
    ni->ni_rsncaps = r.chance(30) ? IEEE80211_RSNCAP_PBAC : 0;
    ni->ni_rsnprotos = r.chance(60) ? IEEE80211_PROTO_RSN : r.chance(60) ? IEEE80211_PROTO_WPA :
        IEEE80211_PROTO_RSN | IEEE80211_PROTO_WPA;
    ni->ni_rsnakms = r.chance(60) ? IEEE80211_AKM_PSK : r.chance(50) ? IEEE80211_AKM_SHA256_PSK : IEEE80211_AKM_SAE;
    ni->ni_rsncipher = r.chance(70) ? IEEE80211_CIPHER_CCMP : IEEE80211_CIPHER_TKIP;
    ni->ni_rsngroupcipher = r.chance(50) ? IEEE80211_CIPHER_CCMP : IEEE80211_CIPHER_TKIP;
    ni->ni_sa_query_trid = r.chance(50) ? in.number : 0;
    ni->ni_sa_query_to = &timers[48];
    gWpa3 = r.chance(25);
    ni->ni_sae.sae_state = r.chance(60) ? SAE_STATE_ACCEPTED : SAE_STATE_COMMITTED;
    ni->ni_sae.sae_h2e = r.below(2);
    memset(ni->ni_sae.sae_token, 0x77, sizeof(ni->ni_sae.sae_token));
    memset(elements(ni), 0x55, ELEMENTS);
    for (int i = 0; i < 49; i++) timers[i] = {i, false};
    for (int i = 0; i < 16; i++) {
        ieee80211_rx_ba *rx = &ni->ni_rx_ba[i];
        ieee80211_tx_ba *tx = &ni->ni_tx_ba[i];
        rx->ba_to = &timers[i]; rx->ba_gap_to = &timers[16 + i]; tx->ba_to = &timers[32 + i];
        rx->ba_state = r.below(3); tx->ba_state = r.below(3);
        rx->ba_timeout_val = tx->ba_timeout_val = r.below(2) * 5000;
        rx->ba_winstart = r.below(4096); rx->ba_winsize = 64; rx->ba_winend = (rx->ba_winstart + 63) & 0xfff;
        tx->ba_winstart = r.below(4096);
        tx->ba_token = r.chance(70) ? in.token : r.next();
        ni->ni_addba_req_intval[i] = 1 + r.below(30);
    }
    for (uint64_t &v : key.k_rsc) v = r.chance(50) ? in.number : r.chance(50) ? 0 : uint64_t(r.next()) << 16;
    key.k_mgmt_rsc = r.chance(50) ? in.number : 0;
    key.k_priv = &ctx;
    key.k_cipher = r.chance(48) ? IEEE80211_CIPHER_CCMP : r.chance(95) ? IEEE80211_CIPHER_TKIP : IEEE80211_CIPHER_WEP40;
    gKey = r.chance(97) ? &key : nullptr;
    rxi.rxi_flags = r.chance(40) ? IEEE80211_RXI_HWDEC_SAME_PN : 0;
    memcpy(gMic, in.mic, 8);

    // exactly as many bytes as there are, for ASan
    std::unique_ptr<uint8_t[]> copy(new uint8_t[in.bytes.size() ? in.bytes.size() : 1]);
    std::copy(in.bytes.begin(), in.bytes.end(), copy.get());
    const uint8_t *bytes = copy.get();
    const size_t size = in.bytes.size();
    note({'I', in.kind});
    gNoteFrees = in.kind != AMSDU; // the C splits a subframe off before it looks at its addresses, so it frees one more
    switch (in.kind) {
        case HWDECRYPT: {
            mbuf_t m = ieee80211_input_hwdecrypt(ic, ni, frame(in), &rxi);
            if (m) { noteFrame('d', m); releaseFrame(m); }
            break;
        }
        case GET_PN: {
            mbuf_t m = frame(in);
            uint64_t pn = 0, *counter = nullptr;
            int error = in.setup & 1 ? ieee80211_ccmp_get_pn(&pn, &counter, m, &key) : ieee80211_tkip_get_tsc(&pn, &counter, m, &key);
            note({uint64_t(error), pn, counter ? uint64_t(counter - key.k_rsc) : 99});
            releaseFrame(m);
            break;
        }
        case BIP: {
            mbuf_t m = ieee80211_bip_decap(ic, frame(in), &key);
            if (m) { noteFrame('d', m); releaseFrame(m); }
            break;
        }
        case DECAP: ieee80211_decap(ic, frame(in), ni, in.header, &ml); break;
        case AMSDU: ieee80211_amsdu_decap(ic, frame(in), ni, in.header, &ml); break;
        case EDCA: note({uint64_t(ieee80211_parse_edca_params(ic, bytes))}); break;
        case WMM: note({uint64_t(ieee80211_parse_wmm_params(ic, bytes))}); break;
        case CSA: ieee80211_recv_csa(ic, in.header ? bytes + in.header - 1 : nullptr, bytes, bytes + size); break;
        case HT_CAPS: ieee80211_setup_htcaps(ni, bytes, size); break;
        case HT_OPERATION: note({uint64_t(ieee80211_setup_htop(ni, bytes, size, in.setup & 1))}); break;
        case VHT_CAPS: ieee80211_setup_vhtcaps(ic, ni, bytes); break;
        case VHT_OPERATION: ieee80211_setup_vhtopmode(ni, bytes); break;
        case HE_CAPS: note({uint64_t(ieee80211_setup_hecaps(ni, bytes, size))}); break;
        case HE_OPERATION: note({uint64_t(ieee80211_setup_heop(ni, bytes, size))}); break;
        case RATES: ieee80211_setup_rates(ic, ni, bytes, in.header ? bytes + in.header : nullptr, 7); break;
        case EAPOL: ieee80211_eapol_key_input(ic, frame(in), ni); break;
        case SAE_TOKEN: sae_token(ic, ni, bytes, size); break;
        default: {
            mbuf_t m = frame(in);
            switch (in.kind) {
                case AUTH: ieee80211_recv_auth(ic, m, ni, &rxi); break;
                case DEAUTH: ieee80211_recv_deauth(ic, m, ni); break;
                case DISASSOC: ieee80211_recv_disassoc(ic, m, ni); break;
                case ACTION: ieee80211_recv_action(ic, m, ni); break;
                case BAR: ieee80211_recv_bar(ic, m, ni); break;
            }
            releaseFrame(m);
        }
    }
    noteBytes(&ic->ic_stats, sizeof(ic->ic_stats));
    noteBytes(ic->ic_edca_ac, sizeof(ic->ic_edca_ac));
    noteBytes(elements(ni), ELEMENTS);
    note({ic->ic_edca_updtcount, uint64_t(ic->ic_csa_pending), ic->ic_deauth_reason, ic->ic_assoc_status, ni->ni_flags,
          ni->ni_sa_query_trid, ic->ic_if.if_ibytes, ic->ic_if.if_imcasts, key.k_mgmt_rsc, ni->ni_sae.sae_token_len});
    noteBytes(ni->ni_sae.sae_token, sizeof(ni->ni_sae.sae_token));
    for (uint64_t v : key.k_rsc) note({v});
    for (int i = 0; i < 16; i++) {
        ieee80211_rx_ba *rx = &ni->ni_rx_ba[i];
        ieee80211_tx_ba *tx = &ni->ni_tx_ba[i];
        note({uint64_t(rx->ba_state), uint64_t(rx->ba_timeout_val), rx->ba_params, rx->ba_winstart, rx->ba_winend, rx->ba_winsize,
              rx->ba_token, uint64_t(rx->ba_buf != nullptr), uint64_t(tx->ba_state), tx->ba_amsdu, ni->ni_qos_txseqs[i],
              uint64_t(ni->ni_addba_req_intval[i])});
        // The response offers up to 256 frames only to a HE access point, by a driver that can; our own window stays 64.
        const unsigned offered = rx->ba_params >> 6, longest = ic->ic_rx_ba_max > 64 && (ni->ni_flags & IEEE80211_NODE_HE) ? 256 : 64;
        assert(rx->ba_winsize <= 64 && offered <= longest && (!rx->ba_params || offered));
        free(rx->ba_buf);
    }
    assert(gFrames == 0);
}
}
#else
#include "world.hpp"
#include <memory>
enum : uint8_t { HWDECRYPT, GET_PN, BIP, DECAP, AMSDU, EDCA, WMM, CSA, HT_CAPS, HT_OPERATION, VHT_CAPS, VHT_OPERATION, HE_CAPS,
                 HE_OPERATION, RATES, EAPOL, SAE_TOKEN, AUTH, DEAUTH, DISASSOC, ACTION, BAR, KINDS };
struct Input {
    uint8_t kind, token;
    std::vector<uint8_t> bytes;
    size_t contiguous, header;
    uint64_t setup, number;
    uint8_t mic[8];
};
static const uint8_t ME[6] = {2, 1, 1, 1, 1, 1}, PEER[6] = {2, 2, 2, 2, 2, 2};

#define EDCA_NUM_AC 4
#define MCLBYTES 2048
#undef IFF_DEBUG
#define IFF_DEBUG 4
#define M_NOWAIT 0
#define MBUF_DONTWAIT 0
#define ETHER_HDR_LEN 14
#define ETHER_ALIGN 2
#define AES_CMAC_DIGEST_LENGTH 16
#define isclr(a, i) (((a)[(i) / 8] & (1 << ((i) % 8))) == 0)
#define clrbit(a, i) ((a)[(i) / 8] &= ~(1 << ((i) % 8)))
#define hweight8(x) __builtin_popcount(uint8_t(x))
#define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
#undef MAX
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define cpu_to_le16(x) ((uint16_t)(x))
#undef _KASSERT
#define _KASSERT(x)
#define ALIGNED_POINTER(p, t) true
#define ETHER_IS_EQ(a, b) (!memcmp(a, b, 6))
#define IEEE80211_IS_MULTICAST(a) (*(a) & 1)
#define timeout_set(t, f, a) ((void)0)
#define timeout_add_sec(t, s) timeout_add_usec(t, (s) * 1000000ull)
struct ether_header { uint8_t ether_dhost[6], ether_shost[6]; uint16_t ether_type; } __packed;
#define LLC_SNAP_LSAP 0xaa
#define LLC_UI 3
#define LLC_SNAPFRAMELEN 8
#define llc_control llc_un.control
#define llc_snap llc_un.snap
struct llc {
    uint8_t llc_dsap, llc_ssap;
    union { uint8_t control; struct { uint8_t control, org_code[3]; uint16_t ether_type; } __packed snap; } llc_un;
} __packed;
static uint16_t le16dec(const void *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t le32dec(const void *p) { uint32_t v; memcpy(&v, p, 4); return v; }
#define malloc(size, ...) (malloc)(size) // the kernel's has two more arguments
static mbuf_t m_dup_pkt(mbuf_t, int, int) { return nullptr; }
#include <arpa/inet.h>
#include <EAPOLKeyLength.hpp>
namespace ItlFt { constexpr uint16_t kAuthAlgorithm = 2; }
#include <ItlPeerLimit.hpp>
#include <ItlRoam.hpp>
#define SIDE original
#include "net80211.cpp"
#undef SIDE
#define ITL_RUST 1
#define SIDE ported
#include "net80211.cpp"
#undef SIDE

typedef std::vector<uint8_t> Bytes;
static void add(Bytes &b, std::initializer_list<uint32_t> values) { for (uint32_t v : values) b.push_back(uint8_t(v)); }
static void add(Bytes &b, const void *p, size_t n) { b.insert(b.end(), (const uint8_t *)p, (const uint8_t *)p + n); }
static void fill(Random &r, Bytes &b, size_t n) { while (n--) b.push_back(r.next()); }

/// A MAC header; returns its length
static size_t header(Random &r, Bytes &b, uint8_t fc0, uint8_t fc1) {
    add(b, {fc0, fc1, 0, 0});
    add(b, r.chance(80) ? ME : PEER, 6);
    add(b, PEER, 6);
    fill(r, b, 8);
    const bool qos = (fc0 & 0x8c) == 0x88;
    if ((fc1 & 3) == 3) fill(r, b, 6);
    if (qos) fill(r, b, 2);
    if ((fc1 & 0x80) && (qos || !(fc0 & 0x0c))) fill(r, b, 4);
    return b.size();
}
static uint8_t dataSubtype(Random &r) { return r.chance(75) ? 0x88 : 0x08; }
static uint8_t flags(Random &r) { return r.below(4) | (r.chance(20) ? 0x80 : 0) | (r.chance(20) ? r.next() & 0x3c : 0); }

static void element(Bytes &b, uint8_t id, const Bytes &value) { add(b, {id, uint32_t(value.size())}); add(b, value.data(), value.size()); }

static Input make(uint64_t seed) {
    Random r(seed);
    Input in = {};
    Bytes &b = in.bytes;
    in.kind = seed % KINDS;
    in.setup = r.next();
    in.token = r.next();
    in.number = 1 + r.below(r.chance(50) ? 3 : 1 << 20);
    for (uint8_t &m : in.mic) m = r.next();
    bool cut = true, chain = false;
    switch (in.kind) {
        case HWDECRYPT: case GET_PN: {
            // no control frames: the callers don't pass them
            header(r, b, r.chance(85) ? dataSubtype(r) : 0xd0, flags(r) | (r.chance(90) ? 0x40 : 0));
            uint64_t pn = in.number + r.below(3) - 1;
            if (r.chance(10)) pn = uint64_t(r.next()) << 16;
            const uint32_t last = r.chance(95) ? 0x20 : r.next();
            if (r.chance(50)) add(b, {uint32_t(pn), uint32_t(pn >> 8), 0, last});
            else add(b, {uint32_t(pn >> 8), 0x20, uint32_t(pn), last});
            add(b, {uint32_t(pn >> 16), uint32_t(pn >> 24), uint32_t(pn >> 32), uint32_t(pn >> 40)});
            fill(r, b, r.below(40));
            break;
        }
        case BIP: {
            header(r, b, 0xd0, r.next() & 0x7c);
            fill(r, b, r.below(30));
            const uint64_t ipn = in.number + r.below(3) - 1;
            add(b, {76, 16, 4, 0});
            for (int i = 0; i < 6; i++) add(b, {uint32_t(ipn >> 8 * i)});
            add(b, in.mic, 8);
            if (r.chance(20)) in.mic[r.below(8)] ^= 1;
            cut = false; // ieee80211_decrypt() has checked the length
            break;
        }
        case DECAP:
            in.header = header(r, b, dataSubtype(r), flags(r));
            if (r.chance(75)) add(b, {0xaa, 0xaa, 3, 0, 0, r.chance(95) ? 0 : 1u, 8, 0});
            else fill(r, b, 8);
            fill(r, b, r.below(60));
            chain = true; cut = false;
            break;
        case AMSDU: {
            in.header = header(r, b, 0x88, flags(r));
            for (uint32_t n = 1 + r.below(5); n; n--) {
                const size_t start = b.size();
                if (r.chance(3)) add(b, {0xaa, 0xaa, 3, 0, 0, 0});
                else add(b, r.chance(96) ? ME : PEER, 6);
                add(b, r.chance(96) ? PEER : ME, 6);
                const bool snap = r.chance(80);
                uint32_t length = (snap ? 8 : r.chance(97) ? 8 : 0) + r.below(50);
                add(b, {length >> 8, length});
                if (snap) add(b, {0xaa, 0xaa, 3, 0, 0, 0, 8, 6});
                while (b.size() < start + 14 + length) b.push_back(r.next());
                if (r.chance(3)) b[start + 12 + r.below(2)] = r.next();
                if (n > 1 || r.chance(20)) while ((b.size() - start) % 4) b.push_back(0);
            }
            chain = true;
            cut = r.chance(10);
            if (cut && b.size() > in.header) { b.resize(in.header + r.below(uint32_t(b.size() - in.header))); cut = false; }
            break;
        }
        case EDCA: case WMM: {
            const size_t length = r.chance(85) ? (in.kind == WMM ? 24 : 18) + r.below(3) : r.below(24);
            Bytes value;
            fill(r, value, length);
            element(b, 12, value);
            cut = false; // the walk over the elements has checked it
            break;
        }
        case CSA: {
            const uint32_t position = r.below(4);
            for (uint32_t i = 0; i < 4; i++) {
                Bytes value;
                if (i == position && r.chance(85)) {
                    in.header = b.size() + 1;
                    add(value, {r.below(r.chance(90) ? 2 : 256), r.chance(45) ? r.below(16) : r.chance(90) ? 36 + 4 * r.below(36) : r.next(),
                                r.below(6)});
                    element(b, 37, value);
                } else {
                    fill(r, value, r.below(6));
                    static const uint8_t others[] = {60, 62, 194, 196};
                    const uint8_t id = r.chance(80) ? 1 : others[r.below(4)];
                    if (id == 196 && r.chance(80)) {
                        Bytes inner;
                        fill(r, inner, r.below(6));
                        if (inner.size() > 1 && r.chance(80)) { inner[0] = r.below(4); inner[1] = 42 + 16 * r.below(9); }
                        value.clear();
                        if (r.chance(20)) element(value, 7, inner);
                        element(value, r.chance(85) ? 194 : 7, inner);
                        if (r.chance(10)) value.pop_back();
                    } else if (id == 194 && value.size() > 1 && r.chance(80)) {
                        value[0] = r.below(4); value[1] = 42 + 16 * r.below(9);
                    } else if (id == 60 && r.chance(80)) {      // of the same channel, or alone
                        value.clear();
                        const uint32_t at = in.header ? b[in.header + 2] : r.chance(45) ? r.below(16) : 36 + 4 * r.below(36);
                        add(value, {r.below(2), r.chance(30) ? 81 + r.below(5) : r.chance(80) ? 112 + r.below(30) : r.next(),
                                    r.chance(85) ? at : r.next(), r.below(6)});
                    } else if (id == 62 && r.chance(80)) {
                        value.assign(1, uint8_t(r.below(4)));
                    }
                    element(b, id, value);
                }
            }
            if (r.chance(10)) add(b, {62, 200, 1});
            cut = false;
            break;
        }
        case HT_CAPS: fill(r, b, r.chance(90) ? 26 : r.below(40)); cut = false; break;
        case HT_OPERATION: fill(r, b, r.chance(90) ? 22 : r.below(40)); cut = false; break;
        case VHT_CAPS: case VHT_OPERATION: {
            Bytes value;
            fill(r, value, r.chance(85) ? (in.kind == VHT_CAPS ? 12 : 5) + r.below(3) : r.below(12));
            element(b, 191, value);
            cut = false;
            break;
        }
        case HE_CAPS:
            fill(r, b, 17);
            fill(r, b, 4 + (b[6] & 8 ? 4 : 0) + (b[6] & 16 ? 4 : 0) + r.below(28));
            cut = r.chance(20);
            break;
        case HE_OPERATION:
            fill(r, b, 6 + r.below(11));
            break;
        case RATES: {
            Bytes value, more;
            fill(r, value, 1 + r.below(15)); // the callers refuse more
            element(b, 1, value);
            if (r.chance(70)) { in.header = b.size(); fill(r, more, r.below(r.chance(80) ? 9 : 30)); element(b, 50, more); }
            cut = false;
            break;
        }
        case EAPOL: {
            add(b, r.chance(97) ? ME : (const uint8_t *)"\1\1\1\1\1\1", 6);
            add(b, PEER, 6);
            add(b, {0x88, 0x8e});
            uint32_t data = r.chance(50) ? r.below(80) : 0, body = 95 + data + (r.chance(20) ? r.below(9) : 0);
            if (r.chance(4)) body = r.below(300);
            const bool longest = r.chance(2); // around the limit of MCLBYTES
            if (longest) body = 2042 + r.below(5);
            const uint32_t info = (r.chance(60) ? 2 : r.below(8)) | (r.next() & (r.chance(80) ? 0x1ff8 & ~0x800 : 0xfff8));
            add(b, {1, r.chance(97) ? 3u : r.next(), body >> 8, body, r.chance(70) ? 2u : r.chance(90) ? 254u : 1u, info >> 8, info});
            fill(r, b, 90);
            add(b, {data >> 8, data});
            fill(r, b, r.chance(90) ? data + r.below(10) : r.below(100));
            if (longest || r.chance(2)) b.resize(b.size() + 2300);
            chain = true;
            cut = r.chance(8);
            if (cut) { b.resize(14 + r.below(uint32_t(b.size() - 14))); cut = false; }
            break;
        }
        case SAE_TOKEN: {
            add(b, {r.chance(95) ? 19u : 20u, 0});
            if (r.chance(60)) {
                const uint32_t n = r.below(r.chance(80) ? 40 : 256);
                add(b, {255, n, r.chance(95) ? 93u : 92u});
                fill(r, b, r.chance(90) ? n + r.below(3) : r.below(300));
            } else fill(r, b, r.below(r.chance(80) ? 50 : 300));
            break;
        }
        case BAR: {
            add(b, {0x84, 0, 0, 0});
            fill(r, b, 12);
            const bool multi = r.chance(50);
            const uint32_t n = r.below(16);
            add(b, {(r.next() & 0xfdu) | (multi ? 2 : 0), n << 4});
            fill(r, b, multi && r.chance(80) ? 4 * (n + 1) : 2 + r.below(40));
            break;
        }
        default:
            header(r, b, 0xd0, 0);
            if (in.kind == AUTH) add(b, {r.chance(45) ? 0u : r.chance(80) ? 3u : r.below(5), 0});
            if (in.kind == ACTION) {
                const uint32_t query = r.chance(25);
                add(b, {r.chance(97) ? (query ? 8u : 3u) : r.next(), r.below(query ? 3 : 4)});
                if (query) add(b, {uint32_t(in.number), uint32_t(in.number >> 8)});
                else if (r.chance(80)) add(b, {in.token});
                if (b[25] == 1 && !query && r.chance(70)) add(b, {0, 0}); // status 0
                if (r.chance(12)) {     // a channel switch: Spectrum Management's, or the public one
                    const uint32_t channel = r.chance(45) ? r.below(16) : 36 + 4 * r.below(36);
                    b.resize(24);
                    if (r.chance(50)) add(b, {0, 4, 37, 3, r.below(2), channel, r.below(6)});
                    else add(b, {4, 4, r.below(2), r.chance(30) ? r.next() : channel < 16 ? 81 : 115 + r.below(20), channel, r.below(6)});
                    if (r.chance(50)) add(b, {194, 3, r.below(3), 42 + 16 * r.below(9), 0});
                    break;
                }
            }
            fill(r, b, r.chance(80) ? 8 + r.below(6) : r.below(14));
    }
    if (cut && r.chance(15)) b.resize(in.kind == GET_PN || in.kind == HWDECRYPT ? 24 + r.below(uint32_t(b.size() - 24)) : r.below(uint32_t(b.size() + 1)));
    // C reads the QoS field and the IV of a contiguous header, which the Rust checks
    if ((in.kind == GET_PN || in.kind == HWDECRYPT) && b.size() < 36) b.resize(36 + 4);
    in.contiguous = chain && r.chance(50) ? in.header + r.below(uint32_t(b.size() - in.header + 1)) : b.size();
    if (in.kind == EAPOL && in.contiguous < 14) in.contiguous = b.size();
    if (in.kind == AMSDU && in.contiguous < in.header) in.contiguous = b.size();
    return in;
}

int main() {
    size_t events[KINDS] = {};
    const uint64_t count = 660000;
    for (uint64_t seed = 1; seed <= count; seed++) {
        const Input input = make(seed);
        trace.clear();
        original::run(input);
        const Trace before = trace;
        trace.clear();
        ported::run(input);
        compare(before, trace, ("net80211 kind " + std::to_string(input.kind)).c_str(), seed);
        events[input.kind]++;
    }
    printf("net80211: %llu frames and elements of %d kinds, the same as the C\n", (unsigned long long)count, KINDS);
}
#endif
