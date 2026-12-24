#!/usr/bin/env python3
"""TCP segmentation and checksums for the card (ItlTxOffload.hpp) in the driver's own code: the packets put together are the
data macOS handed over, every header is right, nothing is lost or leaked when memory is short, and the driver computes the
checksums itself when nobody answers the card's."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
start = source.index("constexpr uint32_t kTxChecksums = ")
code = source[start:source.index("mbuf_t ItlIwx::\niwx_encap_amsdu(", start)]
code = code[:code.index("static void iwx_tx_unget(")] + "static void iwx_tx_unget(" + \
    code[code.index("static void iwx_tx_unget(") + len("static void iwx_tx_unget("):]
code = code[:code.index("\n}\n", code.index("static void iwx_tx_unget(")) + 3]
tx = source[source.index("int ItlIwx::\niwx_tx(struct iwx_softc *sc, mbuf_t m, struct ieee80211_node *ni, int ac"):]
tx = tx[:tx.index("\n}\n")]
# In the command: after the encryption by the driver, only for the router's packets, the IP header's sum in an A-MSDU only
assert tx.index("ieee80211_encrypt(ic, m, k)") < tx.index("iwx_tx_wants_checksum(m)) {") < tx.index("tx_gen2->offload_assist")
assert "if (monitorQueue < 0 && type == IEEE80211_FC0_TYPE_DATA && iwx_tx_wants_checksum(m)) {" in tx
assert "if (staAmsdu)\n            offload_assist |= IWX_TX_CMD_OFFLD_L3_EN;" in tx
assert source.count("ifq_flush(&ifp->if_snd);\n    ml_purge(&sc->sc_tx_held);\n    ml_purge(&sc->sc_tx_background);\n    sc->sc_tx_background_bytes = 0;") == source.count("ifq_flush(&ifp->if_snd);") == 2
assert source.count("ifq_dequeue(&ifp->if_snd)") == 1 and "lockPrepend" not in source

program = r"""
#include <algorithm>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <memory>
#include <random>
#include <vector>
#include <ItlTxOffload.hpp>
typedef int errno_t;
typedef uint32_t u_int32_t;
#undef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define PF_INET 2
#define PF_INET6 30
enum { MBUF_DONTWAIT = 1 };
enum { MBUF_CSUM_REQ_IP = 1, MBUF_CSUM_REQ_TCP = 2, MBUF_CSUM_REQ_UDP = 4, MBUF_CSUM_REQ_TCPIPV6 = 0x20, MBUF_CSUM_REQ_UDPIPV6 = 0x40,
       MBUF_TSO_IPV4 = 0x100000, MBUF_TSO_IPV6 = 0x200000 };
typedef uint32_t mbuf_csum_request_flags_t, mbuf_tso_request_flags_t;
typedef int mbuf_traffic_class_t;
#define IEEE80211_F_WEPON 1
#define IEEE80211_F_RSNON 2
#define IEEE80211_CIPHER_TKIP 2
#define IEEE80211_CIPHER_CCMP 8

struct Mbuf { std::shared_ptr<std::vector<uint8_t>> store; size_t at, len; Mbuf *next = nullptr, *nextpkt = nullptr;
              size_t total = 0; uint32_t csum = 0, value = 0, mss = 0; int tc = 0; };
typedef Mbuf *mbuf_t;
static int live, failIn;
static bool fails() { return failIn && !--failIn; }
static mbuf_t make(std::shared_ptr<std::vector<uint8_t>> s, size_t at, size_t len) { ++live; Mbuf *m = new Mbuf; m->store = s; m->at = at; m->len = len; return m; }
static void mbuf_freem(mbuf_t m) { while (m) { mbuf_t n = m->next; delete m; --live; m = n; } }
static size_t mbuf_pkthdr_len(mbuf_t m) { return m->total; }
static void mbuf_pkthdr_setlen(mbuf_t m, size_t n) { m->total = n; }
static void *mbuf_data(mbuf_t m) { return m->store->data() + m->at; }
static void mbuf_setnext(mbuf_t m, mbuf_t n) { m->next = n; }
static void mbuf_setnextpkt(mbuf_t m, mbuf_t n) { m->nextpkt = n; }
static errno_t mbuf_setdata(mbuf_t m, void *p, size_t n) {
    const size_t at = size_t((uint8_t *)p - m->store->data());
    if (at + n > m->store->size()) return EINVAL;
    m->at = at; m->len = n; return 0;
}
static errno_t mbuf_allocpacket(int, size_t n, unsigned *, mbuf_t *out) {
    if (fails()) return ENOMEM;
    *out = make(std::make_shared<std::vector<uint8_t>>(n, 0xee), 0, n); return 0;
}
static errno_t mbuf_copym(mbuf_t m, size_t off, size_t n, int, mbuf_t *out) {
    *out = nullptr;
    if (fails()) return ENOMEM;
    mbuf_t *tail = out;
    for (; m && n; m = m->next) {
        if (off >= m->len) { off -= m->len; continue; }
        const size_t take = std::min(n, m->len - off);
        *tail = make(m->store, m->at + off, take); tail = &(*tail)->next;
        n -= take; off = 0;
    }
    assert(!n); return 0;
}
static std::vector<uint8_t> flat(mbuf_t m) {
    std::vector<uint8_t> v; const size_t total = m->total;
    for (; m; m = m->next) v.insert(v.end(), m->store->begin() + long(m->at), m->store->begin() + long(m->at + m->len));
    assert(v.size() == total); return v;
}
static errno_t mbuf_copydata(mbuf_t m, size_t off, size_t n, void *to) { auto v = flat(m); if (off + n > v.size()) return EINVAL; memcpy(to, &v[off], n); return 0; }
static errno_t mbuf_copyback(mbuf_t m, size_t off, size_t n, const void *from, int) {
    if (fails()) return ENOBUFS;
    assert(off + n <= m->total);
    const uint8_t *p = (const uint8_t *)from;
    for (; m && n; m = m->next) for (size_t i = 0; i < m->len && n; i++) { if (off) { --off; continue; } (*m->store)[m->at + i] = *p++; --n; }
    return 0;
}
static errno_t mbuf_get_csum_requested(mbuf_t m, mbuf_csum_request_flags_t *r, uint32_t *v) { *r = m->csum & 0x67; if (v) *v = m->value; return 0; }
static errno_t mbuf_get_tso_requested(mbuf_t m, mbuf_tso_request_flags_t *r, uint32_t *mss) { *r = m->csum & 0x300000; if (*r) *mss = m->mss; return 0; }
static errno_t mbuf_set_csum_requested(mbuf_t m, mbuf_csum_request_flags_t r, uint32_t v) { m->csum = (m->csum & 0xffff0000) | r; m->value = v; return 0; }
static errno_t mbuf_clear_csum_requested(mbuf_t m) { m->csum &= ~0x67u; m->value = 0; return 0; }
static mbuf_traffic_class_t mbuf_get_traffic_class(mbuf_t m) { return m->tc; }
static errno_t mbuf_set_traffic_class(mbuf_t m, mbuf_traffic_class_t tc) { m->tc = tc; return 0; }

// the TCP or UDP checksum over the pseudo header, as the receiver computes it: 0 with a right one in place
static unsigned verify(const std::vector<uint8_t> &f) {
    const uint8_t *ip = &f[14]; const bool v6 = ip[0] >> 4 == 6;
    const size_t head = v6 ? 40 : (ip[0] & 15) * 4u, n = f.size() - 14 - head;
    std::vector<uint8_t> p(ip + (v6 ? 8 : 12), ip + (v6 ? 40 : 20));
    p.push_back(0); p.push_back(v6 ? ip[6] : ip[9]); p.push_back(uint8_t(n >> 8)); p.push_back(uint8_t(n));
    p.insert(p.end(), ip + head, ip + head + n);
    if (p.size() & 1) p.push_back(0);
    return ItlTxOffload::ipChecksum(p.data(), p.size());
}
static int finalized;
static void mbuf_outbound_finalize(mbuf_t m, uint32_t pf, size_t offset) {    // xnu: in_finalize_cksum(), in6_finalize_cksum()
    ++finalized;
    auto f = flat(m); assert(offset == 14 && (pf == PF_INET) == (f[14] >> 4 == 4));
    const size_t at = 14 + (pf == PF_INET ? (f[14] & 15) * 4u : 40u) + m->value;
    assert(m->csum & 0x66); f[at] = f[at + 1] = 0;
    const unsigned sum = verify(f); const uint8_t b[2] = {uint8_t(sum >> 8), uint8_t(sum)};
    const int keep = failIn; failIn = 0; mbuf_copyback(m, at, 2, b, 0); failIn = keep;
    m->csum &= ~0x67u;
}
struct mbuf_list { mbuf_t ml_head, ml_tail; unsigned ml_len; };
#define MBUF_LIST_INITIALIZER() {nullptr, nullptr, 0}
#define ml_empty(l) ((l)->ml_len == 0)
static void ml_init(mbuf_list *l) { *l = {}; }
static void ml_enqueue(mbuf_list *l, mbuf_t m) { if (l->ml_tail) l->ml_tail->nextpkt = m; else l->ml_head = m; l->ml_tail = m; m->nextpkt = nullptr; l->ml_len++; }
static void ml_enlist(mbuf_list *a, mbuf_list *b) { if (ml_empty(b)) return; if (ml_empty(a)) a->ml_head = b->ml_head; else a->ml_tail->nextpkt = b->ml_head; a->ml_tail = b->ml_tail; a->ml_len += b->ml_len; ml_init(b); }
static mbuf_t ml_dequeue(mbuf_list *l) { mbuf_t m = l->ml_head; if (m) { l->ml_head = m->nextpkt; if (!l->ml_head) l->ml_tail = nullptr; m->nextpkt = nullptr; l->ml_len--; } return m; }
static void ml_purge(mbuf_list *l) { while (mbuf_t m = ml_dequeue(l)) mbuf_freem(m); }
struct Stat { int outputErrors = 0; };
struct _ifnet { std::deque<mbuf_t> if_snd; Stat *netStat; };
static mbuf_t ifq_dequeue(std::deque<mbuf_t> *q) { if (q->empty()) return nullptr; mbuf_t m = q->front(); q->pop_front(); return m; }
struct ieee80211_node { struct { int k_cipher; } ni_pairwise_key; };
struct ieee80211com { int ic_flags; ieee80211_node *ic_bss; };
struct iwx_softc { ieee80211com sc_ic; mbuf_list sc_tx_held; };
static uint64_t now = 1000;
static uint64_t awdlUptimeUS() { return now; }
static bool itlTxCsumFlag = true;
static ItlTxOffload::Proof itlTxProof;
static uint32_t itlTxCsumCard, itlTxCsumDriver, itlTsoPackets, itlTsoSegments, itlTxOffloadErrors;
@CODE@

static std::mt19937 rng(11);
static unsigned below(unsigned n) { return unsigned(rng() % n); }
static std::vector<uint8_t> frame(bool v6, bool tcp, size_t data, unsigned ipOptions = 0, unsigned tcpOptions = 0, uint8_t flags = 0x18) {
    std::vector<uint8_t> f(14, 1); f[12] = v6 ? 0x86 : 8; f[13] = v6 ? 0xdd : 0;
    const size_t l4 = (tcp ? 20 + tcpOptions * 4 : 8) + data;
    if (v6) { std::vector<uint8_t> h(40); for (auto &b : h) b = uint8_t(rng()); h[0] = 0x60; ItlTxOffload::putBe16(&h[4], unsigned(l4)); h[6] = tcp ? 6 : 17; f.insert(f.end(), h.begin(), h.end()); }
    else { std::vector<uint8_t> h(20 + ipOptions * 4); for (auto &b : h) b = uint8_t(rng()); h[0] = uint8_t(0x45 + ipOptions); ItlTxOffload::putBe16(&h[2], unsigned(h.size() + l4));
           h[6] = 0x40; h[7] = 0; h[9] = tcp ? 6 : 17; h[10] = h[11] = 0; ItlTxOffload::putBe16(&h[10], ItlTxOffload::ipChecksum(h.data(), h.size())); f.insert(f.end(), h.begin(), h.end()); }
    const size_t at = f.size(); f.resize(at + l4); for (size_t i = at; i < f.size(); i++) f[i] = uint8_t(rng());
    if (tcp) { f[at + 12] = uint8_t((5 + tcpOptions) << 4); f[at + 13] = flags; }
    return f;
}
static mbuf_t chain(const std::vector<uint8_t> &f, size_t header, uint32_t csum, uint32_t value, uint32_t mss = 0) {   // the header apart, then pieces of the data
    mbuf_t first = nullptr, *tail = &first; size_t at = 0;
    while (at < f.size()) {
        const size_t n = at ? std::min(size_t(1 + below(4096)), f.size() - at) : header;
        *tail = make(std::make_shared<std::vector<uint8_t>>(f.begin() + long(at), f.begin() + long(at + n)), 0, n); tail = &(*tail)->next; at += n;
    }
    first->total = f.size(); first->csum = csum; first->value = value; first->mss = mss; first->tc = 3;
    return first;
}

int main() {
    Stat stat; _ifnet ifp = {{}, &stat};
    ieee80211_node bss = {{IEEE80211_CIPHER_CCMP}};
    iwx_softc s = {}, *sc = &s; s.sc_ic = {IEEE80211_F_RSNON, &bss};
    using namespace ItlTxOffload;

    for (int round = 0; round < 6000; round++) {
        const bool v6 = below(2), card = below(4) != 0;
        const unsigned ipo = v6 ? 0 : below(3) ? 0 : below(11), tcpo = below(3) ? 3 : below(11), mss = 64 + below(1500);
        const size_t data = 1 + below(16000), header = 14 + (v6 ? 40 : 20 + ipo * 4) + 20 + tcpo * 4;
        const uint8_t flags = uint8_t(0x10 | (rng() & 0x89));
        const auto f = frame(v6, true, data, ipo, tcpo, flags);
        itlTxCsumFlag = card; itlTxProof = {}; itlTxProof.proven = true;
        ifp.if_snd.push_back(chain(f, header, (v6 ? MBUF_TSO_IPV6 | MBUF_CSUM_REQ_TCPIPV6 : MBUF_TSO_IPV4 | MBUF_CSUM_REQ_TCP), 16, mss));
        const uint32_t before = itlTxOffloadErrors;
        failIn = round % 5 == 4 ? 1 + int(below(40)) : 0;
        std::vector<uint8_t> got; unsigned n = 0; bool last = false;
        const uint32_t sequence = be16(&f[header - tcpo * 4 - 16]) << 16 | be16(&f[header - tcpo * 4 - 14]);
        while (mbuf_t m = iwx_tx_take(sc, &ifp)) {
            if (below(3) == 0) { iwx_tx_unget(sc, m); mbuf_t again = iwx_tx_take(sc, &ifp); assert(again == m); }
            auto p = flat(m); const uint8_t *ip = &p[14]; const size_t tcp = header - 20 - tcpo * 4, size = p.size() - header;
            assert(!last && m->tc == 3 && !(m->csum & 0x300000) && m->at >= 64 && size && size <= mss);
            assert(v6 ? be16(ip + 4) == p.size() - 54 : be16(ip + 2) == p.size() - 14 && ipChecksum(ip, tcp - 14) == 0);
            if (!v6) assert(be16(ip + 4) == ((be16(&f[18]) ? be16(&f[18]) + n : 0) & 0xffff));
            assert((be16(&p[tcp + 4]) << 16 | be16(&p[tcp + 6])) == uint32_t(sequence + got.size()));
            got.insert(got.end(), p.begin() + long(header), p.end());
            last = got.size() == data;
            assert(p[tcp + 13] == (flags & ~((n ? 0x80 : 0) | (last ? 0 : 9))));
            if (card) assert(be16(&p[tcp + 16]) == 0 && iwx_tx_wants_checksum(m) && m->csum == uint32_t(v6 ? MBUF_CSUM_REQ_TCPIPV6 : MBUF_CSUM_REQ_TCP));
            else assert(verify(p) == 0 && !iwx_tx_wants_checksum(m));
            // the rest of the headers is macOS's
            for (size_t i = 0; i < header; i++)
                if (!(i >= 16 && i < 20) && !(!v6 && i >= 24 && i < 26) && !(i >= tcp + 4 && i < tcp + 8) && i != tcp + 13 && i != tcp + 16 && i != tcp + 17) assert(p[i] == f[i]);
            ++n; mbuf_freem(m);
        }
        const bool failed = itlTxOffloadErrors != before;
        assert(failed ? got.empty() && round % 5 == 4 : got == std::vector<uint8_t>(f.begin() + long(header), f.end()));
        failIn = 0;
        assert(!live && ifp.if_snd.empty() && ml_empty(&s.sc_tx_held));
    }
    assert(itlTxOffloadErrors > 100 && stat.outputErrors == int(itlTxOffloadErrors));

    // single packets: TCP and UDP, both versions; those without a request pass untouched
    itlTxCsumFlag = true;
    for (int i = 0; i < 400; i++) {
        const bool v6 = i & 1, tcp = i & 2, card = i & 4;
        const auto f = frame(v6, tcp, below(1400)); const uint32_t want = v6 ? (tcp ? 0x20 : 0x40) : (tcp ? 2 : 4);
        s.sc_ic.ic_flags = card ? 0 : IEEE80211_F_WEPON;
        mbuf_t m = iwx_tx_prepare(sc, &ifp, chain(f, 14 + (v6 ? 40 : 20) + (tcp ? 20 : 8), want, tcp ? 16 : 6));
        auto p = flat(m); const size_t at = 14 + (v6 ? 40 : 20) + (tcp ? 16 : 6);
        assert(card ? be16(&p[at]) == 0 && iwx_tx_wants_checksum(m) : verify(p) == 0 && !iwx_tx_wants_checksum(m));
        p[at] = f[at]; p[at + 1] = f[at + 1]; assert(p == f); mbuf_freem(m);
        m = iwx_tx_prepare(sc, &ifp, chain(f, 40, 0, 0)); assert(flat(m) == f); mbuf_freem(m);
    }
    // the driver encrypts (TKIP): it computes too
    s.sc_ic.ic_flags = IEEE80211_F_RSNON; bss.ni_pairwise_key.k_cipher = IEEE80211_CIPHER_TKIP; finalized = 0;
    mbuf_freem(iwx_tx_prepare(sc, &ifp, chain(frame(false, true, 10), 54, 2, 16))); assert(finalized == 1);
    bss.ni_pairwise_key.k_cipher = IEEE80211_CIPHER_CCMP;
    // requests that make no sense are dropped, not sent wrong
    for (int bad = 0; bad < 5; bad++) {
        auto f = frame(false, true, 3000); uint32_t mss = 1448;
        if (bad == 0) f[13] = 6; if (bad == 1) f[20] = 0x20; if (bad == 2) f[23] = 1; if (bad == 3) mss = 0; if (bad == 4) f[46] = 0x10;
        assert(!iwx_tx_prepare(sc, &ifp, chain(f, 54, MBUF_TSO_IPV4 | 2, 16, mss)) && ml_empty(&s.sc_tx_held));
    }
    assert(!live);

    // Parsing damaged headers stays within what is there.
    for (int i = 0; i < 300000; i++) {
        auto f = frame(below(2), below(2), below(30), 0, below(11)); f.resize(1 + below(unsigned(f.size()))); f[below(unsigned(f.size()))] = uint8_t(rng());
        const size_t have = std::min(f.size(), kMaxHeader); std::vector<uint8_t> exact(f.begin(), f.begin() + long(have)); Layout l;
        if (parse(exact.data(), have, f.size(), &l)) assert(l.payload <= f.size() && l.payload <= kMaxHeader && l.checksum + 2 <= l.payload && l.checksum + 2u <= have);
        if (exact.size() > 14) tcpAnswer(&exact[14], exact.size() - 14);
    }
    // Nobody answers the card's checksums: 26 packets and 12 s, then the driver's. An answer in time settles it.
    itlTxProof = {}; now = 1000000;
    auto send = [&] { finalized = 0; mbuf_freem(iwx_tx_prepare(sc, &ifp, chain(frame(false, true, 10), 54, 2, 16))); return finalized == 0; };
    for (int i = 0; i < 1000; i++) assert(send());
    now += 13000000; assert(!send() && itlTxProof.failed && !send());
    finalized = 0; mbuf_freem(iwx_tx_prepare(sc, &ifp, chain(frame(false, false, 10), 42, 4, 6))); assert(finalized == 1);     // UDP as well
    itlTxProof.answered(); assert(!itlTxProof.proven);
    itlTxProof = {}; itlTxProof.answered(); assert(!itlTxProof.proven);
    for (int i = 0; i < 20; i++) assert(send());
    now += 60000000; for (int i = 0; i < 5; i++) assert(send());     // few packets say nothing
    itlTxProof.answered(); now += 60000000; for (int i = 0; i < 50; i++) assert(send());
    const auto syn = frame(false, true, 0, 0, 0, 2), ack = frame(false, true, 0, 0, 0, 0x12), ack6 = frame(true, true, 0, 0, 0, 0x10), udp = frame(false, false, 60);
    assert(!tcpAnswer(&syn[14], 40) && tcpAnswer(&ack[14], 40) && tcpAnswer(&ack6[14], 60) && !tcpAnswer(&udp[14], 60) && !tcpAnswer(&ack6[14], 53));
    assert(!live);
    puts("TCP segmentation and checksums when sending: passed (host only)");
}
"""
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-tx-") as directory:
    test, output = Path(directory) / "test.cpp", Path(directory) / "test"
    test.write_text(program.replace("@CODE@", code))
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-O1", "-w", "-I" + str(root / "include"), "-fsanitize=address,undefined",
                    str(test), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
