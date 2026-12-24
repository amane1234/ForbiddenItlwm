#!/usr/bin/env python3
"""What net80211 does with priorities and with a router that takes less for a while, in its own code: the TID of a packet
(ItlQos.hpp), the Block Ack timers of the TIDs used, and the frames and elements that change the limit (ItlPeerLimit.hpp)."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
net = root / "itl80211/openbsd/net80211"
out, inp, node = ((net / ("ieee80211_" + n)).read_text() for n in ("output.c", "input.c", "node.c"))
driver = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()


def function(text, marker):
    at = text.index(marker)
    return text[at:text.index("\n}\n", at) + 3]


for tid in ("kBestEffort", "kBackground", "kVideo", "kVoice"):
    assert node.count("ni->ni_addba_req_to[ItlQos::%s]" % tid) == 3 and "ieee80211_node_addba_request(ni, ItlQos::%s)" % tid in node
assert "ni_addba_req_to[EDCA" not in node
assert "memset(&ni->ni_limit, 0, sizeof(ni->ni_limit));" in function(inp, "\nieee80211_recv_assoc_resp(")
# Management frames before the packets, whose queues may be full (tests/tx_background.py), but not into a full queue of their own
start = function(driver, "\n_iwx_start_task(")
assert start.index("isSet(sc->first_data_qid) ? NULL : mq_dequeue(&ic->ic_mgtq)") < start.index("iwx_tx_next(sc, ifp)") and "qfullmsk.empty()" not in start
assert "ifq_is_oactive" not in start[:start.index("for (;;)")]
# The limit changes the rates only
task = function(driver, "\niwx_chan_ctxt_task(void *arg)")
assert "!sc->sc_chw_changed ? 0 :" in task and task.index("sc->sc_chw_changed = false;") < task.index("iwx_rs_init(sc, in, true)")

program = r"""
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <ItlQos.hpp>
#include <ItlPeerLimit.hpp>
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define XYLog(...) ((void)0)
#define IEEE80211_ADDR_EQ(a, b) (memcmp(a, b, 6) == 0)
typedef uint8_t u_int8_t;
enum { EDCA_AC_BE, EDCA_AC_BK, EDCA_AC_VI, EDCA_AC_VO };
enum { IEEE80211_M_STA = 1, IEEE80211_S_RUN = 4, IEEE80211_NODE_HT = 1 };
enum ieee80211_chan_width { IEEE80211_CHAN_WIDTH_20_NOHT, IEEE80211_CHAN_WIDTH_20, IEEE80211_CHAN_WIDTH_40, IEEE80211_CHAN_WIDTH_80, IEEE80211_CHAN_WIDTH_80P80, IEEE80211_CHAN_WIDTH_160 };
struct Mbuf { std::vector<uint8_t> d; unsigned tc; };
typedef Mbuf *mbuf_t;
#define mbuf_len(m) (m)->d.size()
#define mbuf_pkthdr_len(m) (m)->d.size()
#define mtod(m, t) ((t)(m)->d.data())
static int mbuf_copydata(mbuf_t m, size_t o, size_t n, void *to) { memcpy(to, &m->d[o], n); return 0; }
static unsigned mbuf_get_traffic_class(mbuf_t m) { return m->tc; }
struct ieee80211_frame { uint8_t i_fc[2], i_dur[2], i_addr1[6], i_addr2[6], i_addr3[6], i_seq[2]; };
struct ieee80211_node { int ni_flags; uint8_t ni_bssid[6]; ItlPeerLimit::Limit ni_limit; uint8_t ni_rx_nss; enum ieee80211_chan_width ni_chw; };
struct ieee80211com { bool ic_wmm_off, ic_tx_background; struct { int ac_acm; } ic_edca_ac[4]; int ic_opmode, ic_state; ieee80211_node *ic_bss; void (*ic_update_peer_limit)(ieee80211com *); };
static int updates;
static void updated(ieee80211com *) { updates++; }
@CODE@
int main() {
    // Linux's table for every DSCP (net/wireless/util.c), as 802.1D priorities
    static const uint8_t linux[64] = {0,1,0,0,0,0,0,0, 1,1,0,1,0,1,0,1, 0,2,3,2,3,2,3,2, 4,3,4,3,4,3,4,3, 4,4,4,4,4,4,4,4, 5,5,5,5,6,5,6,5, 7,6,6,6,6,6,6,6, 7,7,7,7,7,7,7,7};
    for (unsigned d = 0; d < 64; d++) assert(ItlQos::priorityOfDscp(d) == linux[d]);
    ieee80211com ic = {};
    ic.ic_tx_background = true;
    const auto tid = [&](unsigned dscp, unsigned tc, bool v6 = false, unsigned type = 0) {
        Mbuf m; m.d.assign(60, 0); m.tc = tc; type = type ? type : v6 ? 0x86dd : 0x0800; m.d[12] = uint8_t(type >> 8); m.d[13] = uint8_t(type);
        const unsigned tos = dscp << 2 | 3;
        if (v6) { m.d[14] = uint8_t(0x60 | tos >> 4); m.d[15] = uint8_t(tos << 4 | 0xf); } else { m.d[14] = 0x45; m.d[15] = uint8_t(tos); }
        return ieee80211_classify(&ic, &m);
    };
    static const int tids[8] = {0, 1, 1, 0, 5, 5, 6, 6};
    for (int v6 = 0; v6 < 2; v6++) {
        for (unsigned d = 1; d < 64; d++) for (unsigned tc = 0; tc < 4; tc++) assert(tid(d, tc, v6) == tids[linux[d]]);
        assert(tid(0, 0, v6) == 0 && tid(0, 1, v6) == 1 && tid(0, 2, v6) == 5 && tid(0, 3, v6) == 6 && tid(0, 9, v6) == 0);
    }
    ic.ic_tx_background = false; assert(tid(0, 1) == 0 && tid(0, 3) == 6 && tid(8, 1) == 1); ic.ic_tx_background = true;
    assert(tid(46, 0) == 6 && tid(0, 3, false, 0x0806) == 0 && tid(0, 3, false, 0x888e) == 0);
    { Mbuf m; m.d.assign(15, 0); m.tc = 3; assert(ieee80211_classify(&ic, &m) == 0); }
    // Admission control demanded: a category lower, and never below background
    ic.ic_edca_ac[EDCA_AC_VO].ac_acm = 1; assert(tid(46, 0) == 5 && tid(34, 0) == 5);
    ic.ic_edca_ac[EDCA_AC_VI].ac_acm = 1; assert(tid(46, 0) == 0);
    ic.ic_edca_ac[EDCA_AC_BE].ac_acm = ic.ic_edca_ac[EDCA_AC_BK].ac_acm = 1; assert(tid(46, 0) == 1 && tid(0, 0) == 1);
    ic = {}; ic.ic_wmm_off = true; assert(tid(46, 3) == 0);

    // The limit
    ieee80211_node bss = {IEEE80211_NODE_HT, {2, 1, 1, 1, 1, 1}, {}, 2, IEEE80211_CHAN_WIDTH_160}, stranger = bss;
    ic = {}; ic.ic_opmode = IEEE80211_M_STA; ic.ic_state = IEEE80211_S_RUN; ic.ic_bss = &bss; ic.ic_update_peer_limit = updated;
    const auto action = [&](std::vector<uint8_t> body, uint8_t from = 1, const ieee80211_node *ni = nullptr) {
        Mbuf m; m.d.assign(24, 0); m.d[10] = 2; for (int i = 11; i < 16; i++) m.d[i] = from; m.d.insert(m.d.end(), body.begin(), body.end()); m.d.shrink_to_fit();
        return ieee80211_recv_peer_limit(&ic, &m, ni ? ni : &bss);
    };
    const auto now = [&] { return int(iwx_peer_chw(&bss)) * 10 + iwx_peer_nss(&bss); };
    assert(now() == 52);
    assert(action({7, 0, 0}) && now() == 12 && updates == 1 && action({7, 0, 0}) && updates == 1);
    assert(action({7, 0, 1}) && now() == 52 && updates == 2);
    assert(action({21, 2, 0x01}) && now() == 21 && action({21, 2, 0x12}) && now() == 32 && action({21, 2, 0x16}) && now() == 52 && action({21, 2, 0x13}) && now() == 52);
    assert(action({21, 2, 0x70}) && now() == 12 && action({21, 2, 0x16}));      // more streams than it has
    const int seen = updates;
    assert(!action({21, 2, 0x80}) && !action({7, 0, 2}) && !action({7, 1, 0}) && !action({21, 2}) && !action({21}) && !action({}) && !action({3, 0, 0}));
    assert(!action({7, 0, 0}, 9) && !action({7, 0, 0}, 1, &stranger));
    ic.ic_state = 3; assert(!action({7, 0, 0})); ic.ic_state = IEEE80211_S_RUN; ic.ic_update_peer_limit = nullptr; assert(!action({7, 0, 0}));
    assert(updates == seen && now() == 52);
    bss.ni_chw = IEEE80211_CHAN_WIDTH_20_NOHT; bss.ni_limit.mhz = 20; assert(iwx_peer_chw(&bss) == IEEE80211_CHAN_WIDTH_20_NOHT);
    // Its element in a beacon
    ItlPeerLimit::Limit l = {};
    const uint8_t beacon[] = {0, 2, 'a', 'b', 199, 1, 0x01, 5, 9};
    assert(ItlPeerLimit::element(beacon, 7, &l) && l.mhz == 40 && l.streams == 1 && !ItlPeerLimit::element(beacon, 6, &l) && !ItlPeerLimit::element(beacon + 7, 2, &l) && !ItlPeerLimit::element(beacon, 4, &l));
    puts("Wi-Fi priorities and the router's limits: passed (host only)");
}
"""
code = "int\n" + function(out, "ieee80211_classify(struct ieee80211com *ic, mbuf_t m)") + function(inp, "static void\nieee80211_set_peer_limit(struct ieee80211com *ic, const ItlPeerLimit::Limit *limit)\n{") + \
    function(inp, "static bool\nieee80211_recv_peer_limit(") + function(driver, "static enum ieee80211_chan_width\niwx_peer_chw(") + \
    function(driver, "static uint8_t\niwx_peer_nss(")
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-priority-") as directory:
    test, output = Path(directory) / "test.cpp", Path(directory) / "test"
    test.write_text(program.replace("@CODE@", code))
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-w", "-I" + str(root / "include"), "-fsanitize=address,undefined",
                    str(test), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
