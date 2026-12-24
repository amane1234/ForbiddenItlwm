#!/usr/bin/env python3
"""A full send queue for background transfers doesn't stop the other packets for the router, and every other full queue
leaves the packets with macOS (iwx_tx_next() and what it uses, in the driver's own code): nothing lost, no class out of
order, no more set aside than allowed."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
lists = (root / "itl80211/openbsd/sys/_mbuf.h").read_text()
code = source[source.index("// Puts the packet that iwx_tx_take() gave last back in front."):]
code = code[:code.index("\n}\n", code.index("static void iwx_tx_put_back(")) + 3]
lists = lists[lists.index("static inline void\nml_init("):lists.index("static inline mbuf_t\nml_dechain(")]
clear = source[source.index("void ItlIwx::\niwx_clear_oactive("):]
assert "if (ifq_is_oactive(&ifp->if_snd) || !ml_empty(&sc->sc_tx_background)) {" in clear[:clear.index("\n}\n")]
start = source[source.index("IOReturn ItlIwx::\n_iwx_start_task("):]
start = start[:start.index("\n}\n")]
assert "if (!ml_empty(&sc->sc_tx_held) || sc->qfullmsk.isSet(iwx_tx_tid_queue(sc, ItlQos::kBestEffort)))\n                ifq_set_oactive(&ifp->if_snd);" in start

program = r"""
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <random>
#include <ItlQos.hpp>
#include <HAL/ItlTx.hpp>
#define MIN(a, b) ((a) < (b) ? (a) : (b))
enum { IEEE80211_BA_INIT, IEEE80211_BA_AGREED = 2, IWX_INVALID_QUEUE = -1, MGMT = 1 };
struct ether_header { uint8_t d[14]; };
struct Mbuf { Mbuf *next; uint8_t head[14]; int tid; size_t size; unsigned number; };
typedef Mbuf *mbuf_t;
struct mbuf_list { mbuf_t ml_head, ml_tail; unsigned ml_len; };
#define ml_empty(l) ((l)->ml_len == 0)
static void mbuf_setnextpkt(mbuf_t m, mbuf_t n) { m->next = n; }
static mbuf_t mbuf_nextpkt(mbuf_t m) { return m->next; }
static size_t mbuf_pkthdr_len(mbuf_t m) { return m->size; }
static int mbuf_copydata(mbuf_t m, size_t, size_t n, void *to) { memcpy(to, m->head, n); return 0; }
struct ieee80211_node { struct { int ba_state; } ni_tx_ba[16]; };
struct ieee80211com { ieee80211_node *ic_bss; };
struct _ifnet { std::deque<mbuf_t> q; };
struct iwx_softc { ieee80211com sc_ic; struct { int qid; } sc_tid_data[9]; int first_data_qid; ItlQueueMask<64> qfullmsk;
                   mbuf_list sc_tx_held, sc_tx_background; size_t sc_tx_background_bytes; };
static int ieee80211_classify(ieee80211com *, mbuf_t m) { return m->tid; }
@LISTS@
static mbuf_t iwx_tx_take(iwx_softc *sc, _ifnet *ifp) {
    if (mbuf_t m = ml_dequeue(&sc->sc_tx_held)) return m;
    if (ifp->q.empty()) return nullptr;
    mbuf_t m = ifp->q.front(); ifp->q.pop_front(); return m;
}
@CODE@
static ieee80211_node bss;
static iwx_softc s;
static _ifnet ifp;
static unsigned made;
static const int TIDS[] = {ItlQos::kBestEffort, ItlQos::kBackground, ItlQos::kVideo, ItlQos::kVoice};
static int queueOf(int tid) { return 10 + tid; }
static mbuf_t add(int tid, size_t size = 1500, bool group = false, bool eapol = false) {
    mbuf_t m = new Mbuf(); m->tid = tid; m->size = size; m->number = ++made; m->head[0] = group ? 1 : 2; m->head[12] = 8;
    if (eapol) { m->head[12] = 0x88; m->head[13] = 0x8e; }
    ifp.q.push_back(m); return m;
}
static void reset() {
    while (mbuf_t m = ml_dequeue(&s.sc_tx_held)) delete m;
    while (mbuf_t m = ml_dequeue(&s.sc_tx_background)) delete m;
    for (mbuf_t m : ifp.q) delete m;
    ifp.q.clear(); s = iwx_softc(); s.sc_ic.ic_bss = &bss; s.first_data_qid = MGMT; bss = {};
    for (auto &t : s.sc_tid_data) t.qid = IWX_INVALID_QUEUE;
    for (int t : TIDS) { bss.ni_tx_ba[t].ba_state = IEEE80211_BA_AGREED; s.sc_tid_data[t].qid = queueOf(t); }
}
static bool gives(mbuf_t want) { mbuf_t m = iwx_tx_next(&s, &ifp); const bool ok = m == want; delete m; return ok; }
int main() {
    reset();
    // the background queue is full: the rest passes, in order, and it goes on once there is room
    s.qfullmsk.set(queueOf(1));
    mbuf_t b1 = add(1), n1 = add(0), b2 = add(1), v1 = add(6), n2 = add(0);
    assert(gives(n1) && gives(v1) && gives(n2) && gives(nullptr) && s.sc_tx_background_bytes == 3000 && ml_empty(&s.sc_tx_held));
    mbuf_t b3 = add(1), n3 = add(0);
    s.qfullmsk.clear(queueOf(1));
    assert(gives(n3) && gives(b1) && gives(b2) && gives(b3) && gives(nullptr) && !s.sc_tx_background_bytes);
    // any other full queue stops all, and leaves the packets with macOS
    s.qfullmsk.set(queueOf(0));
    n1 = add(0); v1 = add(6); n2 = add(0);
    assert(gives(nullptr) && s.sc_tx_held.ml_len == 1 && ifp.q.size() == 2 && gives(nullptr) && ifp.q.size() == 2);
    s.qfullmsk.clear(queueOf(0)); assert(gives(n1) && gives(v1) && gives(n2) && gives(nullptr));
    // while that one is full, background goes out if it has room
    s.qfullmsk.set(queueOf(1)); b1 = add(1); assert(gives(nullptr)); s.qfullmsk.clear(queueOf(1)); s.qfullmsk.set(queueOf(0));
    n1 = add(0); assert(gives(b1) && gives(nullptr)); s.qfullmsk.clear(queueOf(0)); assert(gives(n1));
    // group packets and the handshake go by the queue without a TID, and so does a class without a session
    s.qfullmsk.set(MGMT);
    n1 = add(0, 100, true); assert(gives(nullptr) && s.sc_tx_held.ml_len == 1); s.qfullmsk.clear(MGMT); assert(gives(n1));
    s.qfullmsk.set(queueOf(0)); n1 = add(0, 100, true); n2 = add(0, 100, false, true); assert(gives(n1) && gives(n2)); s.qfullmsk.clear(queueOf(0));
    bss.ni_tx_ba[0].ba_state = IEEE80211_BA_INIT; s.qfullmsk.set(MGMT); n1 = add(0); assert(gives(nullptr)); s.qfullmsk.clear(MGMT); assert(gives(n1));
    // a queue of AirDrop's doesn't matter
    s.qfullmsk.set(40); n1 = add(0); assert(gives(n1));
    // no more than the limit
    reset(); s.qfullmsk.set(queueOf(1));
    for (int i = 0; i < 400; i++) add(1);
    n1 = add(0);
    assert(gives(nullptr) && s.sc_tx_background_bytes <= kTxBackgroundBytes && s.sc_tx_background_bytes > kTxBackgroundBytes - 1500 &&
           s.sc_tx_held.ml_len == 1 && ifp.q.size() == 401 - 1 - s.sc_tx_background.ml_len);

    // at random, with packets put back as an A-MSDU does
    std::mt19937 r(7);
    for (int round = 0; round < 300; round++) {
        reset(); made = 0;
        unsigned last[16] = {}, sent = 0;
        for (int step = 0; step < 400 || sent < made; step++) {
            if (step < 400 && r() % 2) add(TIDS[r() % 3 ? r() % 2 : r() % 4], 60 + r() % 16000);
            for (int t : TIDS) if (step >= 400 || r() % 4) s.qfullmsk.clear(queueOf(t)); else s.qfullmsk.set(queueOf(t));
            while (mbuf_t m = iwx_tx_next(&s, &ifp)) {
                assert(!s.qfullmsk.isSet(queueOf(m->tid)));
                if (r() % 3 == 0) { iwx_tx_put_back(&s, m); continue; }
                assert(m->number > last[m->tid]); last[m->tid] = m->number; ++sent; delete m;
                if (r() % 5 == 0) s.qfullmsk.set(queueOf(TIDS[r() % 4]));
            }
            size_t bytes = 0;
            for (mbuf_t m = s.sc_tx_background.ml_head; m; m = m->next) { bytes += m->size; assert(m->tid == 1); }
            assert(bytes == s.sc_tx_background_bytes && s.sc_tx_held.ml_len <= 1);
        }
        assert(sent == made && !s.sc_tx_background_bytes && ml_empty(&s.sc_tx_held));
    }
    reset();
    puts("full send queues: passed (host only)");
}
"""
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-background-") as directory:
    test, output = Path(directory) / "test.cpp", Path(directory) / "test"
    test.write_text(program.replace("@LISTS@", lists).replace("@CODE@", code))
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-w", "-I" + str(root / "include"), "-fsanitize=address,undefined",
                    str(test), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
