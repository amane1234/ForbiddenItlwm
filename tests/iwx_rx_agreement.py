#!/usr/bin/env python3
"""Receive agreements of the router's station (iwx_sta_rx_agg, iwx_clear_reorder_buffer): the reorder slots are allocated
with each agreement, as many as its window has, and given back on every way out. Production code under ASan, with the
allocations counted."""
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
header = (root / "itlwm/hal_iwx/if_iwxvar.h").read_text()


def function(name):
    match = re.search(r"^(?:int|void) ItlIwx::\n" + name + r"\([^;{]*\)\n\{.*?^\}\n", source, re.M | re.S)
    assert match, name
    return match.group(0)


# The driver is told the window that the ADDBA response offers, not net80211's own.
task = function("iwx_ba_task")
assert "(ba->ba_params & IEEE80211_ADDBA_BUFSZ_MASK) >> IEEE80211_ADDBA_BUFSZ_SHIFT" in task

program = r"""
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>
#include <sys/time.h>
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
#define htole16(x) uint16_t(x)
#define htole32(x) uint32_t(x)
#define XYLog(...) ((void)0)
#define IWX_BA_MAX_WINSZ 256
#define IWX_MAX_RX_BA_SESSIONS 16
#define IWX_STATION_ID 0
#define IWX_STA_MODE_MODIFY 1
#define IWX_STA_MODIFY_ADD_BA_TID 8
#define IWX_STA_MODIFY_REMOVE_BA_TID 16
#define IWX_ADD_STA 0x18
#define IWX_ADD_STA_SUCCESS 1
#define IWX_ADD_STA_STATUS_MASK 0xff
#define IWX_ADD_STA_BAID_VALID_MASK 0x8000
#define IWX_ADD_STA_BAID_MASK 0x7f00
#define IWX_ADD_STA_BAID_SHIFT 8
#define IWX_RX_REORDER_DATA_INVALID_BAID 0x7f
#define IWX_FW_CMD_ID_AND_COLOR(i, c) ((i) | (c) << 8)
static std::set<void *> live;
static bool failAllocation;
static size_t lastSize;
static void *allocate(size_t n, int, int) {
    if (failAllocation) return nullptr;
    void *p = calloc(1, n); live.insert(p); lastSize = n; return p;
}
static void release(void *p) { if (!p) return; assert(live.erase(p) == 1); ::free(p); }
#define malloc allocate
struct mbuf_list { int length = 0; };
static void ml_init(mbuf_list *l) { l->length = 0; }
static void ml_purge(mbuf_list *l) { l->length = 0; }
static void getmicrouptime(timeval *t) { *t = {1, 2}; }
#undef timerclear
#define timerclear(t) (void)(*(t) = {0, 0})
struct CTimeout {};
static void timeout_del(CTimeout **) {}
static void timeout_free(CTimeout **) {}
static void timeout_add_usec(CTimeout **, int) {}
static int splnet() { return 0; }
static void splx(int) {}
struct ieee80211_rx_ba { int ba_timeout_val; };
struct ieee80211_node { ieee80211_rx_ba ni_rx_ba[8]; };
struct iwx_node { ieee80211_node in_ni; int in_id = 0, in_color = 0; };
struct ieee80211com { int refused = 0, accepted = 0; };
static void ieee80211_addba_req_refuse(ieee80211com *ic, ieee80211_node *, uint8_t) { ++ic->refused; }
static void ieee80211_addba_req_accept(ieee80211com *ic, ieee80211_node *, uint8_t) { ++ic->accepted; }
struct iwx_add_sta_cmd {
    uint8_t add_modify, sta_id, modify_mask, add_immediate_ba_tid, remove_immediate_ba_tid;
    uint32_t mac_id_n_color; uint16_t add_immediate_ba_ssn, rx_ba_window;
};
struct iwx_softc;
struct iwx_reorder_buf_entry { mbuf_list frames; timeval reorder_time; char rest[60]; };
struct iwx_reorder_buffer { uint16_t buf_size, num_stored, head_sn; CTimeout *reorder_timer; int removed, valid; };
struct iwx_rxba_data {
    uint8_t sta_id, tid, baid; uint16_t timeout, entries_per_queue; timeval last_rx; CTimeout *session_timer;
    iwx_softc *sc; iwx_reorder_buffer reorder_buf; iwx_reorder_buf_entry *entries;
};
struct iwx_softc { ieee80211com sc_ic; int sc_generation = 1, sc_rx_ba_sessions = 0; iwx_rxba_data sc_rxba_data[32]; };
static uint32_t itlStationRxBa;
static uint16_t askedWindow;
struct ItlIwx {
    int commandError = 0, commands = 0; uint32_t answer = 0; bool restart = false;
    int iwx_send_cmd_pdu_status(iwx_softc *sc, uint32_t, uint16_t, const void *data, uint32_t *status) {
        askedWindow = static_cast<const iwx_add_sta_cmd *>(data)->rx_ba_window;
        ++commands; *status = answer; if (restart) ++sc->sc_generation; return commandError;
    }
    void iwx_init_reorder_buffer(iwx_reorder_buffer *b, uint16_t ssn, uint16_t n) { b->head_sn = ssn; b->buf_size = n; b->removed = 0; b->num_stored = 0; }
    void iwx_clear_reorder_buffer(struct iwx_softc *, struct iwx_rxba_data *);
    int iwx_sta_rx_agg(struct iwx_softc *, struct ieee80211_node *, uint8_t, uint16_t, uint16_t, int, int);
};
#define free release
// FUNCTIONS
#undef free

int main() {
    iwx_softc sc; ItlIwx driver; iwx_node node;
    for (auto &r : sc.sc_rxba_data) { memset(&r, 0, sizeof(r)); r.baid = 0x7f; }
    const auto ok = [](unsigned baid) { return 1u | 0x8000u | baid << 8; };
    auto start = [&](uint8_t tid, uint16_t window) { return driver.iwx_sta_rx_agg(&sc, &node.in_ni, tid, 100, window, 0, 1); };
    auto stop = [&](uint8_t tid) { return driver.iwx_sta_rx_agg(&sc, &node.in_ni, tid, 0, 0, 0, 0); };

    // a long and a short window side by side, each with as many slots as it has frames
    driver.answer = ok(3);
    assert(start(0, 256) == 0 && askedWindow == 256 && lastSize == 256 * sizeof(iwx_reorder_buf_entry));
    driver.answer = ok(4);
    assert(start(5, 64) == 0 && lastSize == 64 * sizeof(iwx_reorder_buf_entry));
    assert(live.size() == 2 && sc.sc_rx_ba_sessions == 2 && sc.sc_ic.accepted == 2);
    assert(sc.sc_rxba_data[3].entries_per_queue == 256 && sc.sc_rxba_data[3].reorder_buf.buf_size == 256);
    sc.sc_rxba_data[3].entries[255].frames.length = 1;   // the last slot is ours
    driver.answer = 1;
    assert(stop(0) == 0 && live.size() == 1 && !sc.sc_rxba_data[3].entries && sc.sc_rxba_data[3].reorder_buf.buf_size == 0);
    // the same number again, and a second clear (iwx_stop clears them all)
    driver.answer = ok(3);
    assert(start(0, 128) == 0 && live.size() == 2);
    for (int twice = 0; twice < 2; ++twice)
        for (auto &r : sc.sc_rxba_data) driver.iwx_clear_reorder_buffer(&sc, &r);
    assert(live.empty());
    sc.sc_rx_ba_sessions = 0;

    // every way an agreement fails gives the slots back and refuses the request (not after a firmware restart)
    struct { int error; uint32_t answer; bool restart, noMemory; uint16_t window; int result, refused, commands; } fails[] = {
        {EIO, 0, false, false, 256, EIO, 1, 1},
        {0, 2, false, false, 256, EIO, 1, 1},            // the firmware says no
        {0, 1, false, false, 256, EIO, 1, 1},            // no BAID
        {0, ok(0x7f), false, false, 256, EIO, 1, 1},
        {0, ok(40), false, false, 256, EIO, 1, 1},       // out of the table
        {0, ok(3), true, false, 256, ENXIO, 0, 1},       // restarted in between
        {0, ok(3), false, true, 256, ENOMEM, 1, 0},      // no memory: the firmware isn't asked
        {0, ok(3), false, false, 0, ENOMEM, 1, 0},
        {0, ok(3), false, false, 257, ENOMEM, 1, 0},
    };
    for (const auto &f : fails) {
        sc.sc_ic = {}; driver.commands = 0;
        driver.commandError = f.error; driver.answer = f.answer; driver.restart = f.restart; failAllocation = f.noMemory;
        assert(start(1, f.window) == f.result && live.empty() && sc.sc_ic.refused == f.refused && driver.commands == f.commands);
        assert(sc.sc_ic.accepted == 0 && sc.sc_rx_ba_sessions == 0);
    }
    // a BAID that is in use
    driver.commandError = 0; driver.restart = false; failAllocation = false; driver.answer = ok(3);
    assert(start(1, 64) == 0 && start(2, 64) == EIO && live.size() == 1);
    driver.iwx_clear_reorder_buffer(&sc, &sc.sc_rxba_data[3]);
    assert(live.empty());
    puts("receive agreements: slots per window, given back on every path: passed (host only)");
}
"""
functions = "\n".join(function(n) for n in ("iwx_clear_reorder_buffer", "iwx_sta_rx_agg")).replace("::free(", "free(")
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-rxagg-") as directory:
    src, out = Path(directory) / "test.cpp", Path(directory) / "test"
    src.write_text(program.replace("// FUNCTIONS", functions))
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-w", "-fsanitize=address,undefined", str(src), "-o", str(out)], check=True)
    subprocess.run([str(out)], check=True)
