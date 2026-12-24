#!/usr/bin/env python3
"""-itlwmroam in net80211: the production functions of ieee80211_node.c and ieee80211_proto.c in a network of three access
points. A request to move is answered once, the Mac moves only within its network and never to weaker protection, and
macOS keeps its link until the move worked or failed."""
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
node = (root / "itl80211/openbsd/net80211/ieee80211_node.c").read_text()
proto = (root / "itl80211/openbsd/net80211/ieee80211_proto.c").read_text()


def function(text, name):
    match = re.search(r"^(?:static )?[\w ]+\*?\n" + name + r"\([^;{]*\)\n\{.*?^\}\n", text, re.M | re.S)
    assert match, name
    return match.group(0)


end_scan = function(node, "ieee80211_end_scan")
choice = end_scan[end_scan.index("        if (ieee80211_roam_ready(ic) && curbs != NULL) {"):]
choice = choice[:choice.index("        /* AP disappeared?")]
state = function(proto, "ieee80211_newstate")
begin = state.index("	if (nstate <= IEEE80211_S_SCAN)\n		ic->ic_roam.holdLink = false;")
state = state[begin:state.index("	ic->ic_xflags &=", begin)]

program = r"""
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <list>
#include <vector>
#include "ItlRoam.hpp"
#define AIRPORT_WCL 1
typedef uint8_t u_int8_t;
#define nitems(a) int(sizeof(a) / sizeof((a)[0]))
#define XYLog(...) ((void)0)
#define IEEE80211_ADDR_COPY(d, s) memcpy(d, s, 6)
#define IEEE80211_ADDR_EQ(a, b) (memcmp(a, b, 6) == 0)
enum { IEEE80211_S_INIT, IEEE80211_S_SCAN, IEEE80211_S_AUTH, IEEE80211_S_ASSOC, IEEE80211_S_RUN };
enum { IEEE80211_M_STA, IEEE80211_M_IBSS, IEEE80211_M_HOSTAP, IEEE80211_M_MONITOR };
enum { LINK_STATE_UNKNOWN, LINK_STATE_DOWN, LINK_STATE_UP };
enum { IEEE80211_AKM_8021X = 1, IEEE80211_AKM_PSK = 2, IEEE80211_AKM_SHA256_PSK = 8, IEEE80211_AKM_SAE = 16, IEEE80211_AKM_FT_PSK = 32 };
#define IEEE80211_F_RSNON 1
#define IEEE80211_NODE_MFP 1
#define IEEE80211_RSNCAP_MFPC 0x80
#define IEEE80211_CATEG_WNM 10
#define IEEE80211_CATEG_RADIO_MSRMNT 5
#define IEEE80211_EVT_ROAMED 10
#define kIONetworkLinkValid 1
#define kIONetworkLinkActive 2
struct ieee80211_node {
    uint8_t ni_bssid[6]; int ni_rssi, ni_chan; uint32_t ni_rsnakms, ni_rsnciphers, ni_rsncaps, ni_flags;
    int ni_fails, ni_port_valid; uint8_t ni_neighbor_reports; bool sameNetwork;
};
struct Controller { std::vector<int> calls; void setLinkStatus(int status, int = 0) { calls.push_back(status); } int getCurrentMedium() { return 0; } };
struct _ifnet { int if_link_state; Controller *controller; };
struct ieee80211com {
    _ifnet ic_if; int ic_opmode, ic_state; uint32_t ic_flags; ieee80211_node *ic_bss; ItlRoam::State ic_roam;
    void (*ic_event_handler)(ieee80211com *, int, void *); void *ic_bgscan_timeout; std::list<ieee80211_node> ic_tree;
};
#define RB_FOREACH(n, t, h) for (auto it = (h)->begin(); it != (h)->end() && ((n) = &*it, true); ++it)
struct timeval32 { int64_t tv_sec; };
#define timeval timeval32
static int64_t gNow = 1000;
static void microtime(timeval *t) { t->tv_sec = gNow; }
static int gTimers, gEvents;
static void timeout_del(void **) {}
static void timeout_add_msec(void **, int) { ++gTimers; }
static int ieee80211_chan2ieee(ieee80211com *, int c) { return c; }
static int ieee80211_match_bss(ieee80211com *, ieee80211_node *n, int) { return n->sameNetwork ? 0 : 1; }
struct Sent { int category, action, arg; uint8_t target[6]; };
static std::vector<Sent> gSent;
static void IEEE80211_SEND_ACTION(ieee80211com *ic, ieee80211_node *, int c, int a, int arg) {
    Sent s = {c, a, arg, {}}; memcpy(s.target, ic->ic_roam.target, 6); gSent.push_back(s);
}
static void ieee80211_roam_linked(ieee80211com *);
#define static_linked
// FUNCTIONS
static void entering(ieee80211com *ic, int nstate) {
// NEWSTATE
    ic->ic_state = nstate;
}
static ieee80211_node *choose(ieee80211com *ic, ieee80211_node *curbs) {
    ieee80211_node *selbs = curbs;
// CHOICE
    return selbs;
}

static Controller controller;
static ieee80211com ic;
static ieee80211_node bss;
static ieee80211_node *add(uint8_t last, int rssi, int channel, uint32_t akms = IEEE80211_AKM_PSK, uint32_t caps = 0, bool same = true) {
    ieee80211_node n = {{2, 0, 0, 0, 0, last}, rssi, channel, akms, 8, caps, 0, 0, 0, 0, same};
    ic.ic_tree.push_back(n);
    return &ic.ic_tree.back();
}
static ieee80211_node *start(uint32_t akms = IEEE80211_AKM_PSK, uint32_t flags = 0) {
    ic = ieee80211com(); controller.calls.clear(); gSent.clear(); gTimers = gEvents = 0;
    ic.ic_if = {LINK_STATE_UP, &controller};
    ic.ic_state = IEEE80211_S_RUN; ic.ic_flags = IEEE80211_F_RSNON; ic.ic_roam.enabled = true;
    ic.ic_event_handler = [](ieee80211com *, int code, void *) { assert(code == IEEE80211_EVT_ROAMED); ++gEvents; };
    bss = {{2, 0, 0, 0, 0, 1}, 40, 36, akms, 8, 0x80, flags, 0, 1, 1, true};
    ic.ic_bss = &bss;
    return add(1, 40, 36, akms, 0x80);
}
static int request(uint8_t mode, std::vector<uint8_t> list = {}) {
    std::vector<uint8_t> f = {10, 7, 5, mode, 0, 0, 1};
    f.insert(f.end(), list.begin(), list.end());
    return ieee80211_roam_action(&ic, f.data(), f.size(), &bss);
}

int main() {
    // on its own: only a clearly stronger one of the same network
    ieee80211_node *current = start(), *near = add(2, 47, 40);
    add(3, 70, 40, IEEE80211_AKM_PSK, 0, false);
    assert(choose(&ic, current) == current);
    near->ni_rssi = 48;
    assert(choose(&ic, current) == near && gSent.empty());
    near->ni_fails = 1;
    assert(choose(&ic, current) == current);

    // asked: one search, one answer that names the target
    current = start(); near = add(2, 35, 40); add(3, 39, 44);
    std::vector<uint8_t> list = {52, 16, 2, 0, 0, 0, 0, 2, 0, 0, 0, 0, 128, 40, 9, 3, 1, 200};
    assert(request(3, list) && ic.ic_roam.asked && gTimers == 1 && request(3, list) && gTimers == 1);
    ieee80211_roam_prepare(&ic);
    assert(ic.ic_roam.narrow && ic.ic_roam.knows(40) && ic.ic_roam.knows(36) && !ic.ic_roam.knows(44));
    assert(choose(&ic, current) == near && gSent.size() == 1 && gSent[0].category == 10 && gSent[0].action == 8 &&
           gSent[0].arg == 0 && gSent[0].target[5] == 2 && !ic.ic_roam.asked && !ic.ic_roam.narrow);
    // a neighbor report that arrives while the request is being answered doesn't replace its list
    current = start(); near = add(2, 35, 40); add(3, 39, 44);
    assert(request(3, list));
    ic.ic_roam.token = 6;
    const uint8_t late[] = {5, 5, 6, 52, 13, 2, 0, 0, 0, 0, 3, 0, 0, 0, 0, 128, 44, 9};
    assert(ieee80211_roam_action(&ic, late, sizeof(late), &bss) && ic.ic_roam.reports == 1 && !ic.ic_roam.knows(44));
    assert(choose(&ic, current) == near && gSent.size() == 1 && gSent[0].arg == 0 && gSent[0].target[5] == 2);
    // the listed one can't be heard: all channels next, and then the answer is no
    current = start();
    assert(request(3, list));
    ieee80211_roam_prepare(&ic);
    assert(choose(&ic, current) == current && ic.ic_roam.asked && gSent.empty());
    ieee80211_roam_prepare(&ic);
    assert(!ic.ic_roam.narrow && choose(&ic, current) == current && gSent.size() == 1 && gSent[0].arg == 7);
    // asked again and again: no more searches for 10 seconds, except before a disconnection
    gNow += 5; assert(request(0) && gSent.size() == 2 && gSent[1].arg == 7 && gTimers == 1);
    assert(request(4) && gTimers == 2);

    // never to weaker protection
    current = start(IEEE80211_AKM_SAE, IEEE80211_NODE_MFP);
    add(2, 90, 40, IEEE80211_AKM_PSK, 0x80); add(4, 90, 40, IEEE80211_AKM_SAE, 0);
    assert(choose(&ic, current) == current);
    near = add(5, 60, 40, IEEE80211_AKM_SAE | IEEE80211_AKM_PSK, 0x80);
    assert(choose(&ic, current) == near);

    // off, without a password, or from another access point: nothing
    start(); ic.ic_roam.enabled = false; assert(!request(4) && !ieee80211_roam_ready(&ic));
    start(IEEE80211_AKM_8021X); assert(!request(4));
    start(); ieee80211_node stranger = bss; const uint8_t frame[] = {10, 7, 5, 4, 0, 0, 1};
    assert(!ieee80211_roam_action(&ic, frame, sizeof(frame), &stranger));

    // a move that works: macOS sees no link change, one event, and the new neighbors are asked for
    start();
    ic.ic_roam.add(149); ic.ic_roam.holdLink = true;
    entering(&ic, IEEE80211_S_AUTH); entering(&ic, IEEE80211_S_ASSOC);
    ieee80211_set_link_state(&ic, LINK_STATE_UP);
    assert(!gEvents);                                     // not before the handshake
    entering(&ic, IEEE80211_S_RUN);
    ieee80211_set_link_state(&ic, LINK_STATE_UP);
    assert(gEvents == 1 && controller.calls.empty() && !ic.ic_roam.holdLink && !ic.ic_roam.knows(149));
    assert(gSent.size() == 1 && gSent[0].category == 5 && gSent[0].action == 4 && gSent[0].arg == ic.ic_roam.token);
    ieee80211_set_link_state(&ic, LINK_STATE_UP);         // a rekey
    assert(gEvents == 1 && gSent.size() == 1);
    const uint8_t report[] = {5, 5, ic.ic_roam.token, 52, 13, 2, 0, 0, 0, 0, 7, 0, 0, 0, 0, 128, 157, 9};
    assert(ieee80211_roam_action(&ic, report, sizeof(report), &bss) && ic.ic_roam.knows(157) && ic.ic_roam.reports == 1);
    // one that fails: the link is reported as lost, once
    start(); ic.ic_roam.holdLink = true;
    entering(&ic, IEEE80211_S_AUTH);
    assert(controller.calls.empty());
    entering(&ic, IEEE80211_S_SCAN);
    assert(controller.calls.size() == 1 && controller.calls[0] == kIONetworkLinkValid && !gEvents);
    // without a move the link is reported as before
    start(); entering(&ic, IEEE80211_S_AUTH);
    assert(controller.calls.size() == 1);
    puts("roaming in net80211: passed (host only)");
}
"""
names = ("ieee80211_roam_ready", "ieee80211_roam_prepare", "ieee80211_roam_answer", "ieee80211_roam_select",
         "ieee80211_roam_action")
functions = "\n".join(function(node, n) for n in names) + "static " + function(node, "ieee80211_roam_linked") + \
    function(proto, "ieee80211_set_link_state")
code = program.replace("// FUNCTIONS", functions).replace("// NEWSTATE", state).replace("// CHOICE", choice)
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-roam-") as directory:
    src, out = Path(directory) / "test.cpp", Path(directory) / "test"
    src.write_text(code)
    for flags in ([], ["-DITL_RUST", str(root / "ForbiddenCoreRust/target/obj/itl_core.o")]):
        subprocess.run(["xcrun", "clang++", "-std=c++14", "-w", "-I" + str(root / "include"), "-fsanitize=address,undefined",
                        str(src), *flags, "-o", str(out)], check=True)
        subprocess.run([str(out)], check=True)
