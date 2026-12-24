#!/usr/bin/env python3
"""the Wi-Fi station and AirDrop together on the MLD commands. Production functions of ItlIwx.cpp
against a firmware that stops at anything out of order: a link without its MAC, a station without its link, a PHY context
that changes under an active link, a station removed before its queues, sessions and keys. Then the same join on the older
commands, where none of this may appear."""
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()


def function(name, head=r"(?:int|void) ItlIwx::\n"):
    match = re.search(r"^" + head + name + r"\([^;{]*\)\n\{.*?^\}\n", source, re.M | re.S)
    assert match, name
    return match.group(0)


statics = source[source.index("static iwx_mld_awdl::State awdlMld;"):source.index("// With promiscuous receive (or a filter state")]
phy = function("iwx_phy_ctxt_cmd_v3")
phy = phy[phy.index("    int err = 0;\n    // A PHY context can't change"):]
rm_sta = function("iwx_rm_sta_cmd")

program = r"""
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>
#include "iwx_fw77.h"
#include "iwx_mld_awdl.h"
#include <ItlTlcRates.hpp>
#include <ItlAmpdu.hpp>
#define nitems(a) int(sizeof(a) / sizeof((a)[0]))
#define isset(a, i) ((a)[(i) / 8] & 1 << (i) % 8)
#define htole16(x) uint16_t(x)
#define htole32(x) uint32_t(x)
#define htole64(x) uint64_t(x)
#define le16toh(x) uint16_t(x)
#define le32toh(x) uint32_t(x)
#define le64toh(x) uint64_t(x)
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define XYLog(...) ((void)0)
#define DEVNAME(sc) ""
#define IEEE80211_ADDR_COPY(d, s) memcpy(d, s, 6)
#define u8_get_bits(v, m) uint8_t((v) & (m))
#define task_add(q, t) (++restarts)
static int restarts;
static void itlFwNoteRestart(unsigned) {}
typedef uint64_t AbsoluteTime;
typedef int IOReturn;
struct OSObject {};
enum { THREAD_AWAKENED, THREAD_TIMED_OUT, THREAD_UNINT, kSecondScale };
#define clock_interval_to_deadline(a, b, c) ((void)(c))
// CONSTANTS
#define IWX_FW_CMD_VER_UNKNOWN 99
#define IWX_WIDE_ID(g, c) ((g) << 8 | (c))
#define iwx_cmd_id(c, g, v) IWX_WIDE_ID(g, c)
#define IWX_SCD_QUEUE_CFG 0x1d
#define IWX_TX_QUEUE_CFG_ENABLE_QUEUE 1
#define IWX_MAC_CONTEXT_CMD 0x28
#define IWX_BINDING_CONTEXT_CMD 0x2b
#define IWX_ADD_STA 0x18
#define IWX_REMOVE_STA 0x19
#define IWX_PHY_CONTEXT_CMD 0x08
#define IWX_CMD_ASYNC 1
#define IWX_CMD_FAILED_MSK 0x40
#define IWX_CMD_WANT_RESP 2
#define IWX_STATION_ID 0
#define IWX_MONITOR_STA_ID 13
#define IWX_STA_LINK 0
#define IWX_STA_MODE_MODIFY 1
#define IWX_STA_MODIFY_ADD_BA_TID 0x10
#define IWX_STA_MODIFY_REMOVE_BA_TID 0x08
#define IWX_STA_MODIFY_TID_DISABLE_TX 0x02
#define IWX_STA_FLG_DISABLE_TX (1u << 4)
#define IWX_STA_FLG_MIMO_EN_MSK (1u << 28)
#define IWX_STA_FLG_MAX_AGG_SIZE_SHIFT 19
#define IWX_STA_FLG_MAX_AGG_SIZE_4M (9u << 19)
#define IWX_ADD_STA_SUCCESS 1
#define IWX_ADD_STA_IMMEDIATE_BA_FAILURE 4
#define IWX_ADD_STA_BAID_VALID_MASK 0x8000
#define IWX_ADD_STA_BAID_SHIFT 8
#define IWX_ADD_STA_STATUS_MASK 0xff
#define IWX_FW_CTXT_ACTION_ADD 1
#define IWX_FW_CTXT_ACTION_MODIFY 2
#define IWX_FW_CTXT_ACTION_REMOVE 3
#define IWX_FW_CTXT_INVALID 0xffffffffu
#define IWX_MAX_MACS_IN_BINDING 3
#define IWX_FW_MAC_TYPE_BSS_STA 5
#define IWX_MAC_QOS_FLG_UPDATE_EDCA 1
#define IWX_MAC_PROT_FLG_TGG_PROTECT 8
#define IWX_MAC_PROT_FLG_HT_PROT 0x800000
#define IWX_MAC_PROT_FLG_FAT_PROT 0x1000000
#define IWX_MAC_PROT_FLG_SELF_CTS_EN 0x40000000
#define IWX_HE_BSS_COLOR_DIS 1
#define IWX_HE_MU_EDCA_CW 2
#define IWX_HE_ACK_ENABLED 4
#define IWX_HE_RU_2MHZ_BLOCK 0x4000
#define IWX_MAC_DATA_POLICY_TWT_SUPPORTED 1
#define IWX_MAC_DATA_POLICY_COEX_HIGH_PRIO 32
#define IEEE80211_HE_MAC_CAP0_TWT_REQ 2
#define IEEE80211_HE_MAC_CAP0_TWT_RES 4
#define IEEE80211_F_RSNON 0x200000
#define IEEE80211_NODE_QOS 16
#define IWX_PHY_BAND_5 0
#define IWX_PHY_VHT_CHANNEL_MODE20 0
#define IWX_FLAG_MAC_ACTIVE 1
#define IWX_FLAG_BINDING_ACTIVE 2
#define IWX_FLAG_STA_ACTIVE 4
#define IWX_FLAG_HW_ERR 8
#define IEEE80211_M_STA 1
#define IEEE80211_M_MONITOR 2
#define IEEE80211_NODE_HT 1
#define IEEE80211_NODE_VHT 2
#define IEEE80211_NODE_HE 4
#define IEEE80211_NODE_MFP 8
#define IEEE80211_AMPDU_PARAM_LE 3
#define IEEE80211_AMPDU_PARAM_SS 0x1c
#define IEEE80211_VHTCAP_MAX_A_MPDU_LENGTH_EXPONENT_MASK 0x03800000
#define IEEE80211_VHTCAP_MAX_A_MPDU_LENGTH_EXPONENT_SHIFT 23
#define IEEE80211_HE_MAC_CAP3_MAX_AMPDU_LEN_EXP_MASK 0x18 >> 3
#define IEEE80211_CHAN_WIDTH_40 2
#define IEEE80211_CHAN_WIDTH_80 3
#define IEEE80211_CHAN_WIDTH_160 4
#define IEEE80211_IS_CHAN_2GHZ(c) ((c)->number < 15)
#define container_of(p, t, m) (reinterpret_cast<t *>(reinterpret_cast<char *>(p) - offsetof(t, m)))
struct ieee80211_channel { int number; };
struct RateSet { uint8_t rs_rates[8], rs_nrates; };
struct ieee80211_node {
    uint32_t ni_flags = 0, ni_vhtcaps = 7u << 23; uint16_t ni_associd = 0, ni_intval = 100; uint8_t ni_dtimperiod = 0, ni_rx_nss = 2, ni_ampdu_param = 3, ni_uora = 0; uint32_t ni_htcaps = 3 << 2;
    int ni_port_valid = 0, ni_chw = 0; RateSet ni_rates = {{0x8c, 0x98, 0xb0}, 3}; struct { uint8_t mac_cap_info[6]; } ni_he_cap_elem = {}; uint8_t ni_macaddr[6] = {6, 0, 0, 0, 0, 1};
};
struct ieee80211com { int ic_opmode = IEEE80211_M_STA; uint32_t ic_flags = IEEE80211_F_RSNON; struct { uint8_t mac_cap_info[6] = {2}; } ic_he_cap_elem; uint8_t ic_myaddr[6] = {2, 0, 0, 0, 0, 9}; ieee80211_node *ic_bss; };
struct iwx_phy_ctxt { uint32_t id; ieee80211_channel *channel; };
struct iwx_node { ieee80211_node in_ni; uint32_t in_id = 0, in_color = 0; iwx_phy_ctxt *in_phyctxt = nullptr; uint8_t in_macaddr[6] = {6, 0, 0, 0, 0, 1}, in_tx_ant = 0; };
struct Ac { uint16_t cw_min, cw_max; uint8_t aifsn, fifos_mask; uint16_t edca_txop; };
struct iwx_mac_ctx_cmd { uint32_t id_and_color, action, mac_type; uint8_t node_addr[6]; uint32_t cck_rates, ofdm_rates, protection_flags, cck_short_preamble, short_slot, filter_flags, qos_flags; Ac ac[5]; };
struct Backoff { uint16_t a[4]; };
struct iwx_he_sta_context_cmd { uint32_t flags, htc_flags; uint8_t htc_trig_based_pkt_ext, rand_alloc_ecwmin, rand_alloc_ecwmax, bss_color; uint16_t frame_time_rts_th; Backoff trig_based_txf[4]; uint8_t pkt_ext[2][4][2]; };
struct iwx_binding_cmd { uint32_t action, phy, macs[3]; };
struct iwx_rm_sta_cmd { uint8_t sta_id, reserved[3]; };
struct __attribute__((packed)) iwx_tx_queue_cfg_cmd { uint8_t sta_id, tid; uint16_t flags; uint32_t cb_size; uint64_t byte_cnt_addr, tfdq_addr; };
struct iwx_add_sta_cmd { uint8_t add_modify, sta_id, modify_mask, station_type, add_immediate_ba_tid, remove_immediate_ba_tid, addr[6]; uint16_t add_immediate_ba_ssn, rx_ba_window; uint32_t mac_id_n_color, station_flags, station_flags_msk; };
struct iwx_rx_packet { struct { uint8_t group_id; } hdr; };
struct iwx_host_cmd { uint32_t id = 0; uint16_t len[2] = {}; const void *data[2] = {}; uint32_t flags = 0; iwx_rx_packet *resp_pkt = nullptr; };
struct iwx_fw_cmd_version { uint8_t cmd, group, cmd_ver, notif_ver; };
struct iwx_softc {
    ieee80211com sc_ic; int sc_generation = 1, n_cmd_versions = 0, init_task = 0; uint32_t sc_flags = 0; iwx_fw_cmd_version cmd_versions[8];
    uint8_t sc_enabled_capa[16] = {}; iwx_phy_ctxt sc_phyctxt[3];
    struct { bool wanted, linkPresent, linkActive, timingSet; } sc_mld = {}; IwxFw77::Held sc_fw_held = {};
};
static uint64_t gNow = 10000000;
static uint64_t awdlUptimeUS() { return gNow; }
static bool awdlCoexPromiscLive, awdlCoexPromiscUncertain;
static int awdlCoexOwnWidth = 80;
constexpr uint32_t kAwdlCoexMacId = 1, kAwdlSchedCh6MacId = 3;
constexpr int kAwdlCoexPhyId = 1, kAwdlSchedCh6PhyId = 2;
static bool awdlSchedSpActive, awdlSchedSpAwaitStart;
static uint32_t awdlSchedSpMacId = 1;

struct Gate {
    int commandSleep(void *, AbsoluteTime, int) { return THREAD_AWAKENED; }
    void commandWakeup(void *) {}
    template<class F> int runAction(F, ...) { assert(false); return 0; }
};
struct Loop { bool inGate() { return true; } };

// The firmware. Links: 0 the station's, 1 to 3 AirDrop's.
struct Firmware {
    struct Link { bool there, active; uint32_t mac, phy, bi, dtim; uint8_t addr[6]; };
    struct Station { uint32_t link; uint8_t addr[6]; uint32_t aid; bool paused; };
    std::map<uint32_t, std::vector<uint8_t>> macs;
    std::map<uint32_t, uint32_t> policy;
    iwx_mld_sta_v1 station = {}; uint32_t linkFlags = 0;    // the last commands for the router
    std::map<uint32_t, Link> links;
    std::map<uint32_t, Station> stations;
    std::set<std::pair<unsigned, unsigned>> queues, sessions;
    std::map<uint32_t, int> phys;
    unsigned nextSession = 0, commands = 0, failAt = 0;
    std::vector<uint32_t> old;
    uint32_t answer = 0;
    void phyChange(uint32_t id, int channel) {
        for (auto &l : links)
            if (l.second.active && l.second.phy == id && phys[id] != channel) assert(!"PHY context changed under an active link");
        phys[id] = channel;
    }
    int take(uint32_t id, const uint8_t *d, unsigned length) {
        if (++commands == failAt) return EIO;
        switch (id) {
        case 0x0308: {
            assert(length == 52);
            auto &c = *reinterpret_cast<const iwx_mld_mac_v2 *>(d);
            if (c.action == 1) assert(!macs.count(c.id_and_color)); else assert(macs.count(c.id_and_color));
            if (c.action == 3) { assert(!links.count(c.id_and_color)); macs.erase(c.id_and_color); break; }
            if (c.action == 2 && links.count(c.id_and_color) && links[c.id_and_color].active)
                assert(!memcmp(macs[c.id_and_color].data(), c.local_addr, 6));
            macs[c.id_and_color].assign(c.local_addr, c.local_addr + 6);
            policy[c.id_and_color] = c.client.data_policy;
            assert(!(c.filter_flags & 1));
            break;
        }
        case 0x0309: {
            assert(length == 208);
            auto &c = *reinterpret_cast<const iwx_mld_link_v1 *>(d);
            if (c.action == 1) { assert(!links.count(c.link_id) && macs.count(c.mac_id) && c.phy_id == UINT32_MAX); links[c.link_id] = {true, false, c.mac_id, c.phy_id, 0, 0, {}}; break; }
            assert(links.count(c.link_id));
            Link &l = links[c.link_id];
            if (c.action == 3) {
                assert(!l.active);
                for (auto &s : stations) assert(s.second.link != c.link_id);
                links.erase(c.link_id); break;
            }
            if (l.active) assert(c.phy_id == l.phy);
            if (bool(c.active) != l.active) assert(c.modify_mask & 1);
            if (c.active) {
                assert(phys.count(c.phy_id) && !memcmp(c.local_addr, macs[c.mac_id].data(), 6));
                if (!l.active) assert(c.modify_mask & IWX_MLD_MODIFY_QOS);
            }
            if (c.link_id == 0) linkFlags = c.flags;
            l.active = c.active; l.phy = c.phy_id; memcpy(l.addr, c.local_addr, 6);
            if (c.modify_mask & IWX_MLD_MODIFY_BEACON) { l.bi = c.bi; l.dtim = c.dtim; }
            break;
        }
        case 0x030a: {
            assert(length == 96);
            auto &c = *reinterpret_cast<const iwx_mld_sta_v1 *>(d);
            assert(links.count(c.link_id) && links[c.link_id].active);
            if (stations.count(c.sta_id)) assert(stations[c.sta_id].link == c.link_id && !memcmp(stations[c.sta_id].addr, c.peer_link, 6));
            if (c.sta_id == 0) station = c;
            stations[c.sta_id].link = c.link_id; stations[c.sta_id].aid = c.assoc_id; memcpy(stations[c.sta_id].addr, c.peer_link, 6);
            break;
        }
        case 0x030c: {
            assert(length == 4);
            const uint32_t s = d[0];
            for (auto &q : queues) assert(q.first != s);
            for (auto &b : sessions) assert(b.first != s);
            assert(stations.erase(s) == 1);
            break;
        }
        case 0x030d: assert(length == 8 && stations.count(d[0])); stations[d[0]].paused = d[4]; break;
        case 0x0517: {
            auto &q = *reinterpret_cast<const iwx_mld_txq_cfg_cmd *>(d);
            if (q.operation == 0) { const unsigned s = unsigned(__builtin_ctz(q.u.add.sta_mask)); assert(stations.count(s) && queues.insert({s, q.u.add.tid}).second); }
            else assert(queues.erase({unsigned(__builtin_ctz(q.u.remove.sta_mask)), q.u.remove.tid}) == 1);
            break;
        }
        case 0x0516: {
            auto &b = *reinterpret_cast<const iwx_mld_rx_baid_cfg_cmd *>(d);
            if (b.action == 0) { const unsigned s = unsigned(__builtin_ctz(b.u.alloc.sta_id_mask)); assert(stations.count(s) && sessions.insert({s, b.u.alloc.tid}).second); answer = nextSession++; }
            else assert(sessions.erase({unsigned(__builtin_ctz(b.u.remove.sta_id_mask)), b.u.remove.tid}) == 1);
            break;
        }
        default:
            assert(id < 0x100);    // an older command
            old.push_back(id);
            answer = id == IWX_BINDING_CONTEXT_CMD ? 0 : IWX_ADD_STA_SUCCESS;
        }
        return 0;
    }
} fw;

// API
struct ItlIwx {
    iwx_softc com;
    Gate gate; Loop loop;
    Gate *getMainCommandGate() { return &gate; }
    Loop *getMainWorkLoop() { return &loop; }
    // PROTOTYPES
    void iwx_toggle_tx_ant(iwx_softc *, uint8_t *) {}
    int iwx_flush_sta_tids(iwx_softc *, int, uint16_t) { return 0; }
    int iwx_fw_valid_rx_ant(iwx_softc *) { return 3; }
    int iwx_mimo_enabled(iwx_softc *) { return 1; }
    int awdlSchedSpCancel(iwx_softc *) { awdlSchedSpActive = false; return 0; }
    uint8_t iwx_lookup_cmd_ver(iwx_softc *, uint8_t group, uint8_t cmd) { return group == 3 && cmd == 8 ? 1 : 99; }   // as the firmware 77 lists them
    void iwx_mac_ctxt_cmd_common(iwx_softc *, iwx_node *, iwx_mac_ctx_cmd *c, uint32_t) { c->qos_flags = 1; c->short_slot = 1; }
    int iwx_phy_send_rlc(iwx_softc *, iwx_phy_ctxt *, uint32_t) { return 0; }
    int iwx_send_cmd_status(iwx_softc *sc, iwx_host_cmd *cmd, uint32_t *status) { const int err = iwx_send_cmd(sc, cmd); if (!err) *status = fw.answer; return err; }
    int iwx_send_cmd(iwx_softc *sc, iwx_host_cmd *hcmd) {
        static iwx_rx_packet packet;
        if (hcmd->id == IWX_PHY_CONTEXT_CMD) { if (++fw.commands == fw.failAt) return EIO; const uint32_t *p = static_cast<const uint32_t *>(hcmd->data[0]); fw.phyChange(p[0], int(p[1])); return 0; }
// TRANSLATION
        hcmd->resp_pkt = &packet;
        return fw.take(hcmd->id, static_cast<const uint8_t *>(hcmd->data[0]), hcmd->len[0]);
    }
    int phyContext(iwx_softc *sc, iwx_phy_ctxt *ctxt, uint32_t action);
};
static void iwx_build_he_sta(const ieee80211_node *, iwx_he_sta_context_cmd *he) { memset(he, 0, sizeof(*he)); he->bss_color = 7; }
static bool narrowBlock, itlCoexHighSent;
static void iwx_he_extras(iwx_softc *, const ieee80211_node *, iwx_he_sta_context_cmd *he) { if (narrowBlock) he->flags |= IWX_HE_RU_2MHZ_BLOCK; }
// STATICS
// FUNCTIONS
int ItlIwx::phyContext(iwx_softc *sc, iwx_phy_ctxt *ctxt, uint32_t action)
{
    struct { uint32_t id, channel; struct { int band, width; } ci; uint32_t rxchain_info; } cmd = {ctxt->id, uint32_t(ctxt->channel->number), {ctxt->channel->number < 15, 2}, 0};
    const uint32_t rxChains = 0;
// PHY

static ItlIwx driver;
static iwx_softc &sc = driver.com;
static iwx_node bss;
static ieee80211_channel c36{36}, c149{149}, c44{44}, c6{6}, c1{1};
#define OK(x) do { const int e_ = (x); if (e_) { fprintf(stderr, "%s -> %d\n", #x, e_); abort(); } } while (0)

static void boot(bool mld) {
    const int generation = sc.sc_generation + 1;
    sc = iwx_softc(); sc.sc_generation = generation; fw = Firmware(); bss = iwx_node(); restarts = 0;
    sc.sc_ic.ic_bss = &bss.in_ni;
    for (int bit : {IWX_UCODE_TLV_CAPA_MLD_API_SUPPORT, IWX_UCODE_TLV_CAPA_DYNAMIC_QUOTA, IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD}) sc.sc_enabled_capa[bit / 8] |= 1 << bit % 8;
    const iwx_fw_cmd_version v[] = {{0x16, 5, 2, 0}, {0x17, 5, 3, 0}, {0x18, 5, 1, 0}};
    memcpy(sc.cmd_versions, v, sizeof(v)); sc.n_cmd_versions = 3; sc.sc_mld.wanted = mld;
    for (uint32_t i = 0; i < 3; i++) { sc.sc_phyctxt[i] = {i, &c1}; fw.phys[i] = 1; }
}
static int queue(unsigned station, unsigned tid) {
    const iwx_tx_queue_cfg_cmd cmd = {uint8_t(station), uint8_t(tid), 1, 5, 1, 1};
    iwx_host_cmd h; h.id = IWX_SCD_QUEUE_CFG; h.data[0] = &cmd; h.len[0] = sizeof(cmd); h.flags = IWX_CMD_WANT_RESP;
    return driver.iwx_send_cmd(&sc, &h);
}
static int tune(unsigned id, ieee80211_channel *c) { sc.sc_phyctxt[id].channel = c; return driver.phyContext(&sc, &sc.sc_phyctxt[id], IWX_FW_CTXT_ACTION_MODIFY); }
static int session(unsigned station, unsigned tid, bool start, uint32_t *status) {
    iwx_add_sta_cmd c = {}; c.add_modify = 1; c.sta_id = uint8_t(station); c.modify_mask = start ? 0x10 : 0x08;
    (start ? c.add_immediate_ba_tid : c.remove_immediate_ba_tid) = uint8_t(tid); c.add_immediate_ba_ssn = 5; c.rx_ba_window = 64;
    return driver.iwx_send_cmd_pdu_status(&sc, IWX_ADD_STA, sizeof(c), &c, status);
}
// iwx_auth(), iwx_run() and iwx_deauth() in their order
static int join() {
    int err;
    if ((err = tune(0, &c36))) return err;
    bss.in_phyctxt = &sc.sc_phyctxt[0];
    if ((err = driver.iwx_mld_mac_cmd(&sc, &bss, 1, 0))) return err;
    sc.sc_flags |= IWX_FLAG_MAC_ACTIVE;
    if ((err = driver.iwx_mld_mac_cmd(&sc, &bss, 2, 0))) return err;
    if ((err = driver.iwx_mld_link_cmd(&sc, &bss, 1))) return err;
    sc.sc_flags |= IWX_FLAG_BINDING_ACTIVE;
    if ((err = driver.iwx_mld_sta_cmd(&sc, &bss, 0))) return err;
    return queue(0, 15);
}
static int run() {
    int err;
    bss.in_ni.ni_flags = IEEE80211_NODE_HT | IEEE80211_NODE_VHT | IEEE80211_NODE_HE; bss.in_ni.ni_associd = 0xc001; bss.in_ni.ni_dtimperiod = 3;
    if ((err = tune(0, &c36))) return err;      // wider now, the same channel
    if ((err = driver.iwx_mld_mac_cmd(&sc, &bss, 2, 1))) return err;
    return driver.iwx_mld_sta_cmd(&sc, &bss, 1);
}
static int leave() {
    int err;
    if ((err = driver.iwx_rm_sta_cmd(&sc, &bss))) return err;
    if ((err = driver.iwx_mld_link_cmd(&sc, &bss, 3))) return err;
    sc.sc_flags &= ~IWX_FLAG_BINDING_ACTIVE;
    if ((err = driver.iwx_mld_mac_cmd(&sc, &bss, 3, 0))) return err;
    sc.sc_flags &= ~IWX_FLAG_MAC_ACTIVE;
    return tune(0, &c1);
}
static int oldMac(uint32_t id, uint32_t action, uint32_t type) {
    iwx_mac_ctx_cmd c = {}; c.id_and_color = id; c.action = action; c.mac_type = type; c.node_addr[0] = 2; c.node_addr[5] = uint8_t(id); c.ofdm_rates = 0x15;
    return driver.iwx_send_cmd_pdu(&sc, IWX_MAC_CONTEXT_CMD, 0, sizeof(c), &c);
}
static int bind(uint32_t phy, uint32_t action, uint32_t a, uint32_t b = IWX_FW_CTXT_INVALID) {
    iwx_binding_cmd c = {action, phy, {a, b, IWX_FW_CTXT_INVALID}}; uint32_t status = 9;
    const int err = driver.iwx_send_cmd_pdu_status(&sc, IWX_BINDING_CONTEXT_CMD, sizeof(c), &c, &status);
    return err ? err : int(status);
}
static int addStation(unsigned id, uint32_t mac, bool peer) {
    iwx_add_sta_cmd c = {}; c.sta_id = uint8_t(id); c.mac_id_n_color = mac; c.station_type = peer ? IWX_STA_LINK : 1; c.addr[0] = 8; uint32_t status = 0;
    const int err = driver.iwx_send_cmd_pdu_status(&sc, IWX_ADD_STA, sizeof(c), &c, &status);
    return err ? err : status != IWX_ADD_STA_SUCCESS;
}
static int removeStation(unsigned id) { const iwx_rm_sta_cmd r = {uint8_t(id), {}}; return driver.iwx_send_cmd_pdu(&sc, IWX_REMOVE_STA, 0, sizeof(r), &r); }

int main() {
    uint32_t status = 0;
    boot(true);
    assert(iwx_mld_api(&sc));
    // two scans, the address changed between them, then the join
    OK(driver.iwx_mld_scan_link(&sc, 0)); OK(driver.iwx_mld_scan_link(&sc, 0));
    assert(fw.links.size() == 1 && !fw.links[0].active);
    sc.sc_ic.ic_myaddr[5] = 0x44;
    OK(join());
    assert(fw.links[0].active && fw.links[0].phy == 0 && fw.links[0].addr[5] == 0x44 && fw.links[0].bi == 0);
    OK(run());
    assert(fw.links[0].bi == 100 && fw.links[0].dtim == 300 && fw.stations[0].aid == 1);   // the association ID without its two top bits
    // TWT only with a router that knows it; priority over Bluetooth until the keys are in, where the firmware has that
    ieee80211_node &ni = bss.in_ni;
    assert(fw.policy[0] == 0 && fw.station.sp_length == 0 && !fw.station.mimo_protection && !fw.linkFlags);
    ni.ni_he_cap_elem.mac_cap_info[0] = 4; ni.ni_flags |= IEEE80211_NODE_QOS; ni.ni_htcaps = 1 << 2; ni.ni_uora = 0x2a; narrowBlock = true;
    sc.sc_enabled_capa[IWX_UCODE_TLV_CAPA_COEX_HIGH_PRIO / 8] |= 1 << IWX_UCODE_TLV_CAPA_COEX_HIGH_PRIO % 8;
    OK(driver.iwx_mld_mac_cmd(&sc, &bss, 2, 1)); assert(fw.policy[0] == 0x21 && itlCoexHighSent);
    ni.ni_port_valid = 1;
    OK(driver.iwx_mld_mac_cmd(&sc, &bss, 2, 1)); assert(fw.policy[0] == 1 && !itlCoexHighSent);
    OK(driver.iwx_mld_mac_cmd(&sc, &bss, 2, 0)); assert(fw.policy[0] == 0);
    OK(driver.iwx_mld_link_cmd(&sc, &bss, 2)); assert(fw.linkFlags == 4);
    OK(driver.iwx_mld_sta_cmd(&sc, &bss, 1));
    assert(fw.station.sp_length == 128 && !fw.station.uapsd && fw.station.mimo_protection == 1 && fw.station.trig_alloc == 1);
    narrowBlock = false;
    OK(driver.iwx_mld_scan_link(&sc, 1));                       // a background scan adds nothing
    OK(queue(0, 0)); OK(session(0, 0, true, &status)); assert(status & IWX_ADD_STA_BAID_VALID_MASK);

    // AirDrop beside it: listener on 149, a peer with a session and two queues, channel 6, a move, sharing the router's channel
    OK(tune(1, &c149)); OK(oldMac(1, 1, 2)); OK(bind(1, 1, 1)); OK(addStation(13, 1, false)); OK(queue(13, 15));
    assert(fw.links[1].active && fw.links[1].phy == 1);
    OK(addStation(3, 1, true)); OK(session(3, 0, true, &status)); OK(queue(3, 0)); OK(queue(3, 6));
    assert(awdlMld.staTids[3] == 1 && !sc.sc_fw_held.sessions[3]);
    driver.awdlMldBssidStep(&sc); assert(awdlMld.bssid);
    OK(tune(2, &c6)); OK(oldMac(3, 1, 6)); OK(bind(2, 1, 3)); OK(addStation(4, 3, false)); OK(queue(4, 15));
    awdlSchedSpActive = true;
    OK(tune(1, &c44));                                         // the link lets go, and comes back
    assert(!awdlSchedSpActive && fw.links[1].active && fw.phys[1] == 44 && fw.links[0].active);
    OK(bind(1, 3, IWX_FW_CTXT_INVALID)); OK(bind(0, 2, 0, 1)); assert(fw.links[1].phy == 0 && fw.links[0].active);
    OK(tune(0, &c36));                                         // a width change of the shared context
    assert(fw.links[1].active && fw.links[0].active);
    OK(bind(0, 2, 0)); OK(bind(1, 1, 1));
    iwx_add_sta_cmd pause = {}; pause.add_modify = 1; pause.sta_id = 3; pause.station_flags = pause.station_flags_msk = IWX_STA_FLG_DISABLE_TX;
    OK(driver.iwx_send_cmd_pdu(&sc, IWX_ADD_STA, IWX_CMD_ASYNC, sizeof(pause), &pause)); assert(fw.stations[3].paused);
    gNow += 4000000; driver.awdlMldBssidStep(&sc); assert(!awdlMld.bssid);

    // the peer, then all of AirDrop, then the network; and all of it once more
    OK(removeStation(3)); assert(fw.sessions.size() == 1 && fw.queues.size() == 4);
    OK(removeStation(4)); OK(bind(2, 3, IWX_FW_CTXT_INVALID)); OK(oldMac(3, 3, 6));
    OK(removeStation(13)); OK(bind(1, 3, IWX_FW_CTXT_INVALID)); OK(oldMac(1, 3, 2));
    OK(session(0, 0, false, &status));
    OK(leave());
    assert(fw.macs.empty() && fw.links.empty() && fw.stations.empty() && fw.queues.empty() && fw.sessions.empty() && fw.old.empty());
    OK(driver.iwx_mld_scan_link(&sc, 0)); OK(join()); OK(run());

    // following the router to another channel: the station's link lets go of the PHY context first
    OK(driver.iwx_mld_link_release(&sc, &bss)); assert(!fw.links[0].active && fw.stations.count(0));
    OK(tune(0, &c149)); OK(driver.iwx_mld_link_cmd(&sc, &bss, 1)); OK(driver.iwx_mld_link_cmd(&sc, &bss, 2));
    assert(fw.links[0].active && fw.phys[0] == 149 && fw.links[0].bi == 100);
    // sessions left open end with their station
    OK(session(0, 5, true, &status)); OK(leave());

    // a command that fails in the middle of a join leaves something that can be taken down or asks for a restart
    for (unsigned n = 1; n < 12; n++) {
        boot(true);
        fw.failAt = n;
        const int err = driver.iwx_mld_scan_link(&sc, 0) ?: join();
        fw.failAt = 0;
        if (err && (sc.sc_flags & IWX_FLAG_MAC_ACTIVE) && !restarts) {
            if (sc.sc_flags & IWX_FLAG_STA_ACTIVE) OK(driver.iwx_rm_sta_cmd(&sc, &bss));
            OK(driver.iwx_mld_mac_cmd(&sc, &bss, 3, 0));
            assert(fw.macs.empty() && fw.links.empty() && fw.stations.empty());
        }
    }

    // without the flag, or with firmware 68: the older commands, unchanged
    boot(false);
    assert(!iwx_mld_api(&sc));
    fw.stations[0] = {}; 
    OK(oldMac(1, 1, 2)); OK(bind(1, 1, 1)); OK(addStation(3, 1, true)); OK(removeStation(3)); OK(driver.iwx_mld_link_release(&sc, &bss));
    assert((fw.old == std::vector<uint32_t>{0x28, 0x2b, 0x18, 0x19}));
    boot(true); sc.n_cmd_versions = 0; assert(!iwx_mld_api(&sc));
    puts("the station and AirDrop on the MLD commands: passed (host only)");
}
"""
reg = (root / "itlwm/hal_iwx/if_iwxreg.h").read_text()
constants = "\n".join(re.findall(r"^#define IWX_(?:MLD_\w+_CMD|MAC_CONF_GROUP|DATA_PATH_GROUP|LONG_GROUP|UCODE_TLV_CAPA_(?:MLD_API_SUPPORT|"
                                 r"STA_EXP_MFP_SUPPORT|DYNAMIC_QUOTA|COEX_HIGH_PRIO|SESSION_PROT_CMD))\s.*$", reg, re.M))
members = ["iwx_mld_send_mac", "iwx_mld_mac_cmd", "iwx_mld_link_cmd", "iwx_mld_link_release", "iwx_mld_sta_cmd", "iwx_mld_scan_link",
           "awdlMldLock", "awdlMldUnlock", "awdlMldSend", "awdlMldCommand", "awdlMldBssidStep", "iwx_fw_queue_remove",
           "iwx_fw_station_release", "iwx_send_cmd_pdu", "iwx_send_cmd_pdu_status"]
prototypes = "\n    ".join(re.search(r"^ +(?:int|void) +" + n + r"\([^;]*\);", (root / "itlwm/hal_iwx/ItlIwx.hpp").read_text(), re.M).group(0).strip()
                           for n in members + ["iwx_rm_sta_cmd"])
send = function("iwx_send_cmd")
translation = send[send.index("    if (hcmd->id == IWX_SCD_QUEUE_CFG &&"):send.index("    struct iwx_tx_ring *ring")]
api = function("iwx_data_path_cmd", r"static bool\n") + function("iwx_mld_api", r"static bool\n")
helpers = function("iwx_data_policy", r"static uint32_t\n") + source[source.index("// What a PHY context is tuned to, as a link needs to know it."):source.index("// One of the older context and station commands, from AWDL's code.")]
start = source.index("static ItlAmpdu::Limits iwx_ampdu_limits(")
helpers += source[start:source.index("\n}\n", start) + 3]
order = [n for n in members if n not in ("iwx_send_cmd_pdu", "iwx_send_cmd_pdu_status")]
code = program.replace("// CONSTANTS", constants).replace("// PROTOTYPES", prototypes).replace("// TRANSLATION", translation) \
    .replace("// API", api).replace("// STATICS", statics + helpers) \
    .replace("// FUNCTIONS", "\n".join(function(n) for n in order + ["iwx_send_cmd_pdu", "iwx_send_cmd_pdu_status"]) + rm_sta) \
    .replace("// PHY\n", phy)
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-mld-") as directory:
    src, out = Path(directory) / "test.cpp", Path(directory) / "test"
    src.write_text(code)
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-w", "-I" + str(root / "itlwm/hal_iwx"), "-I" + str(root / "include"),
                    "-fsanitize=address,undefined", "-fno-sanitize=alignment", str(src), "-o", str(out)], check=True)
    subprocess.run([str(out)], check=True)
