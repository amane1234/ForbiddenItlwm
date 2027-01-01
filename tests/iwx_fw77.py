#!/usr/bin/env python3
"""Firmware 77: the driver's old commands arrive as the ones that firmware has, and everything a station had
in the firmware ends before the station. Production code of ItlIwx.cpp against a firmware that keeps count, under ASan;
and with firmware 68 not a byte changes."""
from pathlib import Path
import re
import struct
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()


def function(name, kind="ItlIwx"):
    pattern = (r"^(?:int|void) ItlIwx::\n" if kind == "ItlIwx" else r"^static bool\n") + name + r"\([^;{]*\)\n\{.*?^\}\n"
    match = re.search(pattern, source, re.M | re.S)
    assert match, name
    return match.group(0)


def versions(name):
    """The command versions a firmware file names, by group and command"""
    image, at, out = (root / "itlwm/firmware" / name).read_bytes(), 88, {}
    while at + 8 <= len(image):
        kind, size = struct.unpack_from("<II", image, at)
        if kind == 48:
            for i in range(at + 8, at + 8 + size - 3, 4):
                out[image[i + 1], image[i]] = image[i + 2]
        at += 8 + (size + 3 & ~3)
    return out


old, new = versions("iwlwifi-cc-a0-68.ucode"), versions("iwlwifi-cc-a0-77.ucode")
# The AX201 of Comet Lake boards: other files, the same commands in the same versions
assert versions("iwlwifi-QuZ-a0-hr-b0-68.ucode") == old and versions("iwlwifi-QuZ-a0-hr-b0-77.ucode") == new
assert old[4, 0x05] == new[4, 0x05] == 4   # the power corrections per region (ItlSar.hpp)
for name in re.findall(r'"(iwlwifi-[\w-]+\.ucode)"', (root / "itlwm/hal_iwx/iwx_fw77.h").read_text()):
    assert (root / "itlwm/firmware" / name).exists(), name
# What the driver sends, and that both files take it in a version the driver has. (group, command): versions
known = {(1, 0x18): {12}, (1, 0x1c): {9}, (1, 0x28): {5}, (1, 0x2b): {2}, (1, 0x08): {3, 4}, (1, 0x0c): {5}, (1, 0x0d): {14, 15},
         (1, 0x9f): {5}, (1, 0x77): {6}, (1, 0x9b): {6}, (5, 0x07): {2}, (5, 0x0f): {3, 4}, (3, 0x05): {1}, (5, 0x08): {2}}
for key, allowed in known.items():
    assert old[key] in allowed and new[key] in allowed, (key, old[key], new[key])
data_path = {key: new.get(key) for key in ((5, 0x16), (5, 0x17), (5, 0x18))}
assert data_path == {(5, 0x16): 2, (5, 0x17): 3, (5, 0x18): 1} and not any(key in old for key in data_path)
assert (1, 0x1d) in old and (1, 0x1d) not in new

# Every command that is sent has a case in iwx_rx_pkt(): one without it is "unhandled", never completes, and its sender
# gives up after a second. One whose answer is read is in the group that copies the answer.
switch = source[source.index("            case IWX_REPLY_RX_PHY_CMD:"):source.index('unhandled firmware response')]
cases = set(re.findall(r"case (?:IWX_WIDE_ID\(\s*IWX_\w+,\s*)?(IWX_\w+)\)?:", switch))
copied = re.search(r"((?:^ +(?:case .*?:|//.*|IWX_\w+\):)\n)+) +case IWX_SCD_QUEUE_CFG: \{", switch, re.M).group(1)
identifier = r"(?:IWX_WIDE_ID|iwx_cmd_id)\(([^()]*)\)|(IWX_\w+)"
sent, answered = set(), {"IWX_ADD_STA", "IWX_MLD_RX_BAID_CONFIG", "IWX_MLD_SCD_QUEUE_CONFIG"}
for match in re.finditer(r"iwx_send_cmd_pdu(?:_status)?\(sc,\s*(?:" + identifier + r")|(?:\.id = |\bcmd_id = |const uint32_t id = |cmd\.id = )(?:"
                         + identifier + ")", source):
    text = next(g for g in match.groups() if g)
    sent.update(n for n in re.findall(r"IWX_\w+", text) if not n.endswith("_GROUP"))
sent = {n for n in sent if not n.startswith(("IWX_FW_", "IWX_TE_", "IWX_INVALID", "IWX_STA_", "IWX_MGMT"))} | \
    ({"IWX_STA_HE_CTXT_CMD"})
assert {"IWX_MLD_SEC_KEY", "IWX_RLC_CONFIG_CMD", "IWX_PHY_CONTEXT_CMD", "IWX_MAC_CONTEXT_CMD", "IWX_REDUCE_TX_POWER_CMD",
        "IWX_PER_CHAIN_LIMIT_OFFSET_CMD"} | answered <= sent, sent
assert sent <= cases, ("commands without a case for their answer", sorted(sent - cases))
assert all(n in copied for n in answered), "answers that are read but not copied"

send = function("iwx_send_cmd")
translation = send[send.index("    if (hcmd->id == IWX_SCD_QUEUE_CFG &&"):send.index("    struct iwx_tx_ring *ring")]

program = r"""
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <set>
#include <vector>
#include "iwx_fw77.h"
#define nitems(a) int(sizeof(a) / sizeof((a)[0]))
#define htole16(x) uint16_t(x)
#define le16toh(x) uint16_t(x)
#define le32toh(x) uint32_t(x)
#define le64toh(x) uint64_t(x)
#define htole64(x) uint64_t(x)
#define XYLog(...) ((void)0)
#define DEVNAME(sc) ""
#define explicit_bzero(p, n) memset(p, 0, n)   // not in every SDK (none in Xcode 16.2's)
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define IWX_WIDE_ID(g, c) ((g) << 8 | (c))
#define IWX_DATA_PATH_GROUP 5
#define IWX_FW_CMD_VER_UNKNOWN 99
#define IWX_SCD_QUEUE_CFG 0x1d
#define IWX_TX_QUEUE_CFG_ENABLE_QUEUE 1
#define IWX_ADD_STA 0x18
#define IWX_REMOVE_STA 0x19
#define IWX_ADD_STA_KEY 0x17
#define IWX_STATION_ID 0
#define IWX_STA_MODIFY_ADD_BA_TID 0x10
#define IWX_STA_MODIFY_REMOVE_BA_TID 0x08
#define IWX_CMD_ASYNC 1
#define IWX_CMD_FAILED_MSK 0x40
#define IWX_STA_KEY_FLG_CCM 2
#define IWX_STA_KEY_FLG_WEP_KEY_MAP 8
#define IWX_STA_KEY_FLG_KEYID_POS 8
#define IWX_STA_KEY_FLG_KEYID_MSK 0x300
#define IWX_STA_KEY_MULTICAST 0x4000
#define IWX_STA_KEY_MFP 0x8000
#define IWX_STA_KEY_NOT_VALID 0x800
#define IWX_STA_KEY_FLG_NO_ENC 0
#define IEEE80211_CIPHER_CCMP 8
#define IEEE80211_KEY_GROUP 1
#define IEEE80211_NODE_MFP 1
#define container_of(p, t, m) (reinterpret_cast<t *>(reinterpret_cast<char *>(p) - offsetof(t, m)))
struct __attribute__((packed)) iwx_tx_queue_cfg_cmd { uint8_t sta_id, tid; uint16_t flags; uint32_t cb_size; uint64_t byte_cnt_addr, tfdq_addr; };
struct iwx_rm_sta_cmd { uint8_t sta_id, reserved[3]; };
struct iwx_add_sta_cmd { uint8_t add_modify, sta_id, modify_mask, add_immediate_ba_tid, remove_immediate_ba_tid; uint16_t add_immediate_ba_ssn, rx_ba_window; };
struct iwx_add_sta_key_cmd { struct { uint8_t sta_id, key_offset; uint16_t key_flags; uint8_t key[32]; } common; uint64_t transmit_seq_cnt; };
struct iwx_rx_packet { struct { uint8_t group_id; } hdr; };
struct iwx_host_cmd { uint32_t id = 0; uint16_t len[2] = {}; const void *data[2] = {}; uint32_t flags = 0; iwx_rx_packet *resp_pkt = nullptr; };
struct iwx_fw_cmd_version { uint8_t cmd, group, cmd_ver, notif_ver; };
struct ieee80211_key { unsigned k_cipher = IEEE80211_CIPHER_CCMP, k_flags = 0; int k_len = 16; uint8_t k_id = 0, k_key[32] = {}; uint64_t k_tsc = 0; };
struct ieee80211_node { uint32_t ni_flags = 0; };
struct ieee80211com { void *ic_softc; };
static int ieee80211_set_key(ieee80211com *, ieee80211_node *, ieee80211_key *) { return 77; }
static void ieee80211_delete_key(ieee80211com *, ieee80211_node *, ieee80211_key *) {}
struct iwx_softc {
    ieee80211com sc_ic; int sc_generation = 1, n_cmd_versions = 0; iwx_fw_cmd_version cmd_versions[8];
    IwxFw77::Held sc_fw_held = {};
    struct { bool wanted; IwxFw77::Trial trial; } sc_mld = {};
    const char *sc_fwname = nullptr; struct { int fw_status; } sc_fw = {};
    struct Tag { void setProperty(const char *, const char *) {} } tag, *sc_pcitag = &tag;
};
#define IWX_FW_STATUS_NONE 0
static uint32_t itlFwFaultRestarts;
// STEP_BACK

// The firmware: what it was told, and what it holds. It stops (fault) where the real one asserts.
struct Firmware {
    std::set<std::pair<unsigned, unsigned>> queues, keys;   // station, TID; station 0's key number and group bit
    std::map<std::pair<unsigned, unsigned>, unsigned> sessions;
    std::set<unsigned> stations{0, 3, 13};
    std::vector<uint32_t> seen;
    unsigned nextSession = 3;
    uint32_t refuse = 0;     // this command fails
    int error = EIO;
    bool deny = false;       // the firmware answers a queue command with a failure
    std::function<void()> meanwhile;   // what else runs while a command waits in the gate
} fw;
static unsigned bitOf(uint32_t mask) { assert(mask && !(mask & (mask - 1))); return unsigned(__builtin_ctz(mask)); }

struct ItlIwx {
    iwx_softc com;
    int iwx_send_cmd(iwx_softc *, iwx_host_cmd *);
    int iwx_fw_queue_remove(iwx_softc *, unsigned, unsigned, bool);
    int iwx_fw_station_release(iwx_softc *, unsigned);
    int iwx_send_cmd_pdu(iwx_softc *, uint32_t, uint32_t, uint16_t, const void *);
    int iwx_send_cmd_pdu_status(iwx_softc *, uint32_t, uint16_t, const void *, uint32_t *);
    static int iwx_set_key(ieee80211com *, ieee80211_node *, ieee80211_key *);
    static void iwx_delete_key(ieee80211com *, ieee80211_node *, ieee80211_key *);
    int awdlMldCommand(iwx_softc *, uint32_t, uint32_t, uint16_t, const void *, uint32_t *) { assert(false); return 0; }
    int iwx_flush_sta_tids(iwx_softc *, int, uint16_t) { fw.seen.push_back(0x1e); return 0; }
    uint32_t answer = 0;
    int iwx_send_cmd_status(iwx_softc *sc, iwx_host_cmd *cmd, uint32_t *status) {
        const int err = iwx_send_cmd(sc, cmd);
        if (!err) *status = answer;
        return err;
    }
    // The command reaches the firmware at once; its sender hears of it later, after `meanwhile`.
    int transport(iwx_softc *sc, iwx_host_cmd *cmd) {
        const int err = take(sc, cmd);
        const uint32_t mine = answer;
        if (fw.meanwhile) { auto run = fw.meanwhile; fw.meanwhile = nullptr; run(); }
        answer = mine;
        return err;
    }
    int take(iwx_softc *, iwx_host_cmd *cmd) {
        static iwx_rx_packet packet;
        packet.hdr.group_id = uint8_t(cmd->id >> 8 | (fw.deny ? IWX_CMD_FAILED_MSK : 0));
        fw.seen.push_back(cmd->id);
        if (fw.refuse && cmd->id == fw.refuse) return fw.error;
        const uint8_t *d = static_cast<const uint8_t *>(cmd->data[0]);
        switch (cmd->id) {
        case 0x0517: {
            assert(cmd->len[0] == 36);
            const auto *q = reinterpret_cast<const iwx_mld_txq_cfg_cmd *>(d);
            cmd->resp_pkt = &packet;
            if (fw.deny) return 0;
            if (q->operation == 0) {
                const auto who = std::make_pair(bitOf(q->u.add.sta_mask), unsigned(q->u.add.tid));
                assert(fw.stations.count(who.first) && fw.queues.insert(who).second);   // a second queue for one TID is an assert
                assert(q->u.add.flags == 0 && q->u.add.cb_size == 5 && q->u.add.bc_dram_addr == 0x1122334455ULL && q->u.add.tfdq_dram_addr == 0x66778899aaULL);
            } else {
                assert(q->operation == 1 && fw.queues.erase({bitOf(q->u.remove.sta_mask), q->u.remove.tid}) == 1);
            }
            return 0;
        }
        case 0x0516: {
            assert(cmd->len[0] == 16);
            const auto *b = reinterpret_cast<const iwx_mld_rx_baid_cfg_cmd *>(d);
            if (b->action == 0) {
                const auto who = std::make_pair(bitOf(b->u.alloc.sta_id_mask), unsigned(b->u.alloc.tid));
                assert(!fw.sessions.count(who) && b->u.alloc.win_size == 256 && b->u.alloc.ssn == 0xabc);
                answer = fw.sessions[who] = fw.nextSession;
            } else {
                assert(b->action == 2 && fw.sessions.erase({bitOf(b->u.remove.sta_id_mask), b->u.remove.tid}) == 1);
                answer = 0;
            }
            return 0;
        }
        case 0x0518: {
            assert(cmd->len[0] == 80);
            const auto *k = reinterpret_cast<const iwx_mld_sec_key_cmd *>(d);
            if (k->action == 1) {
                assert(k->u.add.sta_mask == 1 && k->u.add.key[0] == 0x5a && k->u.add.key[15] == 0x5b && k->u.add.key[16] == 0);
                assert(fw.keys.insert({k->u.add.key_id, k->u.add.key_flags & 0x40}).second);
            } else {
                assert(k->action == 3 && fw.keys.erase({k->u.remove.key_id, k->u.remove.key_flags & 0x40}) == 1);
            }
            return 0;
        }
        case IWX_REMOVE_STA: {
            const unsigned station = d[0];
            for (auto &q : fw.queues) assert(q.first != station);
            for (auto &s : fw.sessions) assert(s.first.first != station);
            if (station == 0) assert(fw.keys.empty());
            assert(fw.stations.erase(station) == 1);
            return 0;
        }
        }
        answer = 0x8501;   // of firmware 68 to a Block Ack request
        return 0;
    }
};
// DATA_PATH
// not on the MLD commands (tests/iwx_mld_station.py)
static bool awdlMldIsOldCommand(uint32_t) { return true; }
static bool iwx_mld_api(const iwx_softc *) { return false; }
int ItlIwx::iwx_send_cmd(iwx_softc *sc, iwx_host_cmd *hcmd)
{
// TRANSLATION
    return transport(sc, hcmd);
}
// FUNCTIONS

static ItlIwx driver;
static iwx_softc &sc = driver.com;
static void boot(bool version77) {
    sc = iwx_softc(); fw = Firmware();
    sc.sc_ic.ic_softc = &sc;
    const iwx_fw_cmd_version v[] = {{0x18, 1, 12, 0}, {0x16, 5, 2, 0}, {0x17, 5, 3, 0}, {0x18, 5, 1, 0}};
    sc.n_cmd_versions = version77 ? 4 : 1;
    memcpy(sc.cmd_versions, v, sizeof(v));
}
static int queue(unsigned station, unsigned tid, int qid, bool enable = true) {
    const iwx_tx_queue_cfg_cmd cmd = {uint8_t(station), uint8_t(tid), uint16_t(enable), 5, 0x1122334455ULL, 0x66778899aaULL};
    iwx_host_cmd h; h.id = IWX_SCD_QUEUE_CFG; h.data[0] = &cmd; h.len[0] = sizeof(cmd);
    const int err = driver.iwx_send_cmd(&sc, &h);
    return err;
}
static int session(unsigned station, unsigned tid, bool start, uint32_t *status) {
    iwx_add_sta_cmd cmd = {};
    cmd.add_modify = 1; cmd.sta_id = uint8_t(station);
    cmd.modify_mask = start ? IWX_STA_MODIFY_ADD_BA_TID : IWX_STA_MODIFY_REMOVE_BA_TID;
    if (start) { cmd.add_immediate_ba_tid = uint8_t(tid); cmd.add_immediate_ba_ssn = 0xabc; cmd.rx_ba_window = 256; }
    else cmd.remove_immediate_ba_tid = uint8_t(tid);
    *status = 1;
    return driver.iwx_send_cmd_pdu_status(&sc, IWX_ADD_STA, sizeof(cmd), &cmd, status);
}
static int removeStation(unsigned station) {
    const iwx_rm_sta_cmd rm = {uint8_t(station), {}};
    return driver.iwx_send_cmd_pdu(&sc, IWX_REMOVE_STA, 0, sizeof(rm), &rm);
}
static ieee80211_key key(unsigned id, bool group) {
    ieee80211_key k; k.k_id = uint8_t(id); k.k_flags = group; k.k_key[0] = 0x5a; k.k_key[15] = 0x5b; return k;
}

int main() {
    assert(!strcmp(IwxFw77::counterpart("iwlwifi-QuZ-a0-hr-b0-68.ucode", true), "iwlwifi-QuZ-a0-hr-b0-77.ucode"));
    assert(!strcmp(IwxFw77::counterpart("iwlwifi-cc-a0-77.ucode", false), "iwlwifi-cc-a0-68.ucode"));
    assert(!IwxFw77::counterpart("iwlwifi-cc-a0-68.ucode", false) && !IwxFw77::counterpart("iwlwifi-so-a0-gf-a0-68.ucode", true) &&
           !IwxFw77::counterpart(nullptr, true));
    // Steps back: three faults, or six joins of which none worked. A join that worked settles the second for good.
    {
        IwxFw77::Trial t; t.begin(5);
        assert(!t.failed(5) && !t.failed(7) && t.failed(8));
        for (int i = 0; i < 6; i++) assert(!t.failed(5) && t.join());
        assert(!t.join() && t.failed(5));
        t.begin(6);
        assert(!t.failed(8) && t.join() && t.failed(9));
        t.worked = true;
        for (int i = 0; i < 100; i++) assert(t.join());
        assert(!t.failed(8) && t.failed(9));
    }
    // iwx_fw77_step_back(): MLD commands, older commands, firmware 68, and no further
    {
        iwx_softc s = {}; s.sc_fwname = "iwlwifi-QuZ-a0-hr-b0-77.ucode"; s.sc_mld.wanted = true; s.sc_mld.trial.begin(0);
        itlFwFaultRestarts = 2; iwx_fw77_step_back(&s); assert(s.sc_mld.wanted);
        itlFwFaultRestarts = 3; iwx_fw77_step_back(&s); assert(!s.sc_mld.wanted && strstr(s.sc_fwname, "77"));
        iwx_fw77_step_back(&s); assert(strstr(s.sc_fwname, "77"));
        for (int i = 0; i < 7; i++) s.sc_mld.trial.join();
        s.sc_fw.fw_status = 2; iwx_fw77_step_back(&s); assert(strstr(s.sc_fwname, "68") && s.sc_fw.fw_status == IWX_FW_STATUS_NONE);
        itlFwFaultRestarts = 99; s.sc_fw.fw_status = 2; iwx_fw77_step_back(&s); assert(strstr(s.sc_fwname, "68") && s.sc_fw.fw_status == 2);
        itlFwFaultRestarts = 0;
    }
    uint32_t status;
    ieee80211_node ni;
    boot(true);
    // Wi-Fi: management queue, data queues, sessions, keys; and an AirDrop peer beside it
    assert(!queue(0, 15, 1) && !queue(0, 0, 2) && !queue(0, 5, 3) && !queue(3, 0, 4) && !queue(13, 15, 5));
    assert(!session(0, 0, true, &status) && status == (1 | 0x8000 | 3 << 8));
    fw.nextSession = 9;
    assert(!session(3, 0, true, &status) && status == (1 | 0x8000 | 9 << 8));
    fw.nextSession = 40;                        // a number the driver has no slot for counts as no session
    assert(!session(3, 5, true, &status) && status == 4 && !(sc.sc_fw_held.sessions[3] & 0x20));
    fw.sessions.erase({3, 5});                  // refused: the firmware has none
    fw.nextSession = 7;
    ieee80211_key ptk = key(0, false), gtk1 = key(1, true), gtk2 = key(2, true);
    ni.ni_flags = IEEE80211_NODE_MFP;
    assert(!ItlIwx::iwx_set_key(&sc.sc_ic, &ni, &ptk) && !ItlIwx::iwx_set_key(&sc.sc_ic, &ni, &gtk1));
    assert(sc.sc_fw_held.keys[0] == 0x22 && sc.sc_fw_held.keys[5] == 0x42);
    // rekeying: 1, 2, 1 again, and a new pairwise key in place of the old
    assert(!ItlIwx::iwx_set_key(&sc.sc_ic, &ni, &gtk2) && !ItlIwx::iwx_set_key(&sc.sc_ic, &ni, &gtk1) && !ItlIwx::iwx_set_key(&sc.sc_ic, &ni, &ptk));
    assert(fw.keys.size() == 3);
    ItlIwx::iwx_delete_key(&sc.sc_ic, nullptr, &gtk2);
    ItlIwx::iwx_delete_key(&sc.sc_ic, nullptr, &gtk2);   // once only
    assert(fw.keys.size() == 2);
    // a Block Ack session that ended leaves its queue in the firmware: the next one replaces it
    assert(!queue(0, 5, 6) && fw.queues.size() == 5);
    assert(!queue(3, 0, 0, false) && !fw.queues.count({3, 0}));   // the driver's own way back from a failed setup
    assert(!queue(3, 0, 0, false));                               // and once only
    assert(!session(0, 0, false, &status) && status == 1 && !sc.sc_fw_held.sessions[0]);
    assert(!session(0, 0, false, &status) && status == 1);         // it had none: nothing to tell
    assert(!session(0, 6, true, &status) && !session(0, 6, true, &status) && status == (1 | 0x8000 | 7 << 8));
    // the station's things end before it; the peer's stay
    assert(!removeStation(0) && fw.queues.size() == 1 && fw.sessions.size() == 1 && fw.keys.empty());
    assert(!removeStation(3) && fw.sessions.empty() && !removeStation(13) && fw.queues.empty() && fw.stations.empty());

    // a queue that can't be ended keeps its station
    boot(true);
    assert(!queue(0, 0, 2));
    fw.refuse = 0x0517;
    assert(removeStation(0) == EIO && fw.stations.count(0) && sc.sc_fw_held.queues[0] == 1);
    fw.refuse = 0;
    assert(!removeStation(0));                                    // the next try ends it

    // AirDrop removes a peer while the command for its queue, or for its session, waits for an answer
    boot(true);
    fw.meanwhile = [] { assert(!removeStation(3)); };
    assert(!queue(3, 0, 4) && fw.queues.empty() && !sc.sc_fw_held.queues[3]);
    const size_t told = fw.seen.size();
    assert(!queue(3, 0, 4, false) && fw.seen.size() == told);     // the owner's way back finds nothing to end
    boot(true);
    fw.meanwhile = [] { assert(!removeStation(3)); };
    assert(!session(3, 0, true, &status) && fw.sessions.empty() && !sc.sc_fw_held.sessions[3]);
    // the peer goes while its session is being ended
    boot(true);
    assert(!session(3, 0, true, &status));
    fw.meanwhile = [] { assert(!removeStation(3)); };
    assert(!session(3, 0, false, &status) && status == 1 && fw.sessions.empty());
    // a queue that the firmware refused isn't there to end
    boot(true);
    fw.deny = true;
    assert(!queue(3, 0, 4) && !sc.sc_fw_held.queues[3]);
    fw.deny = false;
    assert(!removeStation(3));

    // a command that never left isn't there to end; one without an answer may be
    boot(true);
    fw.refuse = 0x0517; assert(queue(3, 0, 4) == EIO && !sc.sc_fw_held.queues[3]);
    fw.refuse = 0x0516; assert(session(3, 0, true, &status) == EIO && !sc.sc_fw_held.sessions[3]);
    fw.error = EWOULDBLOCK;
    assert(session(3, 0, true, &status) == EWOULDBLOCK && sc.sc_fw_held.sessions[3] == 1);

    // an AirDrop session as the driver runs it: listener (13) and channel 6 (4) with their queues, a peer with receive
    // sessions and queues for several TIDs, a session that starts over, and the listener leaves
    boot(true);
    fw.stations = {0, 3, 4, 13};
    assert(!queue(0, 15, 1) && !queue(13, 15, 2) && !queue(4, 15, 3));
    fw.nextSession = 1;
    assert(!session(3, 0, true, &status) && !session(3, 0, false, &status) && !session(3, 0, true, &status));
    fw.nextSession = 2;
    assert(!session(3, 6, true, &status) && !queue(3, 0, 4) && !queue(3, 5, 5) && !queue(3, 6, 6));
    assert(!removeStation(3) && !removeStation(4) && !removeStation(13));
    assert(fw.queues.size() == 1 && fw.queues.count({0, 15}) && fw.sessions.empty());
    // nothing the new commands can't say reaches the firmware
    boot(true);
    assert(queue(40, 0, 2) == EINVAL && queue(0, 16, 2) == EINVAL && fw.seen.empty());
    ptk.k_len = 32;
    assert(ItlIwx::iwx_set_key(&sc.sc_ic, &ni, &ptk) == EINVAL && fw.seen.empty());
    ptk.k_len = 16; ptk.k_cipher = 4;
    assert(ItlIwx::iwx_set_key(&sc.sc_ic, &ni, &ptk) == 77);
    ptk.k_cipher = IEEE80211_CIPHER_CCMP;

    // firmware 68: the same calls, the old commands, and none added
    boot(false);
    assert(!queue(0, 0, 2) && !queue(0, 0, 3) && !session(0, 0, true, &status) && status == 0x8501);
    assert(!ItlIwx::iwx_set_key(&sc.sc_ic, &ni, &ptk));
    ItlIwx::iwx_delete_key(&sc.sc_ic, &ni, &ptk);
    assert(!removeStation(0));
    assert((fw.seen == std::vector<uint32_t>{0x1d, 0x1d, 0x18, 0x17, 0x17, 0x19}));
    puts("firmware 77 commands: passed (host only)");
}
"""
at = source.index("static void\niwx_fw77_step_back(")
code = program.replace("// STEP_BACK", source[at:source.index("\n}\n", at) + 3]).replace("// DATA_PATH", function("iwx_data_path_cmd", "static")).replace("// TRANSLATION", translation).replace(
    "// FUNCTIONS", "\n".join(function(n) for n in ("iwx_fw_queue_remove", "iwx_fw_station_release", "iwx_send_cmd_pdu",
                                                    "iwx_send_cmd_pdu_status", "iwx_set_key", "iwx_delete_key")))
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-fw77-") as directory:
    src, out = Path(directory) / "test.cpp", Path(directory) / "test"
    src.write_text(code)
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-w", "-I" + str(root / "itlwm/hal_iwx"), "-fsanitize=address,undefined",
                    "-fno-sanitize=alignment", str(src), "-o", str(out)], check=True)
    subprocess.run([str(out)], check=True)
