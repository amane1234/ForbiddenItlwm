#!/usr/bin/env python3
"""Firmware 77 (-itlwmfw77): the driver's old commands arrive as the ones that firmware has, and everything a station had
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
# What the driver sends, and that both files take it in a version the driver has. (group, command): versions
known = {(1, 0x18): {12}, (1, 0x1c): {9}, (1, 0x28): {5}, (1, 0x2b): {2}, (1, 0x08): {3, 4}, (1, 0x0c): {5}, (1, 0x0d): {14, 15},
         (1, 0x9f): {5}, (1, 0x77): {6}, (1, 0x9b): {6}, (5, 0x07): {2}, (5, 0x0f): {3, 4}, (3, 0x05): {1}, (5, 0x08): {2}}
for key, allowed in known.items():
    assert old[key] in allowed and new[key] in allowed, (key, old[key], new[key])
data_path = {key: new.get(key) for key in ((5, 0x16), (5, 0x17), (5, 0x18))}
assert data_path == {(5, 0x16): 2, (5, 0x17): 3, (5, 0x18): 1} and not any(key in old for key in data_path)
assert (1, 0x1d) in old and (1, 0x1d) not in new

send = function("iwx_send_cmd")
translation = send[send.index("    if (hcmd->id == IWX_SCD_QUEUE_CFG &&"):send.index("    struct iwx_tx_ring *ring")]

program = r"""
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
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
struct iwx_rx_packet { int x; };
struct iwx_host_cmd { uint32_t id = 0; uint16_t len[2] = {}; const void *data[2] = {}; uint32_t flags = 0; iwx_rx_packet *resp_pkt = nullptr; };
struct iwx_fw_cmd_version { uint8_t cmd, group, cmd_ver, notif_ver; };
struct iwx_tx_ring { uint8_t fw_station = 0, fw_tid = 0; };
struct ieee80211_key { unsigned k_cipher = IEEE80211_CIPHER_CCMP, k_flags = 0; int k_len = 16; uint8_t k_id = 0, k_key[32] = {}; uint64_t k_tsc = 0; };
struct ieee80211_node { uint32_t ni_flags = 0; };
struct ieee80211com { void *ic_softc; };
static int ieee80211_set_key(ieee80211com *, ieee80211_node *, ieee80211_key *) { return 77; }
static void ieee80211_delete_key(ieee80211com *, ieee80211_node *, ieee80211_key *) {}
struct iwx_softc {
    ieee80211com sc_ic; int sc_generation = 1, n_cmd_versions = 0; iwx_fw_cmd_version cmd_versions[8];
    iwx_tx_ring txq[16]; IwxFw77::Held sc_fw_held = {};
};

// The firmware: what it was told, and what it holds. It stops (fault) where the real one asserts.
struct Firmware {
    std::set<std::pair<unsigned, unsigned>> queues, keys;   // station, TID; station 0's key number and group bit
    std::map<std::pair<unsigned, unsigned>, unsigned> sessions;
    std::set<unsigned> stations{0, 3, 13};
    std::vector<uint32_t> seen;
    unsigned nextSession = 3;
    uint32_t refuse = 0;     // this command fails
} fw;
static unsigned bitOf(uint32_t mask) { assert(mask && !(mask & (mask - 1))); return unsigned(__builtin_ctz(mask)); }

struct ItlIwx {
    iwx_softc com;
    int iwx_send_cmd(iwx_softc *, iwx_host_cmd *);
    int iwx_fw_queue_remove(iwx_softc *, unsigned, unsigned);
    int iwx_fw_station_release(iwx_softc *, unsigned);
    int iwx_send_cmd_pdu(iwx_softc *, uint32_t, uint32_t, uint16_t, const void *);
    int iwx_send_cmd_pdu_status(iwx_softc *, uint32_t, uint16_t, const void *, uint32_t *);
    static int iwx_set_key(ieee80211com *, ieee80211_node *, ieee80211_key *);
    static void iwx_delete_key(ieee80211com *, ieee80211_node *, ieee80211_key *);
    int iwx_flush_sta_tids(iwx_softc *, int, uint16_t) { fw.seen.push_back(0x1e); return 0; }
    uint32_t answer = 0;
    int iwx_send_cmd_status(iwx_softc *sc, iwx_host_cmd *cmd, uint32_t *status) {
        const int err = iwx_send_cmd(sc, cmd);
        if (!err) *status = answer;
        return err;
    }
    int transport(iwx_softc *, iwx_host_cmd *cmd) {
        fw.seen.push_back(cmd->id);
        if (fw.refuse && cmd->id == fw.refuse) return EIO;
        const uint8_t *d = static_cast<const uint8_t *>(cmd->data[0]);
        switch (cmd->id) {
        case 0x0517: {
            assert(cmd->len[0] == 36);
            const auto *q = reinterpret_cast<const iwx_mld_txq_cfg_cmd *>(d);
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
    if (!err && enable) { sc.txq[qid].fw_station = uint8_t(station + 1); sc.txq[qid].fw_tid = uint8_t(tid); }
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
    uint32_t status;
    ieee80211_node ni;
    boot(true);
    // Wi-Fi: management queue, data queues, sessions, keys; and an AirDrop peer beside it
    assert(!queue(0, 15, 1) && !queue(0, 0, 2) && !queue(0, 5, 3) && !queue(3, 0, 4) && !queue(13, 15, 5));
    assert(!session(0, 0, true, &status) && status == (1 | 0x8000 | 3 << 8));
    fw.nextSession = 9;
    assert(!session(3, 0, true, &status) && status == (1 | 0x8000 | 9 << 8));
    fw.nextSession = 40;                        // a number the driver has no slot for counts as no session
    assert(!session(3, 5, true, &status) && status == 4 && !(sc.sc_fw_held.sessions[3] & 0x20) && !fw.sessions.count({3, 5}));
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
    assert(!queue(0, 5, 6) && fw.queues.size() == 5 && sc.txq[3].fw_station == 0 && sc.txq[6].fw_station == 1);
    assert(!queue(3, 0, 0, false) && !fw.queues.count({3, 0}));   // the driver's own way back from a failed setup
    sc.txq[4].fw_station = 0;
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
    assert(removeStation(0) == EIO && fw.stations.count(0) && sc.txq[2].fw_station == 1);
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
code = program.replace("// DATA_PATH", function("iwx_data_path_cmd", "static")).replace("// TRANSLATION", translation).replace(
    "// FUNCTIONS", "\n".join(function(n) for n in ("iwx_fw_queue_remove", "iwx_fw_station_release", "iwx_send_cmd_pdu",
                                                    "iwx_send_cmd_pdu_status", "iwx_set_key", "iwx_delete_key")))
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-fw77-") as directory:
    src, out = Path(directory) / "test.cpp", Path(directory) / "test"
    src.write_text(code)
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-w", "-I" + str(root / "itlwm/hal_iwx"), "-fsanitize=address,undefined",
                    "-fno-sanitize=alignment", str(src), "-o", str(out)], check=True)
    subprocess.run([str(out)], check=True)
