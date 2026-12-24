#!/usr/bin/env python3
"""The driver's own code around a join: how long the firmware keeps the radio on the access point's channel and what ends
that, the TX FIFO sizes the firmware answers with, and the rate it reports for an access point without HT."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()


def block(start):
    depth = 0
    for i in range(source.index("{", start), len(source)):
        depth += {"{": 1, "}": -1}.get(source[i], 0)
        if source[i] == "}" and depth == 0:
            return source[start:i + 1]
    raise RuntimeError("unclosed block")


def method(name, kind="int"):
    return block(source.index(f"{kind} ItlIwx::\n{name}(")).replace("ItlIwx::\n", "", 1)


# What iwx_auth() asks for, and the notice as iwx_rx_pkt() takes it once the listener's own sessions are dealt with
auth = method("iwx_auth")
at = auth.index("iwx_schedule_protect_session(sc, in, ") + len("iwx_schedule_protect_session(sc, in, ")
duration = auth[at:auth.index(");\n", at)]
notice = source[source.index("case IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_SESSION_PROTECTION_NOTIF): {"):]
notice = notice[:notice.index("case IWX_WIDE_ID(IWX_LEGACY_GROUP, IWX_BAR_FRAME_RELEASE)")]
notice = notice[notice.index("                        awdlSchedSpAwaitStart = false;\n                    }\n                    break;\n                }\n"):]
notice = notice[notice.index("break;\n                }\n") + len("break;\n                }\n"):notice.rindex("}")]
update = method("iwx_rs_update", "void")
legacy = update[update.index("        uint8_t rval = rate.legacy;"):update.rindex("    }\n}")]


def helper(name):
    return block(source.rindex("\nstatic ", 0, source.index("\n" + name + "(")) + 1)


readers = "#if !defined(ITL_RUST)\n" + helper("iwx_he_rate_kbps") + "\n#endif\n" + helper("iwx_read_rate") + "\n" + \
    helper("iwx_read_tx_fifos")
# The answer of a command that is read has to be copied: the cases that end in SCD_QUEUE_CFG
copies = source[:source.index("case IWX_SCD_QUEUE_CFG: {")]
copies = copies[copies.rindex("break;"):]
answered = "IWX_WIDE_ID(IWX_SYSTEM_GROUP, IWX_SHARED_MEM_CFG_CMD):" in copies and "case IWX_SHARED_MEM_CFG:" in copies
assert source.count("IWX_SHARED_MEM_CFG_CMD):\n") == 1

rates = source[source.index("const struct iwx_rate {"):]
rates = rates[:rates.index("};\n") + 3]
register = (root / "itlwm/hal_iwx/if_iwxreg.h").read_text()
defines = "\n".join(line for line in register.splitlines() if line.startswith("#define IWX_RATE_") and "\\" not in line)
at = register.index("#define IWX_RATE_HT_MCS_INDEX(r)")
defines += "\n" + register[at:register.index("\n\n", at)]
defines += "\n" + "\n".join(line for line in register.splitlines()
                            if line.startswith(("#define IWX_FW_CTXT_ACTION_", "#define IWX_SESSION_PROTECT_CONF_ASSOC")))
structs = ""
for name in ("struct iwx_session_prot_cmd {", "struct iwx_session_prot_notif {"):
    start = register.index(name)
    structs += register[start:register.index(";", register.index("}", start)) + 1] + "\n"

harness = r"""
#include <assert.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>
#ifndef __packed
#define __packed __attribute__((packed))
#endif
#define XYLog(...) do {} while (0)
#define DPRINTFN(...) do {} while (0)
#define DEVNAME(sc) "iwx0"
#undef htole32
#undef le32toh
#define htole32(x) uint32_t(x)
#define le32toh(x) uint32_t(x)
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
#define isset(a, bit) ((a)[(bit) / 8] >> (bit) % 8 & 1)
#define container_of(p, type, member) ((type *)((char *)(p) - offsetof(type, member)))
#define IEEE80211_DUR_TU 1024
#define IEEE80211_TRANS_WAIT 5
#define IEEE80211_RATE_VAL 0x7f
#define IWX_RATE_1M_INDEX 0
#define IEEE80211_S_RUN 4
#define IWX_FLAG_SHUTDOWN 0x100
#define IWX_FLAG_TE_ACTIVE 0x40
#define IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD 54
#define IWX_UCODE_TLV_CAPA_EXTEND_SHARED_MEM_CFG 80
#define IWX_CMD_WANT_RESP 2
#define IWX_SYSTEM_GROUP 2
#define IWX_MAC_CONF_GROUP 3
#define IWX_SHARED_MEM_CFG_CMD 0
#define IWX_SHARED_MEM_CFG 0x25
#define IWX_SESSION_PROTECTION_CMD 5
#define IWX_WIDE_ID(group, command) ((group) << 8 | (command))
#define iwx_cmd_id(command, group, version) IWX_WIDE_ID(group, command)
#define IWX_FW_CMD_ID_AND_COLOR(id, color) ((id) | (color) << 8)
@DEFINES@
@STRUCTS@
typedef int IOReturn;
#define kIOReturnSuccess 0
struct OSObject {};
static int splnet() { return 0; }
static void splx(int) {}
struct ieee80211_rateset { uint8_t rs_nrates, rs_rates[15]; };
static const ieee80211_rateset ieee80211_std_rateset_11a = {8, {12, 18, 24, 36, 48, 72, 96, 108}};
static const ieee80211_rateset ieee80211_std_rateset_11b = {4, {2, 4, 11, 22}};
struct ieee80211_node { int ni_dtimperiod, ni_txrate; ieee80211_rateset ni_rates; };
struct iwx_node { ieee80211_node in_ni; int in_id, in_color; void *in_phyctxt; };
struct ieee80211com { ieee80211_node *ic_bss; int ic_state; };
struct iwx_softc { ieee80211com sc_ic; int sc_generation, sc_flags; uint8_t sc_enabled_capa[16]; };
struct iwx_rx_packet { uint32_t length; uint8_t data[]; };
static size_t iwx_rx_packet_payload_len(const iwx_rx_packet *pkt) { return pkt->length; }
struct iwx_host_cmd { uint32_t flags, id; size_t resp_pkt_len; iwx_rx_packet *resp_pkt; };
static uint32_t itlTxFifoSize[2][15];
static bool itlSpStarted, itlPsmWaitsDtim, answersAreCopied;
static int itlSpIdent;
static void wakeupOn(void *) {}
namespace ItlPower { static bool dtimKnown(int) { return false; } }
#include <ItlCore.h>
@RATES@
@READERS@

struct Loop { bool inGate() { return true; } };
struct Gate { template <typename F> int runAction(F, void *) { return 0; } };
struct ItlIwx {
    iwx_softc com;
    Loop loop; Gate gate;
    std::vector<iwx_session_prot_cmd> sent;
    std::vector<uint8_t> fifos;
    int unprotected = 0, contexts = 0, result = 0;
    bool failsMeanwhile = false, restartsMeanwhile = false;
    Loop *getMainWorkLoop() { return &loop; }
    Gate *getMainCommandGate() { return &gate; }
    int iwx_send_cmd_pdu(iwx_softc *sc, uint32_t id, int, size_t size, const void *data)
    {
        assert(id == IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_SESSION_PROTECTION_CMD) && size == sizeof(iwx_session_prot_cmd));
        sent.push_back(*(const iwx_session_prot_cmd *)data);
        if (failsMeanwhile) notify(sc, {0, 0, 1, 0});
        if (restartsMeanwhile) { ++sc->sc_generation; return ENXIO; }
        return result;
    }
    int iwx_send_cmd(iwx_softc *, iwx_host_cmd *cmd)
    {
        assert(cmd->id == IWX_WIDE_ID(IWX_SYSTEM_GROUP, IWX_SHARED_MEM_CFG_CMD) && (cmd->flags & IWX_CMD_WANT_RESP));
        assert(cmd->resp_pkt_len >= sizeof(iwx_rx_packet) + fifos.size());
        cmd->resp_pkt = (iwx_rx_packet *)calloc(1, cmd->resp_pkt_len);   // iwx_send_cmd() clears it
        if (answersAreCopied) {
            cmd->resp_pkt->length = uint32_t(fifos.size());
            memcpy(cmd->resp_pkt->data, fifos.data(), fifos.size());
        }
        return 0;
    }
    void iwx_free_resp(iwx_softc *, iwx_host_cmd *cmd) { free(cmd->resp_pkt); cmd->resp_pkt = nullptr; }
    int iwx_config_he_sta(iwx_softc *, ieee80211_node *) { return 0; }
    int iwx_mac_ctxt_cmd(iwx_softc *, iwx_node *, int, int) { ++contexts; return 0; }
    void iwx_unprotect_session(iwx_softc *, iwx_node *) { ++unprotected; }
    void iwx_power_refresh(iwx_softc *) {}
    @SCHEDULE@
    @CANCEL@
    @SHARED@
    static void iwx_mac_ctxt_task(void *arg);
    static void notify(iwx_softc *sc, iwx_session_prot_notif value)
    {
        iwx_session_prot_notif *notif = &value;
        do {
@NOTICE@
        } while (0);
    }
    static int legacyRate(iwx_softc *sc, uint32_t rate_n_flags, bool oldFormat)
    {
        struct { uint32_t rate; } note = {rate_n_flags}, *notif = &note;
        ieee80211_node *ni = sc->sc_ic.ic_bss;
        ieee80211_rateset *rs = &ni->ni_rates;
        size_t i;
        itl_iwx_rate rate;
        iwx_read_rate(rate_n_flags, &rate);
        assert(oldFormat || !rate.has_mcs);
        ni->ni_txrate = -1;
@LEGACY@
        (void)oldFormat;
        return ni->ni_txrate < 0 ? 0 : (rs->rs_rates[ni->ni_txrate] & IEEE80211_RATE_VAL);
    }
};
@TASK@

int main()
{
    static ItlIwx it;
    static iwx_node node;
    iwx_softc *sc = &it.com;
    node.in_phyctxt = &node;
    sc->sc_ic = {&node.in_ni, IEEE80211_S_RUN};
    sc->sc_enabled_capa[IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD / 8] |= 1 << IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD % 8;
    sc->sc_enabled_capa[IWX_UCODE_TLV_CAPA_EXTEND_SHARED_MEM_CFG / 8] |= 1 << IWX_UCODE_TLV_CAPA_EXTEND_SHARED_MEM_CFG % 8;

    // A join gets the time net80211 waits for its two answers (5 s each), whatever the beacon interval is.
    for (uint32_t interval : {0u, 100u, 1000u}) {
        const uint32_t duration = interval ? interval * 2 : IEEE80211_DUR_TU;
        (void)duration;
        it.sent.clear();
        assert(it.iwx_schedule_protect_session(sc, &node, @DURATION@) == 0);
        assert(it.sent.size() == 1 && it.sent[0].action == IWX_FW_CTXT_ACTION_ADD);
        const double seconds = it.sent[0].duration_tu * 1024e-6;
        assert(seconds > 9.9 && seconds < 10.1);
    }
    // The first beacon after the join ends it, once.
    it.sent.clear();
    ItlIwx::notify(sc, {0, 1, 1, 0});
    assert(itlSpStarted && (sc->sc_flags & IWX_FLAG_TE_ACTIVE));
    ItlIwx::iwx_mac_ctxt_task(sc);
    ItlIwx::iwx_mac_ctxt_task(sc);
    assert(it.contexts == 2 && it.unprotected == 0);
    assert(it.sent.size() == 1 && it.sent[0].action == IWX_FW_CTXT_ACTION_REMOVE && !(sc->sc_flags & IWX_FLAG_TE_ACTIVE));
    // One that ended or failed by itself isn't ended again, also when that is known before the command returns.
    for (int way = 0; way < 3; way++) {
        it.failsMeanwhile = way == 2;
        assert(it.iwx_schedule_protect_session(sc, &node, 900) == 0);
        it.failsMeanwhile = false;
        if (way < 2)
            ItlIwx::notify(sc, {0, way == 0, 0, 0});
        it.sent.clear();
        ItlIwx::iwx_mac_ctxt_task(sc);
        assert(it.sent.empty());
    }
    // A late notice of AirDrop's listener (MAC 1, or 3 for channel 6) is not the station's.
    assert(it.iwx_schedule_protect_session(sc, &node, 900) == 0);
    itlSpStarted = false;
    for (uint32_t mac : {1u, 3u})
        for (uint32_t start : {0u, 1u})
            ItlIwx::notify(sc, {mac, 0, start, 0});
    assert(!itlSpStarted && (sc->sc_flags & IWX_FLAG_TE_ACTIVE));
    // A disconnect always ends it, and a restart of the firmware meanwhile stops the task.
    itlPsmWaitsDtim = true;
    it.restartsMeanwhile = true;
    ItlIwx::iwx_mac_ctxt_task(sc);
    it.restartsMeanwhile = false;
    it.sent.clear();
    assert(it.iwx_cancel_session_protection(sc, &node) == 0 && it.sent.size() == 1);
    // The firmware without this command keeps its time event.
    sc->sc_enabled_capa[IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD / 8] = 0;
    it.sent.clear();
    ItlIwx::iwx_mac_ctxt_task(sc);
    assert(it.unprotected == 1 && it.sent.empty());

    // The FIFO sizes: version 3 of the answer, as the AX201 firmware has, and version 4, which is 8 bytes longer.
    answersAreCopied = @ANSWERED@;
    for (size_t size : {size_t(252), size_t(260)}) {
        it.fifos.assign(size, 0);
        auto put = [&](size_t offset, uint32_t value) { memcpy(&it.fifos[offset], &value, 4); };
        put(32, 2);
        for (unsigned lmac = 0; lmac < 3; lmac++)
            for (unsigned fifo = 0; fifo < 15; fifo++)
                put(36 + lmac * 72 + 4 + fifo * 4, 1000 * (lmac + 1) + fifo);
        assert(it.iwx_get_shared_mem(sc) == 0);
        assert(itlTxFifoSize[0][2] == 1002 && itlTxFifoSize[0][14] == 1014 && itlTxFifoSize[1][8] == 2008);
    }
    it.fifos.resize(100);
    assert(it.iwx_get_shared_mem(sc) == EIO && itlTxFifoSize[0][2] == 0);

    // Rates without HT, in units of 500 kbit/s.
    node.in_ni.ni_rates = {12, {0x82, 0x84, 0x8b, 0x96, 12, 18, 24, 36, 48, 72, 96, 108}};
    for (unsigned i = 0; i < 8; i++)
        assert(ItlIwx::legacyRate(sc, IWX_RATE_MCS_LEGACY_OFDM_MSK | i, false) == ieee80211_std_rateset_11a.rs_rates[i]);
    for (unsigned i = 0; i < 8; i++)
        assert(ItlIwx::legacyRate(sc, IWX_RATE_MCS_CCK_MSK | i, false) == (i < 4 ? ieee80211_std_rateset_11b.rs_rates[i] : 0));
    assert(ItlIwx::legacyRate(sc, IWX_RATE_54M_PLCP, true) == 108 && ItlIwx::legacyRate(sc, IWX_RATE_1M_PLCP, true) == 2);
    puts("iwx join: session protection, FIFO sizes and legacy rates ok");
}
"""
task = block(source.index("void ItlIwx::\niwx_mac_ctxt_task(")).replace("ItlIwx::\n", "ItlIwx::", 1)
for name, text in (("DEFINES", defines), ("STRUCTS", structs), ("RATES", rates), ("NOTICE", notice), ("LEGACY", legacy),
                   ("READERS", readers),
                   ("SCHEDULE", method("iwx_schedule_protect_session")), ("CANCEL", method("iwx_cancel_session_protection")),
                   ("SHARED", method("iwx_get_shared_mem")), ("TASK", task), ("DURATION", duration),
                   ("ANSWERED", "true" if answered else "false")):
    harness = harness.replace("@" + name + "@", text)

with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-join-") as directory:
    program = Path(directory) / "join.cpp"
    program.write_text(harness)
    output = Path(directory) / "join"
    for flags in ([], ["-DITL_RUST", str(root / "ForbiddenCoreRust/target/obj/itl_core.o")]):
        subprocess.run(["xcrun", "clang++", "-std=c++14", "-Wno-deprecated-declarations", "-fsanitize=address,undefined",
                        "-I" + str(root / "include"), str(program), *flags, "-o", str(output)], check=True)
        subprocess.run([str(output)], check=True)
