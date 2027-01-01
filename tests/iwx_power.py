#!/usr/bin/env python3
"""What the AX200 family gets from iwlwifi for battery and speed, in the driver's own code: when AirDrop's listener rests
(off with -itlwmnoawdlrest), low-power beacons in the power command, checksums the card has checked, the A-MPDU limits of an access
point, and the interrupt time."""
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
register = (root / "itlwm/hal_iwx/if_iwxreg.h").read_text()
header = (root / "itl80211/openbsd/net80211/ieee80211.h").read_text()


def block(start):
    depth = 0
    for i in range(source.index("{", start), len(source)):
        depth += {"{": 1, "}": -1}.get(source[i], 0)
        if source[i] == "}" and depth == 0:
            return source[start:i + 1]
    raise RuntimeError("unclosed block")


def method(name):
    return block(source.index(f"void ItlIwx::\n{name}(")).replace("ItlIwx::\n", "ItlIwx::", 1)


def helper(name):
    at = re.search(r"^static [^\n;]*\n?" + name + r"\([^;{]*\)\n\{", source, re.M)
    return block(at.start())


def defines(text, pattern):
    return "\n".join(m.group(0) for m in re.finditer(r"^#define[ \t]+" + pattern + r"\w*[ \t]+[^\\\n]*$", text, re.M)) + "\n"


def struct(text, name):
    return re.search(r"^struct " + name + r" \{.*?^\}[^;]*;\n", text, re.M | re.S).group(0)


beacon = source[source.index("    // The rate of the access point's beacons, for the power management"):]
beacon = beacon[:beacon.index("    ni = ieee80211_find_rxnode(ic, wh);")]
# The checksums are noted on a frame that passed the decryption, before it can wait in the reorder buffer.
mpdu = method("iwx_rx_mpdu_mq")
assert mpdu.index("if (iwx_rx_hwdecrypt(") < mpdu.index("iwx_rx_checksum(sc, m, desc, (rxi.rxi_flags & IEEE80211_RXI_HWDEC) != 0);") < mpdu.index("if (iwx_rx_reorder(")
# The interrupt time follows the listener, and starts right with the firmware.
listener = source[source.index("int ItlIwx::\nawdlCoexListener("):source.index("int ItlIwx::\nawdlCoexListenerBody(")]
assert "IWX_WRITE_1(sc, IWX_CSR_INT_COALESCING, itlIntCoalescing());" in listener
assert source.count("IWX_CSR_INT_COALESCING, itlIntCoalescing()") == 2 and "INT_COALESCING, awdlIntCoalescing" not in source
# Both are on unless their flag says no
assert 'awdlRest.enabled = !PE_parse_boot_argn("-itlwmnoawdlrest"' in source and 'itlSmpsFlag = !PE_parse_boot_argn("-itlwmnosmps"' in source
# Firmware 68 gets the antennas in RLC_CONFIG as well, unless -itlwmnosmps
assert "if (phyErr || !itlSmpsFlag || action == IWX_FW_CTXT_ACTION_REMOVE ||" in source

program = r"""
#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <AWDLRest.hpp>
#include <ItlAmpdu.hpp>
#include <ItlRxCsum.hpp>
#include <ItlStaPower.hpp>
#include <ItlTxOffload.hpp>
#include <ItlTxLimit.hpp>
#include <ItlTraffic.hpp>
#include <iwx_fw77.h>
#undef htole16
#undef htole32
#undef le16toh
#define htole16(x) uint16_t(x)
#define htole32(x) uint32_t(x)
#define le16toh(x) uint16_t(x)
#define le32toh(x) uint32_t(x)   // not in every SDK (none in Xcode 16.2's)
#undef __packed
#define __packed __attribute__((packed))
#undef MAX
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#undef roundup
#define roundup(x, y) ((((x) + ((y) - 1)) / (y)) * (y))
typedef uint8_t u8;
typedef uint8_t u_int8_t;
typedef uint16_t __le16;
@DEFINES@
#define IEEE80211_VHTCAP_MAX_A_MPDU_LENGTH_EXPONENT_MASK 0x03800000
#define IEEE80211_VHTCAP_MAX_A_MPDU_LENGTH_EXPONENT_SHIFT 23
#define IEEE80211_HE_MAC_CAP3_MAX_AMPDU_LEN_EXP_MASK 0x18
#define u8_get_bits(v, mask) (((v) & (mask)) / ((mask) & -(mask)))
#define IEEE80211_ADDR_EQ(a, b) (memcmp(a, b, 6) == 0)
#define IEEE80211_CHAN_ANYC ((ieee80211_channel *)0xffff)
#define IEEE80211_CHAN_DFS 1
#undef IEEE80211_ADDR_LEN
#define IEEE80211_ADDR_LEN 6
#undef IWX_POWER_KEEP_ALIVE_PERIOD_SEC
#define IWX_POWER_KEEP_ALIVE_PERIOD_SEC 25
#define IWX_FW_CMD_ID_AND_COLOR(id, color) ((id) | (color) << 8)
#define XYLog(...) ((void)0)
#define DEVNAME(sc) "iwx0"
enum { IEEE80211_S_SCAN = 1, IEEE80211_S_RUN = 4 };
enum { IEEE80211_M_STA = 1, IEEE80211_M_MONITOR = 8 };
enum { IWX_DEVICE_FAMILY_22000 = 1, IWX_DEVICE_FAMILY_AX210 = 2 };
enum { IWX_FLAG_SCANNING = 4, IWX_FLAG_BGSCAN = 8 };
enum { MBUF_CSUM_DID_IP = 0x100, MBUF_CSUM_IP_GOOD = 0x200, MBUF_CSUM_DID_DATA = 0x400, MBUF_CSUM_PSEUDO_HDR = 0x800 };
typedef uint32_t mbuf_csum_performed_flags_t;
@STRUCTS@
struct Frame { std::vector<uint8_t> bytes; uint32_t flags = 0, value = 7; int sets = 0; };
typedef Frame *mbuf_t;
#define mbuf_len(m) (m)->bytes.size()
#define mtod(m, t) ((t)(m)->bytes.data())
static int mbuf_set_csum_performed(mbuf_t m, uint32_t flags, uint32_t value) { m->flags = flags; m->value = value; m->sets++; return 0; }
struct ieee80211_channel { int ic_flags; };
struct ieee80211_node {
    uint8_t ni_macaddr[6], ni_bssid[6], ni_ampdu_param; int ni_dtimperiod, ni_intval; uint32_t ni_flags, ni_vhtcaps; int ni_rsncipher;
    struct { uint8_t mac_cap_info[6]; } ni_he_cap_elem; ieee80211_channel *ni_chan;
};
struct iwx_node { ieee80211_node in_ni; int in_id, in_color; };
struct ieee80211com { ieee80211_node *ic_bss; int ic_state, ic_opmode, ic_flags; };
struct iwx_softc { ieee80211com sc_ic; int sc_generation, sc_flags, sc_device_family; struct { IwxFw77::Trial trial; } sc_mld; };
struct iwx_rx_mpdu_desc { uint16_t l3l4_flags; struct { uint32_t rate_n_flags; } v1, v3; };
static bool itlTcmFlag = true;
static ItlTraffic::Monitor itlTraffic;
static bool ieee80211_has_qos(const ieee80211_frame *wh) { return (wh->i_fc[0] & 0x8c) == 0x88; }
static size_t ieee80211_get_hdrlen(const ieee80211_frame *wh) { return ((wh->i_fc[1] & 3) == 3 ? 30 : 24) + (ieee80211_has_qos(wh) ? 2 : 0); }
enum { IEEE80211_F_RSNON = 0x200000, IEEE80211_CIPHER_TKIP = 0x000fac02, IEEE80211_CIPHER_CCMP = 0x000fac04, IEEE80211_CCMP_HDRLEN = 8, LLC_SNAPFRAMELEN = 8 };
static ItlTxOffload::Proof itlTxProof;
static uint16_t ieee80211_get_qos(const ieee80211_frame *wh) { const uint8_t *b = (const uint8_t *)wh; const int at = (wh->i_fc[1] & 3) == 3 ? 30 : 24; return uint16_t(b[at] | b[at + 1] << 8); }

static bool itlPsm = true, itlPsmWaitsDtim, itlDtimSkipFlag = true, itlLprxFlag = true, itlBeaconSeen, itlBeaconLowRate, itlRxCsumFlag = true;
static uint32_t itlRxCsumGood, itlRxCsumOther;
static bool itlPsmWanted() { return itlPsm; }
static int csaPmTimer = 1, refreshes;
static void timeout_add_msec(int *, int) { ++refreshes; }
static bool awdlStopping, awdlCoexProbe = true, awdlCoexAdded = true, awdlCoexWant = true, awdlCoexMovePending;
static int awdlCoexStationTransitionGen = -1, awdlCoexStationReadyGen = 1, awdlCoexGeneration = 1, awdlCoexAddingGen = -1,
    awdlCoexRemovingGen = -1, awdlCoexTxSettingUpGen = -1, awdlCoexBrokenGeneration = -1;
static uint32_t itlAWDLSyncOn;
static uint64_t awdlCoexLastDataUS, now;
static uint64_t awdlUptimeUS() { return now; }
static ItlAWDL::ListenerRest awdlRest;
static std::string text;
struct IORegistryEntry {
    static IORegistryEntry *getRegistryRoot() { static IORegistryEntry r; return &r; }
    void setProperty(const char *, const char *t) { text = t; }
};
struct ItlIwx {
    int cancels = 0, adds = 0, removes = 0; bool fails = false;
    void awdlCoexRest(iwx_softc *);
    void iwx_power_build_cmd(iwx_softc *, iwx_node *, iwx_mac_power_cmd *);
    int awdlSchedSpCancel(iwx_softc *) { ++cancels; return 0; }
    int awdlCoexListener(iwx_softc *, bool add) {
        assert(add != awdlCoexAdded && (add || cancels > removes));
        ++(add ? adds : removes);
        if (add && fails) return EIO;
        awdlCoexAdded = add;
        return 0;
    }
};
@CODE@

static void beacon(iwx_softc *sc, uint8_t subtype, const uint8_t *from, uint32_t rate_n_flags) {
    ieee80211com *ic = &sc->sc_ic;
    ieee80211_frame frame = {}, *wh = &frame;
    frame.i_fc[0] = subtype;
    memcpy(frame.i_addr2, from, 6);
@BEACON@
}

int main() {
    ItlIwx it;
    iwx_node node = {};
    iwx_softc s = {}, *sc = &s;
    const uint8_t ap[6] = {2, 1, 1, 1, 1, 1}, other[6] = {2, 2, 2, 2, 2, 2};
    memcpy(node.in_ni.ni_macaddr, ap, 6); memcpy(node.in_ni.ni_bssid, ap, 6);
    s.sc_ic = {&node.in_ni, IEEE80211_S_RUN, IEEE80211_M_STA};
    s.sc_generation = 1; s.sc_device_family = IWX_DEVICE_FAMILY_22000;

    // The listener rests 30 s after AWDL went off, and only with the flag.
    const auto run = [&](uint64_t seconds) { for (uint64_t i = 0; i < seconds * 10; i++) { now += 100000; it.awdlCoexRest(sc); } };
    now = 1000000; itlAWDLSyncOn = 1;
    run(100); itlAWDLSyncOn = 0; run(100);
    assert(awdlCoexAdded && awdlCoexWant && !it.cancels);
    awdlRest.enabled = true;
    itlAWDLSyncOn = 1; run(100); assert(awdlCoexAdded);
    itlAWDLSyncOn = 0; run(29); assert(awdlCoexAdded);
    itlAWDLSyncOn = 1; run(1); itlAWDLSyncOn = 0; run(29); assert(awdlCoexAdded);       // starts over
    awdlCoexLastDataUS = now; run(29); assert(awdlCoexAdded);                         // data moved
    s.sc_flags = IWX_FLAG_BGSCAN; run(10); assert(awdlCoexAdded); s.sc_flags = 0;     // not during a scan
    run(1); assert(!awdlCoexAdded && !awdlCoexWant && it.removes == 1 && it.cancels == 1 && text == "resting; rests 1");
    run(1000); assert(it.removes == 1 && it.adds == 0);
    // Back at the first look after AWDL is on.
    itlAWDLSyncOn = 1; it.awdlCoexRest(sc);
    assert(awdlCoexAdded && awdlCoexWant && it.adds == 1 && text == "listening; rests 1");
    run(100); assert(it.adds == 1);
    // It can't be added: once a second, ten times, then not before the next rest.
    itlAWDLSyncOn = 0; run(31); it.adds = 0; it.fails = true; itlAWDLSyncOn = 1; run(60);
    assert(!awdlCoexAdded && it.adds == 10);
    it.fails = false; awdlCoexAdded = true; run(1); itlAWDLSyncOn = 0; run(31); assert(!awdlCoexAdded);
    // AWDL comes on while the Mac joins a network or has none: the listener is wanted at once and added by the join.
    s.sc_ic.ic_state = IEEE80211_S_SCAN; it.adds = 0; itlAWDLSyncOn = 1; it.awdlCoexRest(sc);
    assert(awdlCoexWant && !it.adds);
    s.sc_ic.ic_state = IEEE80211_S_RUN; awdlCoexAdded = true; run(5); assert(!it.adds);
    // Resting over a new association, and nothing while the firmware's state is unknown.
    itlAWDLSyncOn = 0; run(31); s.sc_generation = awdlCoexGeneration = 2; run(5); awdlCoexStationReadyGen = 2; run(5);
    assert(!awdlCoexWant && !it.adds);
    awdlCoexBrokenGeneration = 2; itlAWDLSyncOn = 1; run(5); assert(!it.adds && awdlCoexWant);
    awdlCoexBrokenGeneration = -1; run(2); assert(it.adds == 1 && awdlCoexAdded);

    // Low-power beacons: from the first beacon of this access point at 1 or 6 Mbit/s on, one more command each time it changes.
    const uint32_t cck = 0, ofdm = 1 << 8;
    const auto power = [&] { iwx_mac_power_cmd cmd = {}; it.iwx_power_build_cmd(sc, &node, &cmd); return cmd; };
    node.in_ni.ni_dtimperiod = 1; node.in_ni.ni_intval = 100;
    assert(!(power().flags & IWX_POWER_FLAGS_LPRX_ENA_MSK));
    beacon(sc, 0x80, other, cck); beacon(sc, 0x50, ap, cck);
    assert(!itlBeaconSeen);
    beacon(sc, 0x80, ap, cck); beacon(sc, 0x80, ap, cck); beacon(sc, 0x80, ap, ofdm | 0xc000);
    assert(refreshes == 1 && (power().flags & IWX_POWER_FLAGS_LPRX_ENA_MSK) && power().lprx_rssi_threshold == 75);
    beacon(sc, 0x80, ap, ofdm | 4);
    assert(refreshes == 2 && !(power().flags & IWX_POWER_FLAGS_LPRX_ENA_MSK) && (power().flags & IWX_POWER_FLAGS_POWER_MANAGEMENT_ENA_MSK));
    beacon(sc, 0x80, ap, 1); beacon(sc, 0x80, ap, 2 << 8); assert(refreshes == 2);   // 2 Mbit/s; not a legacy rate
    beacon(sc, 0x80, ap, ofdm); assert(power().flags & IWX_POWER_FLAGS_LPRX_ENA_MSK);
    itlPsm = false; assert(!(power().flags & (IWX_POWER_FLAGS_LPRX_ENA_MSK | IWX_POWER_FLAGS_POWER_MANAGEMENT_ENA_MSK)));
    itlPsm = true; itlLprxFlag = false; assert(!(power().flags & IWX_POWER_FLAGS_LPRX_ENA_MSK));

    // Checksums: whole IPv4 and IPv6 packets of the access point that the card found good, and nothing else.
    const auto csum = [&](uint16_t flags, uint8_t fc0 = 0x88, const uint8_t *from = nullptr, size_t size = 100, uint8_t qos = 0) {
        Frame f; f.bytes.assign(size, 0); f.bytes[0] = fc0; f.bytes[1] = 2; memcpy(&f.bytes[10], from ? from : ap, 6);
        if (size > 24) f.bytes[24] = qos;
        const iwx_rx_mpdu_desc desc = {flags};
        iwx_rx_checksum(sc, &f, &desc, false);
        return f.sets ? int(f.flags | f.value << 16) : 0;
    };
    const int ip = MBUF_CSUM_DID_IP | MBUF_CSUM_IP_GOOD, data = int(MBUF_CSUM_DID_DATA | MBUF_CSUM_PSEUDO_HDR | 0xffffu << 16);
    for (unsigned l3 = 0; l3 < 16; l3++)
        for (unsigned bits = 0; bits < 16; bits++) {
            const bool v4 = l3 == 1 && (bits & 1), l4 = (bits & 2) && (v4 || l3 == 4);
            assert(csum(uint16_t(l3 << 4 | bits | 0xff00)) == ((v4 ? ip : 0) | (l4 ? data : 0)));
        }
    assert(csum(0x13, 0x08) == (ip | data) && !csum(0x13, 0x80) && !csum(0x13, 0x88, other) && !csum(0x13, 0x88, ap, 26));
    assert(!csum(0x13, 0x88, ap, 100, 0x80));                                          // an A-MSDU left whole
    s.sc_device_family = IWX_DEVICE_FAMILY_AX210; assert(!csum(0x13)); s.sc_device_family = IWX_DEVICE_FAMILY_22000;
    s.sc_ic.ic_opmode = IEEE80211_M_MONITOR; assert(!csum(0x13)); s.sc_ic.ic_opmode = IEEE80211_M_STA;
    itlRxCsumFlag = false; assert(!csum(0x13)); itlRxCsumFlag = true;

    // A join has worked once a data frame of the access point decrypts, and the card's own checksums once TCP is answered.
    auto &trial = s.sc_mld.trial;
    const auto rx = [&](bool decrypted, bool tcp = false) {
        Frame f; f.bytes.assign(26 + (decrypted ? 8 : 0) + 8, 0); f.bytes[0] = 0x88; f.bytes[1] = 2; memcpy(&f.bytes[10], ap, 6);
        uint8_t head[40] = {0x45}; head[9] = 6; head[33] = tcp ? 0x10 : 2; f.bytes.insert(f.bytes.end(), head, head + 40);
        const iwx_rx_mpdu_desc desc = {};
        iwx_rx_checksum(sc, &f, &desc, decrypted);
    };
    s.sc_ic.ic_flags = IEEE80211_F_RSNON; node.in_ni.ni_rsncipher = IEEE80211_CIPHER_CCMP;
    trial.begin(0); rx(false); assert(!trial.worked); rx(true); assert(trial.worked);
    trial.begin(0); node.in_ni.ni_rsncipher = IEEE80211_CIPHER_TKIP; rx(false); assert(trial.worked);
    trial.begin(0); s.sc_ic.ic_flags = 0; rx(false); assert(trial.worked);
    rx(true, true); assert(!itlTxProof.proven);
    itlTraffic.reset(); itlTcmFlag = false; rx(true); assert(!itlTraffic.airtimeUS && !itlTraffic.priority); itlTcmFlag = true;
    {   // 1500 bytes for the traffic monitor: voice, at a rate it knows
        Frame f; f.bytes.assign(1500, 0); f.bytes[0] = 0x88; f.bytes[1] = 2; memcpy(&f.bytes[10], ap, 6); f.bytes[24] = 6;
        iwx_rx_mpdu_desc desc = {}; desc.v1.rate_n_flags = ofdm;
        iwx_rx_checksum(sc, &f, &desc, true);
        const uint32_t kbps = ItlTxLimit::rateKbps(ofdm);
        assert(itlTraffic.priority == 1 && itlTraffic.airtimeUS == (kbps ? 12000000 / kbps : 0));
        itlTraffic.reset();
    }
    itlTxProof.use(1); rx(true); assert(!itlTxProof.proven); itlRxCsumFlag = false; rx(true, true); assert(itlTxProof.proven);
    itlTxProof = {}; itlTxProof.use(1); rx(false, true); assert(itlTxProof.proven); itlRxCsumFlag = true;

    // A-MPDU limits
    ieee80211_node &ni = node.in_ni;
    const auto limits = [&](uint32_t flags, uint8_t ht, unsigned vht, unsigned he) {
        ni.ni_flags = flags; ni.ni_ampdu_param = ht; ni.ni_vhtcaps = vht << 23 | 0x71; ni.ni_he_cap_elem.mac_cap_info[3] = uint8_t(he << 3 | 0x82);
        const ItlAmpdu::Limits l = iwx_ampdu_limits(&ni);
        return l.length * 10 + l.spacing;
    };
    assert(limits(IEEE80211_NODE_HT, 0x17, 7, 3) == 35);                              // 64 KB, 4 us
    assert(limits(IEEE80211_NODE_HT, 0x1d, 0, 0) == 17);                              // a router that takes 16 KB, 16 us
    assert(limits(IEEE80211_NODE_HT | IEEE80211_NODE_VHT, 0x1b, 7, 3) == 76);         // 1 MB, 8 us
    assert(limits(IEEE80211_NODE_HT | IEEE80211_NODE_HE, 0x17, 0, 3) == 65);          // Wi-Fi 6 at 2.4 GHz: 512 KB, was 64
    assert(limits(IEEE80211_NODE_HT | IEEE80211_NODE_VHT | IEEE80211_NODE_HE, 0x03, 7, 2) == 90);
    assert(limits(IEEE80211_NODE_HT | IEEE80211_NODE_VHT | IEEE80211_NODE_HE, 0x03, 7, 3) == 90);   // 4 MB at most
    puts("AX200 family battery and speed, as iwlwifi: passed (host only)");
}
"""
names = [defines(register, "IWX_POWER_"), defines(header, r"IEEE80211_(?:FC0_(?:TYPE|SUBTYPE)|QOS_(?:AMSDU|TID))"),
         defines((root / "itl80211/openbsd/net80211/ieee80211_node.h").read_text(), r"IEEE80211_NODE_(?:HT|VHT|HE)\b"),
         "\n".join(re.findall(r"^#define IWX_STA_FLG_MAX_AGG_SIZE_(?:SHIFT|4M) .*$", register, re.M))]
structs = struct(register, "iwx_mac_power_cmd") + "".join(struct(header, n) for n in ("ieee80211_frame", "ieee80211_qosframe_addr4"))
code = "\n".join([method("awdlCoexRest"), method("iwx_power_build_cmd"), helper("iwx_rx_checksum"),
                  block(source.index("static ItlAmpdu::Limits iwx_ampdu_limits("))])
for key, value in (("DEFINES", "\n".join(names)), ("STRUCTS", structs), ("CODE", code), ("BEACON", beacon)):
    program = program.replace("@" + key + "@", value)
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-power-") as directory:
    test, output = Path(directory) / "test.cpp", Path(directory) / "test"
    test.write_text(program)
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-w", "-I" + str(root / "include"), "-I" + str(root / "itlwm/hal_iwx"), "-fsanitize=address,undefined",
                    str(test), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
