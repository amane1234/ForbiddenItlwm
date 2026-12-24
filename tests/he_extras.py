#!/usr/bin/env python3
"""Small pieces of iwlwifi's defaults in the driver's own code: the extended capabilities of the association request, the
PPE thresholds in the Wi-Fi 6 capabilities, UORA and the narrow uploads read from a beacon, what the firmware is told, and which channel
switches of the access point are followed."""
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
base = root / "itl80211/openbsd/net80211"
output, inp = (base / "ieee80211_output.c").read_text(), (base / "ieee80211_input.c").read_text()
header, driver = (base / "ieee80211.h").read_text(), (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
register = (root / "itlwm/hal_iwx/if_iwxreg.h").read_text()


def function(text, name):
    match = re.search(r"^[\w ]+\*?\n" + name + r"\([^;{]*\)\n\{.*?^\}\n", text, re.M | re.S)
    assert match, name
    return match.group(0)


def scan_flags(version):
    body = driver[driver.index(f"int ItlIwx::\niwx_umac_scan_{version}("):]
    return body[:body.index("\n}\n")]


for version in ("v12", "v14"):
    assert "iwx_scan_ebs_flags(sc, (gen_flags & IWX_UMAC_SCAN_GEN_FLAGS_V2_FRAGMENTED_LMAC1) != 0)" in scan_flags(version)
flags = "\n".join(re.findall(r"^#define IWX_(?:SCAN_CHANNEL_FLAG_|HE_TRIG_RND_ALLOC|HE_RU_2MHZ_BLOCK).*$", register, re.M))

program = r"""
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <ItlHeCaps.hpp>
typedef uint8_t u_int8_t;
#define htole32(x) (x)
#define le32toh(x) (x)
enum { IEEE80211_ELEMID_XCAPS = 127, IEEE80211_ELEMID_EXTENSION = 255, IEEE80211_ELEMID_EXT_UORA = 37, IEEE80211_CHAN_DFS = 1 };
// XCAPS_LEN
// FLAGS
#define IWX_UCODE_TLV_FLAGS_EBS_SUPPORT (1u << 25)
#define IEEE80211_CHAN_MAX 255
struct ieee80211_channel { int ic_flags; int ic_freq, ic_center_freq1; };
#define IEEE80211_CHAN_ANYC ((ieee80211_channel *)-1)
struct ieee80211_node { uint8_t ni_uora; bool ni_narrow_ru; ieee80211_channel *ni_chan; int ni_chw; };
struct ieee80211com { bool ic_linux_ies; std::vector<ieee80211_node *> ic_tree; ieee80211_node *ic_bss; ieee80211_channel ic_channels[256];
    uint8_t ic_chan_active[32]; void (*ic_chanswitch)(ieee80211com *, ieee80211_channel *, int, int); int ic_csa_pending; };
enum { IEEE80211_ELEMID_CSA = 37, IEEE80211_ELEMID_XCSA = 60, IEEE80211_CSA_COUNT_MIN = 2, IEEE80211_CHAN_2GHZ = 0x80, IEEE80211_CHAN_5GHZ = 0x100,
    IEEE80211_CHAN_WIDTH_20_NOHT = 0, IEEE80211_CHAN_WIDTH_20 = 1, IEEE80211_CHAN_WIDTH_40 = 2, IEEE80211_CHAN_WIDTH_80 = 3 };
#define IEEE80211_IS_CHAN_2GHZ(c) (((c)->ic_flags & IEEE80211_CHAN_2GHZ) != 0)
#define isclr(a, i) (((a)[(i) / 8] & 1 << (i) % 8) == 0)
static int to, calls;
struct iwx_softc { ieee80211com sc_ic; uint32_t sc_capaflags; };
struct iwx_he_sta_context_cmd { uint32_t flags; uint8_t rand_alloc_ecwmin, rand_alloc_ecwmax; };
#define RB_FOREACH(v, name, tree) for (size_t i_ = 0; i_ < (tree)->size() && ((v) = (*(tree))[i_], true); i_++)
static bool itlEbsFlag = true, itlEbsWorked = true;
// FUNCTIONS

int main()
{
    uint8_t out[32];
    const auto xcaps = [&](bool twt, bool transition, bool opmode, bool linux_bits) {
        memset(out, 0xee, sizeof(out));
        assert(ieee80211_add_xcaps(out, twt, transition, opmode, linux_bits) == out + 12 && out[0] == 127 && out[1] == 10 && out[12] == 0xee);
        std::vector<int> bits;
        for (int i = 0; i < 80; i++) if (out[2 + i / 8] & 1 << i % 8) bits.push_back(i);
        return bits;
    };
    typedef std::vector<int> Bits;
    assert(xcaps(false, false, false, false).empty());
    assert((xcaps(true, true, true, true) == Bits{2, 19, 62, 63, 64, 77}));     // ECSA, BSS transition, operating mode, 8 packets, TWT
    assert((xcaps(true, false, false, false) == Bits{77}));

    // from a beacon: UORA and bit 79; a cut element isn't read, and what a beacon no longer says is gone
    ieee80211_node ni = {9, true, nullptr};
    std::vector<uint8_t> b = {1, 1, 0x82, 255, 2, 37, 0x2a, 127, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80};
    ieee80211_setup_he_extras(&ni, b.data(), b.data() + b.size()); assert(ni.ni_uora == 0x2a && ni.ni_narrow_ru);
    std::vector<uint8_t> cut(b.begin(), b.end() - 1);
    ieee80211_setup_he_extras(&ni, cut.data(), cut.data() + cut.size()); assert(ni.ni_uora == 0x2a && !ni.ni_narrow_ru);
    ieee80211_setup_he_extras(&ni, b.data(), b.data() + 3); assert(!ni.ni_uora && !ni.ni_narrow_ru);

    // to the firmware
    ieee80211_channel radar = {IEEE80211_CHAN_DFS, 0, 0}, plain = {0, 0, 0};
    ieee80211_node near = {0, false, &radar}, far = {0, false, &plain};
    iwx_softc sc = {{true, {}}, IWX_UCODE_TLV_FLAGS_EBS_SUPPORT};
    const auto he = [&](ieee80211_channel *c) { ni.ni_chan = c; iwx_he_sta_context_cmd cmd = {1, 0, 0}; iwx_he_extras(&sc, &ni, &cmd); return cmd; };
    ni.ni_uora = 0x2a; ni.ni_narrow_ru = true;
    assert(he(&plain).flags == (1 | IWX_HE_TRIG_RND_ALLOC) && he(&plain).rand_alloc_ecwmin == 2 && he(&plain).rand_alloc_ecwmax == 5);
    ni.ni_uora = 0; sc.sc_ic.ic_tree = {&ni, &far};
    assert(he(&radar).flags == 1);
    sc.sc_ic.ic_tree.push_back(&near); assert(he(&radar).flags == (1 | IWX_HE_RU_2MHZ_BLOCK) && he(&plain).flags == 1);
    sc.sc_ic.ic_linux_ies = false; assert(he(&radar).flags == 1); sc.sc_ic.ic_linux_ies = true;
    sc.sc_ic.ic_tree.clear(); ni.ni_narrow_ru = false; assert(he(&radar).flags == (1 | IWX_HE_RU_2MHZ_BLOCK));

    // energy based scans
    assert(iwx_scan_ebs_flags(&sc, false) == 7 && iwx_scan_ebs_flags(&sc, true) == 15);
    itlEbsWorked = false; assert(!iwx_scan_ebs_flags(&sc, true)); itlEbsWorked = true;
    itlEbsFlag = false; assert(!iwx_scan_ebs_flags(&sc, false)); itlEbsFlag = true;
    sc.sc_capaflags = 0; assert(!iwx_scan_ebs_flags(&sc, false));

    // Channel switches from channel 36, or 6: to 149, or 11. 0: not followed.
    static ieee80211com ic;
    static ieee80211_node bss;
    for (int i = 1; i < 178; i++) {
        ieee80211_channel &c = ic.ic_channels[i];
        c.ic_flags = i <= 14 ? IEEE80211_CHAN_2GHZ : IEEE80211_CHAN_5GHZ; c.ic_freq = i <= 14 ? 2407 + 5 * i : 5000 + 5 * i;
        c.ic_center_freq1 = i >= 149 && i <= 161 ? 5775 : i >= 36 && i <= 48 ? 5210 : 0;
    }
    memset(ic.ic_chan_active, 0xff, sizeof(ic.ic_chan_active));
    ic.ic_bss = &bss;
    ic.ic_chanswitch = [](ieee80211com *c, ieee80211_channel *chan, int, int) { calls++; to = chan ? int(chan - c->ic_channels) : 0; };
    const auto follow = [&](int from, int width, std::vector<uint8_t> e) {
        bss.ni_chan = &ic.ic_channels[from]; bss.ni_chw = width; ic.ic_csa_pending = 0; to = calls = 0;
        const uint8_t *csa = nullptr;
        for (size_t i = 0; i < e.size(); i += 2 + e[i + 1]) if (e[i] == 37) csa = e.data() + i;
        ieee80211_recv_csa(&ic, csa, e.data(), e.data() + e.size());
        return to;
    };
    enum { W20 = IEEE80211_CHAN_WIDTH_20, W40 = IEEE80211_CHAN_WIDTH_40, W80 = IEEE80211_CHAN_WIDTH_80 };
    assert(follow(36, W20, {37, 3, 0, 149, 5}) == 149 && follow(36, W80, {37, 3, 0, 149, 5}) == 149 && !follow(36, W40, {37, 3, 0, 149, 5}));
    // 20 MHz stays 20 MHz, or isn't followed
    assert(follow(36, W20, {37, 3, 0, 149, 5, 62, 1, 0}) == 149 && follow(36, W20, {37, 3, 0, 149, 5, 62, 1, 0, 196, 5, 194, 3, 0, 0, 0}) == 149);
    assert(!follow(36, W20, {37, 3, 0, 149, 5, 62, 1, 1}) && !follow(36, W20, {37, 3, 0, 149, 5, 196, 5, 194, 3, 1, 155, 0}) &&
           !follow(36, W20, {37, 3, 0, 149, 5, 194, 3, 0, 151, 0}));
    // and so with 80 MHz
    assert(follow(36, W80, {37, 3, 0, 149, 5, 62, 1, 1, 196, 5, 194, 3, 1, 155, 0}) == 149);
    assert(!follow(36, W80, {37, 3, 0, 149, 5, 62, 1, 1}) && !follow(36, W80, {37, 3, 0, 149, 5, 62, 1, 0}) &&
           !follow(36, W80, {37, 3, 0, 149, 5, 194, 3, 1, 42, 0}) && !follow(36, W80, {37, 3, 0, 149, 5, 194, 3, 0, 151, 0}));
    // the extended announcement: beside the other, alone, too short, at 6 GHz, and at 2.4 GHz
    assert(follow(36, W20, {37, 3, 0, 149, 5, 60, 4, 0, 124, 149, 5}) == 149 && !follow(36, W20, {37, 3, 0, 149, 5, 60, 4, 0, 115, 40, 5}));
    assert(follow(36, W80, {60, 4, 1, 128, 149, 5, 194, 3, 1, 155, 0}) == 149 && !follow(36, W20, {60, 3, 0, 124, 149}));
    assert(!follow(36, W20, {60, 4, 0, 131, 149, 5}) && !follow(36, W20, {37, 3, 0, 149, 5, 60, 4, 0, 131, 149, 5}));
    assert(follow(6, W20, {60, 4, 0, 81, 11, 5}) == 11 && !follow(6, W20, {60, 4, 0, 81, 149, 5}) && !follow(6, W20, {60, 4, 0, 131, 9, 5}));
    // withdrawn, once
    ic.ic_csa_pending = 1; calls = 0; ieee80211_recv_csa(&ic, nullptr, out, out); ieee80211_recv_csa(&ic, nullptr, out, out);
    assert(calls == 1 && !ic.ic_csa_pending);

    // the thresholds are as long as their first byte says: two streams, two widths, twice 3 bits each, after 7 bits
    static_assert((ItlHeCaps::thresholds[0] & 7) == 1 && (ItlHeCaps::thresholds[0] >> 3 & 15) == 12, "NSS and widths");
    static_assert((7 + 2 * 2 * 6 + 7) / 8 == ItlHeCaps::kThresholds, "length");
    puts("iwlwifi's smaller defaults: passed (host only)");
}
"""
length = re.search(r"^#define\s+IEEE80211_TWT_XCAPS_LEN.*$", header + output, re.M)
assert length
program = program.replace("// XCAPS_LEN", length.group(0)).replace("// FLAGS", flags).replace("// FUNCTIONS", "\n".join(
    [function(inp, "ieee80211_class_in_band"), function(inp, "ieee80211_recv_csa"), function(output, "ieee80211_add_xcaps"), function(inp, "ieee80211_setup_he_extras"),
     function(driver, "iwx_he_extras"), function(driver, "iwx_scan_ebs_flags")]))
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-he-extras-") as directory:
    src, out = Path(directory) / "test.cpp", Path(directory) / "test"
    src.write_text(program)
    subprocess.run(["xcrun", "clang++", "-std=c++17", "-w", "-I" + str(root / "include"), "-fsanitize=address,undefined",
                    str(src), "-o", str(out)], check=True)
    subprocess.run([str(out)], check=True)
