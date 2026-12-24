// The HE (Wi-Fi 6) capabilities the Mac announces, after iwl_iftype_cap and iwl_nvm_fixup_sband_iftd() of Linux's
// iwl-nvm-parse.c. An access point only uses what is announced here: without SU BEAMFORMEE it doesn't steer its
// transmission towards the Mac and doesn't group it with others (downlink MU-MIMO), without STBC RX it doesn't send its
// second stream as a repeat of the first where the signal is weak.
//
// Left out against Linux: 1024-QAM on small resource units, which it leaves out too for the HR radio of the AX200 and AX201.
#pragma once

#include <stdint.h>
#include <string.h>

namespace ItlHeCaps {

struct Card {
    bool twoChains;    // two antennas for both directions, and MIMO not turned off
    bool width40on2;   // 40 MHz at 2.4 GHz
    bool band5;
    bool width160;
    bool twt;          // offer to be a TWT requester
    bool basic;        // -itlwmhebasic: only what the driver announced before
};

constexpr unsigned kMacBytes = 6, kPhyBytes = 11;

// The bits, by octet of the element. The names are those of ieee80211.h without the IEEE80211_HE_ prefix.
constexpr uint8_t MAC0_HTC_HE = 0x01, MAC0_TWT_REQ = 0x02;
constexpr uint8_t MAC1_TF_MAC_PAD_DUR_16US = 0x08, MAC1_MULTI_TID_RX_8 = 0x70;
constexpr uint8_t MAC2_32BIT_BA_BITMAP = 0x20;
constexpr uint8_t MAC3_OMI_CONTROL = 0x02, MAC3_RX_CTRL_FRAME_TO_MULTIBSS = 0x80;
constexpr uint8_t MAC4_AMSDU_IN_AMPDU = 0x40, MAC4_MULTI_TID_TX_B39 = 0x80;
constexpr uint8_t MAC5_MULTI_TID_TX_B40_B41 = 0x03, MAC5_UL_2x996_TONE_RU = 0x08, MAC5_HE_DYNAMIC_SM_PS = 0x20,
    MAC5_HT_VHT_TRIG_FRAME_RX = 0x80;
constexpr uint8_t PHY0_40_IN_2G = 0x02, PHY0_40_80_IN_5G = 0x04, PHY0_160_IN_5G = 0x08;
constexpr uint8_t PHY1_PREAMBLE_PUNC_RX = 0x0f, PHY1_DEVICE_CLASS_A = 0x10, PHY1_LDPC = 0x20;
constexpr uint8_t PHY2_NDP_4X_LTF_3_2US = 0x02, PHY2_STBC_TX_UNDER_80 = 0x04, PHY2_STBC_RX_UNDER_80 = 0x08;
constexpr uint8_t PHY3_DCM_TX_BPSK = 0x01, PHY3_DCM_RX_BPSK = 0x08;   // one stream each way (the stream bits are 0)
constexpr uint8_t PHY4_SU_BEAMFORMEE = 0x01, PHY4_STS_UNDER_80_8 = 0x1c, PHY4_STS_ABOVE_80_8 = 0xe0;
constexpr uint8_t PHY5_SND_DIM_UNDER_80_2 = 0x01, PHY5_SND_DIM_ABOVE_80_2 = 0x08;
constexpr uint8_t PHY6_TRIG_SU_BF_FB = 0x04, PHY6_TRIG_MU_BF_FB = 0x08, PHY6_PPE_THRESHOLDS = 0x80;
constexpr uint8_t PHY7_POWER_BOOST = 0x02, PHY7_4X_LTF_0_8US = 0x04, PHY7_MAX_NC_1 = 0x08, PHY7_MAX_NC_2 = 0x10;
constexpr uint8_t PHY8_20_IN_40_2G = 0x02, PHY8_20_IN_160 = 0x04, PHY8_80_IN_160 = 0x08;
constexpr uint8_t PHY9_SU_USING_MU_COMP_SIGB = 0x10, PHY9_SU_USING_MU_NON_COMP_SIGB = 0x20, PHY9_NOMINAL_PAD_16US = 0x80,
    PHY9_NOMINAL_PAD_RESERVED = 0xc0;
constexpr uint8_t PHY10_HE_MU_M1RU_MAX_LTF = 0x40;
constexpr unsigned kThresholds = 4;     // the PPE thresholds: 8 us of padding for the highest rates
constexpr uint8_t thresholds[kThresholds] = {0x61, 0x1c, 0xc7, 0x71};

inline void fill(const Card &card, uint8_t mac[kMacBytes], uint8_t phy[kPhyBytes])
{
    memset(mac, 0, kMacBytes);
    memset(phy, 0, kPhyBytes);
    mac[0] = uint8_t(MAC0_HTC_HE | (card.twt ? MAC0_TWT_REQ : 0));
    mac[1] = MAC1_TF_MAC_PAD_DUR_16US;
    mac[2] = MAC2_32BIT_BA_BITMAP;
    mac[4] = MAC4_AMSDU_IN_AMPDU;
    if (card.width40on2)
        phy[0] |= PHY0_40_IN_2G;
    if (card.band5)
        phy[0] |= PHY0_40_80_IN_5G;
    if (card.width160)
        phy[0] |= PHY0_160_IN_5G;
    phy[1] = PHY1_DEVICE_CLASS_A | PHY1_LDPC;
    phy[2] = PHY2_NDP_4X_LTF_3_2US;
    phy[7] = PHY7_4X_LTF_0_8US;
    phy[9] = PHY9_NOMINAL_PAD_16US | PHY9_SU_USING_MU_COMP_SIGB | PHY9_SU_USING_MU_NON_COMP_SIGB;
    if (card.basic)
        return;

    mac[1] |= MAC1_MULTI_TID_RX_8;
    mac[3] = MAC3_OMI_CONTROL | MAC3_RX_CTRL_FRAME_TO_MULTIBSS;
    mac[4] |= MAC4_MULTI_TID_TX_B39;
    mac[5] = MAC5_MULTI_TID_TX_B40_B41 | MAC5_UL_2x996_TONE_RU | MAC5_HE_DYNAMIC_SM_PS | MAC5_HT_VHT_TRIG_FRAME_RX;
    phy[1] |= PHY1_PREAMBLE_PUNC_RX;
    phy[2] |= PHY2_STBC_RX_UNDER_80;
    phy[3] = PHY3_DCM_TX_BPSK | PHY3_DCM_RX_BPSK;
    phy[4] = PHY4_SU_BEAMFORMEE | PHY4_STS_UNDER_80_8 | PHY4_STS_ABOVE_80_8;
    phy[6] = PHY6_TRIG_SU_BF_FB | PHY6_TRIG_MU_BF_FB | PHY6_PPE_THRESHOLDS;
    phy[7] |= PHY7_POWER_BOOST | (card.twoChains ? PHY7_MAX_NC_2 : PHY7_MAX_NC_1);
    phy[8] = PHY8_20_IN_40_2G | (card.width160 ? PHY8_20_IN_160 | PHY8_80_IN_160 : 0);
    phy[9] |= PHY9_NOMINAL_PAD_RESERVED;    // the thresholds say it
    phy[10] = PHY10_HE_MU_M1RU_MAX_LTF;
    if (card.twoChains) {
        phy[2] |= PHY2_STBC_TX_UNDER_80;
        phy[5] = PHY5_SND_DIM_UNDER_80_2 | PHY5_SND_DIM_ABOVE_80_2;
    }
}

// The A-MPDU length exponent extension in octet 3 of the MAC capabilities: how much longer than the VHT (5 GHz) or HT
// (2.4 GHz) limit a received A-MPDU may be. By band, as Linux.
inline uint8_t ampduExtension(bool band5) { return band5 ? 0x08 : 0x18; }

}  // namespace ItlHeCaps
