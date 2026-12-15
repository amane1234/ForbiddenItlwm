// The C originals that ForbiddenCoreRust's ie.rs replaces: the element loops of ieee80211_recv_probe_resp() and
// ieee80211_recv_assoc_resp() in itl80211/openbsd/net80211/ieee80211_input.c (the #else branches of ITL_RUST), copied
// verbatim, with the variables around them declared here. If you change the C, change this copy and the Rust.
#pragma once
#include "RsnReference.hpp"
#include <stdint.h>

#define IEEE80211_ELEMID_SSID 0
#define IEEE80211_ELEMID_RATES 1
#define IEEE80211_ELEMID_DSPARMS 3
#define IEEE80211_ELEMID_TIM 5
#define IEEE80211_ELEMID_EDCAPARMS 12
#define IEEE80211_ELEMID_CSA 37
#define IEEE80211_ELEMID_ERP 42
#define IEEE80211_ELEMID_HTCAPS 45
#define IEEE80211_ELEMID_XRATES 50
#define IEEE80211_ELEMID_HTOP 61
#define IEEE80211_ELEMID_VHT_CAP 191
#define IEEE80211_ELEMID_VHT_OPMODE 192
#define IEEE80211_ELEMID_EXTENSION 255
#define IEEE80211_ELEMID_EXT_HE_CAPABILITY 35
#define IEEE80211_ELEMID_EXT_HE_OPERATION 36
#define IEEE80211_ELEMID_EXT_UORA 37
#define IEEE80211_ELEMID_EXT_HE_MU_EDCA 38
#define IEEE80211_ELEMID_EXT_HE_SPR 39
#define IEEE80211_ELEMID_EXT_HE_6GHZ_CAPA 59
#define IEEE80211_ELEMID_EXT_MAX_CHANNEL_SWITCH_TIME 34
#define IEEE80211_ELEMID_EXT_MULTIPLE_BSSID_CONFIGURATION 55
#define IEEE80211_ELEMID_RSN 48
#define IEEE80211_ELEMID_RSNXE 244
#define IEEE80211_ELEMID_VENDOR 221

struct IeRef {
    const u_int8_t *ssid, *csa, *rates, *xrates, *rsnie, *rsnxeie, *edcaie, *htcaps, *htop, *vhtcap, *vhtopmode,
        *wpaie, *wmmie, *hecap, *heopmode, *he_mu_edca;
    u_int8_t chan, erp, dtim_count, dtim_period;
    uint32_t toosmall;
};

static inline IeRef refProbeResp(const u_int8_t *frm, const u_int8_t *efrm, u_int8_t bchan) {
    struct { struct { uint32_t is_rx_elem_toosmall; } ic_stats; } icv = {}, *ic = &icv;
    const u_int8_t *ssid = NULL;
    const u_int8_t *csa = NULL;
    const u_int8_t *rates = NULL;
    const u_int8_t *xrates = NULL;
    const u_int8_t *rsnie = NULL;
    const u_int8_t *rsnxeie = NULL;
    const u_int8_t *edcaie = NULL;
    const u_int8_t *htcaps = NULL;
    const u_int8_t *htop = NULL;
    const u_int8_t *vhtcap = NULL;
    const u_int8_t *vhtopmode = NULL;
    const u_int8_t *wpaie = NULL;
    const u_int8_t *wmmie = NULL;
    const u_int8_t *hecap = NULL;
    const u_int8_t *heopmode = NULL;
    const u_int8_t *he_mu_edca = NULL;
    u_int8_t chan = bchan, erp = 0, dtim_count = 0, dtim_period = 0;
    while (frm + 2 <= efrm) {
        if (frm + 2 + frm[1] > efrm) {
            ic->ic_stats.is_rx_elem_toosmall++;
            break;
        }
        switch (frm[0]) {
            case IEEE80211_ELEMID_SSID:
                ssid = frm;
                break;
            case IEEE80211_ELEMID_CSA:
                csa = frm;
                break;
            case IEEE80211_ELEMID_RATES:
                rates = frm;
                break;
            case IEEE80211_ELEMID_DSPARMS:
                if (frm[1] < 1) {
                    ic->ic_stats.is_rx_elem_toosmall++;
                    break;
                }
                chan = frm[2];
                break;
            case IEEE80211_ELEMID_XRATES:
                xrates = frm;
                break;
            case IEEE80211_ELEMID_ERP:
                if (frm[1] < 1) {
                    ic->ic_stats.is_rx_elem_toosmall++;
                    break;
                }
                erp = frm[2];
                break;
            case IEEE80211_ELEMID_VHT_CAP:
                vhtcap = frm;
                break;
            case IEEE80211_ELEMID_VHT_OPMODE:
                vhtopmode = frm;
                break;
            case IEEE80211_ELEMID_RSN:
                rsnie = frm;
                break;
            case IEEE80211_ELEMID_RSNXE:
                rsnxeie = frm;
                break;
            case IEEE80211_ELEMID_EDCAPARMS:
                edcaie = frm;
                break;
            case IEEE80211_ELEMID_HTCAPS:
                htcaps = frm;
                break;
            case IEEE80211_ELEMID_HTOP:
                /* OpenBSD b5c5cec: reject off-primary HT/VHT beacons below. */
                if (frm[1] < 22) {
                    ic->ic_stats.is_rx_elem_toosmall++;
                    break;
                }
                htop = frm;
                chan = frm[2];
                break;
            case IEEE80211_ELEMID_TIM:
                if (frm[1] > 3) {
                    dtim_count = frm[2];
                    dtim_period = frm[3];
                }
                break;
            case IEEE80211_ELEMID_VENDOR:
                if (frm[1] < 4) {
                    ic->ic_stats.is_rx_elem_toosmall++;
                    break;
                }
                if (memcmp(frm + 2, MICROSOFT_OUI, 3) == 0) {
                    if (frm[5] == 1)
                        wpaie = frm;
                    else if (frm[1] >= 5 &&
                             frm[5] == 2 && frm[6] == 1)
                        wmmie = frm;
                }
                break;
            case IEEE80211_ELEMID_EXTENSION:
                if (frm[1] < 1)
                    break;
                switch (frm[2]) {
                    case IEEE80211_ELEMID_EXT_HE_MU_EDCA:
                        if (frm[1] == 14) he_mu_edca = frm + 3;
                        break;
                    case IEEE80211_ELEMID_EXT_HE_CAPABILITY:
                        hecap = frm;
                        break;
                    case IEEE80211_ELEMID_EXT_HE_OPERATION:
                        heopmode = frm;
                        break;
                    case IEEE80211_ELEMID_EXT_UORA:
                        break;
                    case IEEE80211_ELEMID_EXT_MAX_CHANNEL_SWITCH_TIME:
                        break;
                    case IEEE80211_ELEMID_EXT_MULTIPLE_BSSID_CONFIGURATION:
                        break;
                    case IEEE80211_ELEMID_EXT_HE_SPR:
                        break;
                    case IEEE80211_ELEMID_EXT_HE_6GHZ_CAPA:
                        break;
                }
                break;
        }
        frm += 2 + frm[1];
    }
    return IeRef{ssid, csa, rates, xrates, rsnie, rsnxeie, edcaie, htcaps, htop, vhtcap, vhtopmode, wpaie, wmmie, hecap,
                 heopmode, he_mu_edca, chan, erp, dtim_count, dtim_period, icv.ic_stats.is_rx_elem_toosmall};
}

static inline IeRef refAssocResp(const u_int8_t *frm, const u_int8_t *efrm) {
    struct { struct { uint32_t is_rx_elem_toosmall; } ic_stats; } icv = {}, *ic = &icv;
    const u_int8_t *rates = NULL;
    const u_int8_t *xrates = NULL;
    const u_int8_t *edcaie = NULL;
    const u_int8_t *wmmie = NULL;
    const u_int8_t *htcaps = NULL;
    const u_int8_t *htop = NULL;
    const u_int8_t *vhtcap = NULL;
    const u_int8_t *vhtopmode = NULL;
    const u_int8_t *hecap = NULL;
    const u_int8_t *heopmode = NULL;
    const u_int8_t *he_mu_edca = NULL;
    while (frm + 2 <= efrm) {
        if (frm + 2 + frm[1] > efrm) {
            ic->ic_stats.is_rx_elem_toosmall++;
            break;
        }
        switch (frm[0]) {
            case IEEE80211_ELEMID_RATES:
                rates = frm;
                break;
            case IEEE80211_ELEMID_XRATES:
                xrates = frm;
                break;
            case IEEE80211_ELEMID_EDCAPARMS:
                edcaie = frm;
                break;
            case IEEE80211_ELEMID_HTCAPS:
                htcaps = frm;
                break;
            case IEEE80211_ELEMID_HTOP:
                htop = frm;
                break;
            case IEEE80211_ELEMID_VHT_CAP:
                vhtcap = frm;
                break;
            case IEEE80211_ELEMID_VHT_OPMODE:
                vhtopmode = frm;
                break;
            case IEEE80211_ELEMID_VENDOR:
                if (frm[1] < 4) {
                    ic->ic_stats.is_rx_elem_toosmall++;
                    break;
                }
                if (memcmp(frm + 2, MICROSOFT_OUI, 3) == 0) {
                    if (frm[1] >= 5 && frm[5] == 2 && frm[6] == 1)
                        wmmie = frm;
                }
                break;
            case IEEE80211_ELEMID_EXTENSION:
                if (frm[1] < 1)
                    break;
                switch (frm[2]) {
                    case IEEE80211_ELEMID_EXT_HE_MU_EDCA:
                        if (frm[1] == 14) he_mu_edca = frm + 3;
                        break;
                    case IEEE80211_ELEMID_EXT_HE_CAPABILITY:
                        hecap = frm;
                        break;
                    case IEEE80211_ELEMID_EXT_HE_OPERATION:
                        heopmode = frm;
                        break;
                    case IEEE80211_ELEMID_EXT_UORA:
                        break;
                    case IEEE80211_ELEMID_EXT_MAX_CHANNEL_SWITCH_TIME:
                        break;
                    case IEEE80211_ELEMID_EXT_MULTIPLE_BSSID_CONFIGURATION:
                        break;
                    case IEEE80211_ELEMID_EXT_HE_SPR:
                        break;
                    case IEEE80211_ELEMID_EXT_HE_6GHZ_CAPA:
                        break;
                }
                break;
        }
        frm += 2 + frm[1];
    }
    return IeRef{NULL, NULL, rates, xrates, NULL, NULL, edcaie, htcaps, htop, vhtcap, vhtopmode, NULL, wmmie, hecap,
                 heopmode, he_mu_edca, 0, 0, 0, 0, icv.ic_stats.is_rx_elem_toosmall};
}
