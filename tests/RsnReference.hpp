// The C originals that ForbiddenCoreRust's rsn.rs replaces, copied verbatim from
// itl80211/openbsd/net80211/ieee80211_input.c (the #else branch of ITL_RUST), with the few types they use declared
// here, so tests/net80211_parse_diff.cpp can run both. If you change the C, change this copy and the Rust.
#pragma once
#include <stdint.h>
#include <string.h>

typedef uint8_t u_int8_t;
typedef uint16_t u_int16_t;
typedef uint32_t u_int32_t;
typedef unsigned int u_int;

enum ieee80211_cipher {
    IEEE80211_CIPHER_NONE = 0x00000000, IEEE80211_CIPHER_USEGROUP = 0x00000001, IEEE80211_CIPHER_WEP40 = 0x00000002,
    IEEE80211_CIPHER_TKIP = 0x00000004, IEEE80211_CIPHER_CCMP = 0x00000008, IEEE80211_CIPHER_WEP104 = 0x00000010,
    IEEE80211_CIPHER_BIP = 0x00000020
};
enum ieee80211_akm {
    IEEE80211_AKM_NONE = 0x00000000, IEEE80211_AKM_8021X = 0x00000001, IEEE80211_AKM_PSK = 0x00000002,
    IEEE80211_AKM_SHA256_8021X = 0x00000004, IEEE80211_AKM_SHA256_PSK = 0x00000008, IEEE80211_AKM_SAE = 0x00000010,
    IEEE80211_AKM_FT_PSK = 0x00000020
};
enum {
    IEEE80211_STATUS_SUCCESS = 0, IEEE80211_STATUS_IE_INVALID = 40, IEEE80211_STATUS_BAD_GROUP_CIPHER = 41,
    IEEE80211_STATUS_BAD_PAIRWISE_CIPHER = 42, IEEE80211_STATUS_RSN_IE_VER_UNSUP = 44
};
#define IEEE80211_PMKID_LEN 16
struct ieee80211com {};
struct ieee80211_rsnparams {
    u_int16_t rsn_nakms;
    u_int32_t rsn_akms;
    u_int16_t rsn_nciphers;
    u_int32_t rsn_ciphers;
    enum ieee80211_cipher rsn_groupcipher;
    enum ieee80211_cipher rsn_groupmgmtcipher;
    u_int16_t rsn_caps;
    u_int8_t rsnxe_caps;
    u_int8_t rsn_npmkids;
    const u_int8_t *rsn_pmkids;
};
#define LE_READ_2(p) ((u_int16_t)(((const u_int8_t *)(p))[0]) | (u_int16_t)(((const u_int8_t *)(p))[1] << 8))
static const u_int8_t ieee80211_oui[3] = { 0x00, 0x0f, 0xac };
static const u_int8_t microsoft_oui[3] = { 0x00, 0x50, 0xf2 };
#define IEEE80211_OUI ieee80211_oui
#define MICROSOFT_OUI microsoft_oui

enum ieee80211_cipher
ieee80211_parse_rsn_cipher(const u_int8_t selector[4])
{
    if (memcmp(selector, MICROSOFT_OUI, 3) == 0) {    /* WPA */
        switch (selector[3]) {
            case 0:    /* use group data cipher suite */
                return IEEE80211_CIPHER_USEGROUP;
            case 1:    /* WEP-40 */
                return IEEE80211_CIPHER_WEP40;
            case 2:    /* TKIP */
                return IEEE80211_CIPHER_TKIP;
            case 4:    /* CCMP (RSNA default) */
                return IEEE80211_CIPHER_CCMP;
            case 5:    /* WEP-104 */
                return IEEE80211_CIPHER_WEP104;
        }
    } else if (memcmp(selector, IEEE80211_OUI, 3) == 0) {    /* RSN */
        /* see 802.11-2012 Table 8-99 */
        switch (selector[3]) {
            case 0:    /* use group data cipher suite */
                return IEEE80211_CIPHER_USEGROUP;
            case 1:    /* WEP-40 */
                return IEEE80211_CIPHER_WEP40;
            case 2:    /* TKIP */
                return IEEE80211_CIPHER_TKIP;
            case 4:    /* CCMP (RSNA default) */
                return IEEE80211_CIPHER_CCMP;
            case 5:    /* WEP-104 */
                return IEEE80211_CIPHER_WEP104;
            case 6:    /* BIP */
                return IEEE80211_CIPHER_BIP;
        }
    }
    return IEEE80211_CIPHER_NONE;    /* ignore unknown ciphers */
}

enum ieee80211_akm
ieee80211_parse_rsn_akm(const u_int8_t selector[4])
{
    if (memcmp(selector, MICROSOFT_OUI, 3) == 0) {    /* WPA */
        switch (selector[3]) {
            case 1:    /* IEEE 802.1X (RSNA default) */
                return IEEE80211_AKM_8021X;
            case 2:    /* PSK */
                return IEEE80211_AKM_PSK;
        }
    } else if (memcmp(selector, IEEE80211_OUI, 3) == 0) {    /* RSN */
        /* from IEEE Std 802.11i-2004 - Table 20dc */
        switch (selector[3]) {
            case 1:    /* IEEE 802.1X (RSNA default) */
                return IEEE80211_AKM_8021X;
            case 2:    /* PSK */
                return IEEE80211_AKM_PSK;
            case 5:    /* IEEE 802.1X with SHA256 KDF */
                return IEEE80211_AKM_SHA256_8021X;
            case 4:    /* FT with PSK */
                return IEEE80211_AKM_FT_PSK;
            case 6:    /* PSK with SHA256 KDF */
                return IEEE80211_AKM_SHA256_PSK;
            case 8:    /* SAE (WPA3-Personal) */
                return IEEE80211_AKM_SAE;
        }
    }
    return IEEE80211_AKM_NONE;    /* ignore unknown AKMs */
}

/*
 * Parse an RSN element (see 802.11-2012 8.4.2.27)
 */
int
ieee80211_parse_rsn_body(struct ieee80211com *ic, const u_int8_t *frm,
                         u_int len, struct ieee80211_rsnparams *rsn)
{
    const u_int8_t *efrm;
    u_int16_t m, n, s;

    efrm = frm + len;

    /* check Version field */
    if (LE_READ_2(frm) != 1)
        return IEEE80211_STATUS_RSN_IE_VER_UNSUP;
    frm += 2;

    /* all fields after the Version field are optional */

    /* if Cipher Suite missing, default to CCMP */
    rsn->rsn_groupcipher = IEEE80211_CIPHER_CCMP;
    rsn->rsn_nciphers = 1;
    rsn->rsn_ciphers = IEEE80211_CIPHER_CCMP;
    /* if Group Management Cipher Suite missing, defaut to BIP */
    rsn->rsn_groupmgmtcipher = IEEE80211_CIPHER_BIP;
    /* if AKM Suite missing, default to 802.1X */
    rsn->rsn_nakms = 1;
    rsn->rsn_akms = IEEE80211_AKM_8021X;
    /* if RSN capabilities missing, default to 0 */
    rsn->rsn_caps = 0;
    rsn->rsn_npmkids = 0;

    /* read Group Data Cipher Suite field */
    if (frm + 4 > efrm)
        return 0;
    rsn->rsn_groupcipher = ieee80211_parse_rsn_cipher(frm);
    if (rsn->rsn_groupcipher == IEEE80211_CIPHER_NONE ||
        rsn->rsn_groupcipher == IEEE80211_CIPHER_USEGROUP ||
        rsn->rsn_groupcipher == IEEE80211_CIPHER_BIP)
        return IEEE80211_STATUS_BAD_GROUP_CIPHER;
    frm += 4;

    /* read Pairwise Cipher Suite Count field */
    if (frm + 2 > efrm)
        return 0;
    m = rsn->rsn_nciphers = LE_READ_2(frm);
    frm += 2;

    /* read Pairwise Cipher Suite List */
    if (frm + m * 4 > efrm)
        return IEEE80211_STATUS_IE_INVALID;
    rsn->rsn_ciphers = IEEE80211_CIPHER_NONE;
    while (m-- > 0) {
        rsn->rsn_ciphers |= ieee80211_parse_rsn_cipher(frm);
        frm += 4;
    }
    if (rsn->rsn_ciphers & IEEE80211_CIPHER_USEGROUP) {
        if (rsn->rsn_ciphers != IEEE80211_CIPHER_USEGROUP)
            return IEEE80211_STATUS_BAD_PAIRWISE_CIPHER;
        if (rsn->rsn_groupcipher == IEEE80211_CIPHER_CCMP)
            return IEEE80211_STATUS_BAD_PAIRWISE_CIPHER;
    }

    /* read AKM Suite List Count field */
    if (frm + 2 > efrm)
        return 0;
    n = rsn->rsn_nakms = LE_READ_2(frm);
    frm += 2;

    /* read AKM Suite List */
    if (frm + n * 4 > efrm)
        return IEEE80211_STATUS_IE_INVALID;
    rsn->rsn_akms = IEEE80211_AKM_NONE;
    while (n-- > 0) {
        rsn->rsn_akms |= ieee80211_parse_rsn_akm(frm);
        frm += 4;
    }

    /* read RSN Capabilities field */
    if (frm + 2 > efrm)
        return 0;
    rsn->rsn_caps = LE_READ_2(frm);
    frm += 2;

    /* read PMKID Count field */
    if (frm + 2 > efrm)
        return 0;
    s = LE_READ_2(frm);
    frm += 2;

    /*
     * read PMKID List. The whole 16-bit count has to fit in the element:
     * rsn_npmkids is 8 bits wide, and it used to be set from the count
     * truncated to 8 bits, which went on to read a list the element did
     * not announce.
     */
    if (s > 255 || (size_t)s * IEEE80211_PMKID_LEN > (size_t)(efrm - frm))
        return IEEE80211_STATUS_IE_INVALID;
    rsn->rsn_npmkids = (u_int8_t)s;
    if (s != 0) {
        rsn->rsn_pmkids = frm;
        frm += s * IEEE80211_PMKID_LEN;
    }

    /* read Group Management Cipher Suite field */
    if (frm + 4 > efrm)
        return 0;
    rsn->rsn_groupmgmtcipher = ieee80211_parse_rsn_cipher(frm);
    if (rsn->rsn_groupmgmtcipher != IEEE80211_CIPHER_BIP)
        return IEEE80211_STATUS_BAD_GROUP_CIPHER;

    return IEEE80211_STATUS_SUCCESS;
}

