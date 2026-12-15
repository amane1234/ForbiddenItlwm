// The C ABI of ForbiddenCoreRust (itl_core.o): code that decodes bytes received from other devices, in Rust.
// Built into the kext when ITL_RUST is defined (tools/build.py; `--no-rust` builds the C++ originals, which stay
// in the headers under #else). Every function is the same as the C++ one it replaces, step for step;
// tests/awdl_parser_diff.cpp compares them.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

// ItlAWDL::ActionFrame (AWDLFrameParser.hpp); the header checks that the layout is the same
struct itl_awdl_action_frame {
    uint8_t subtype;
    uint32_t phy_tx_time;
    uint32_t target_tx_time;
    uint8_t has_sync;
    uint8_t next_channel;
    uint8_t master_channel;
    uint16_t tx_down_counter;
    uint16_t aw_period;
    uint16_t af_period;
    uint16_t remaining_aw;
    uint8_t master_address[6];
};

// ItlAWDL::ParseResult: 0 NotAWDL, 1 Malformed, 2 Unsupported, 3 Valid. `out` is written only for Valid.
uint32_t itl_awdl_parse_action(const uint8_t *frame, size_t length, struct itl_awdl_action_frame *out);
// ItlAWDL::trimZeroPadding()
size_t itl_awdl_trim_zero_padding(const uint8_t *frame, size_t length);

// struct ieee80211_rsnparams (ieee80211_priv.h); input.c checks that the layout is the same. The enums are 32-bit.
struct itl_rsn_params {
    uint16_t rsn_nakms;
    uint32_t rsn_akms;
    uint16_t rsn_nciphers;
    uint32_t rsn_ciphers;
    uint32_t rsn_groupcipher;
    uint32_t rsn_groupmgmtcipher;
    uint16_t rsn_caps;
    uint8_t rsnxe_caps;
    uint8_t rsn_npmkids;
    const uint8_t *rsn_pmkids;
};

// ieee80211_parse_rsn_body(): an IEEE80211_STATUS_* value. `rsn` is filled as far as the element goes.
int32_t itl_rsn_parse_body(const uint8_t *frm, uint32_t len, struct itl_rsn_params *rsn);

// The offsets of the elements of an EAPOL-Key frame's key data that the handshake handlers look for, or
// ITL_KEYDATA_NONE: the PMKID KDE, the first and second RSN element (or the WPA element when allow_wpa), the RSNXE,
// the GTK KDE and, with mfp, the IGTK KDE. The last one of a kind wins, except for the RSN elements.
#define ITL_KEYDATA_NONE 0xffffffffu
struct itl_keydata {
    uint32_t pmkid, rsnie1, rsnie2, rsnxe, gtk, igtk;
};
void itl_keydata_scan(const uint8_t *data, size_t len, bool allow_rsn, bool allow_wpa, bool mfp, struct itl_keydata *out);

#ifdef __cplusplus
}
#endif
