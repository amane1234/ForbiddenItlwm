// The C ABI of ForbiddenCoreRust (itl_core.o): code that decodes bytes received from other devices, in Rust.
// Built into the kext when ITL_RUST is defined (tools/build.py; `--no-rust` builds the C++ originals, which stay
// in the headers under #else). Every function is the same as the C++ one it replaces, step for step;
// tests/awdl_parser_diff.cpp compares them.
// A null pointer is refused or read as an empty buffer. Rust takes the others as references, so they must be aligned, and
// what a function writes through one pointer must not overlap what another one points to.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

// A buffer and its length, always passed together: `length` (`count`) readable or writable elements, or null, which counts
// as empty or is refused. ForbiddenCoreRust reads these structs as its Slice and SliceMut (src/ffi.rs).
struct itl_bytes { const uint8_t *data; size_t length; };
struct itl_bytes_mut { uint8_t *data; size_t length; };
struct itl_sizes { const size_t *data; size_t count; };
struct itl_addresses_mut { uint8_t *data; size_t count; }; // `count` 6-byte addresses
// the bytes of a NUL-terminated string, without the NUL
static inline struct itl_bytes itl_cstring(const char *s) {
    struct itl_bytes b = { (const uint8_t *)s, s ? __builtin_strlen(s) : 0 };
    return b;
}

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
uint32_t itl_awdl_parse_action(struct itl_bytes frame, struct itl_awdl_action_frame *out);
// ItlAWDL::trimZeroPadding()
size_t itl_awdl_trim_zero_padding(struct itl_bytes frame);

// Readers for the TLVs of received AWDL action frames (AWDLObservation.hpp, AWDLPeerSchedule.hpp, AWDLPeerProbe.hpp). The
// frame is a validated action frame; its TLVs start at byte 40. counts has 256 entries, one per TLV type.
struct itl_awdl_peer_slots {
    uint8_t channel6, channel149, channel44, channel36, off, other;
};
struct itl_awdl_peer_sync {
    uint16_t aw_counter, down_counter_tu, aw_period_tu;
    uint8_t channels[16];
    uint16_t aw_ext_tu, aw_common_tu;
    uint8_t presence_mode;
};
void itl_awdl_count_action_tlvs(uint32_t *counts, struct itl_bytes frame);
uint32_t itl_awdl_digest_action_tlvs(struct itl_bytes frame, uint8_t type, uint32_t *digest, uint32_t *bytes);
bool itl_awdl_peer_slots_from_action(struct itl_bytes frame, struct itl_awdl_peer_slots *out);
bool itl_awdl_peer_sync_from_action(struct itl_bytes frame, struct itl_awdl_peer_sync *out, bool *bad_sequence);
bool itl_awdl_master_indication_well_formed(struct itl_bytes source);

// A-MSDU packing for AWDL data (AWDLAmsdu.hpp). Lengths include each frame's 24-byte header. A length that would overflow
// gives 0 (refused). struct itl_amsdu_limits is struct AmsduLimits.
struct itl_amsdu_limits {
    bool peer_agreed;
    uint32_t firmware_tids;
    uint32_t firmware_size;
    size_t max_mpdu;
    size_t tx_buffer;
};
size_t itl_amsdu_mpdu_length(struct itl_sizes lengths);
bool itl_amsdu_allowed(const struct itl_amsdu_limits *l, uint8_t tid, struct itl_sizes lengths);
size_t itl_amsdu_room_for_next(const struct itl_amsdu_limits *l, uint8_t tid, struct itl_sizes lengths);
bool itl_amsdu_well_formed(struct itl_bytes f, unsigned max_subframes);
size_t itl_amsdu_build(const uint8_t *const *frames, struct itl_sizes lengths, uint8_t tid, uint16_t sequence, struct itl_bytes_mut out);

// The framing of the TLV firmware image read by iwx_read_firmware(): header check (0 or EINVAL; ver is the header's ver
// field) and the walk. itl_fw_tlv_read() takes a TLV header from the bytes left at *cursor, returns ITL_FW_TLV_OK, _END
// (less than a header left) or _TOO_SHORT (the value doesn't fit), and moves *cursor to the value. itl_fw_tlv_skip()
// moves past the value (padded to 4) and returns false when the walk is over. ITL_FW_HEADER_SIZE is
// sizeof(struct iwx_tlv_ucode_header).
#define ITL_FW_HEADER_SIZE 88
#define ITL_FW_TLV_OK 0
#define ITL_FW_TLV_END 1
#define ITL_FW_TLV_TOO_SHORT 2
int itl_fw_check_header(struct itl_bytes raw, uint32_t *ver);
int itl_fw_tlv_read(struct itl_bytes *cursor, uint32_t *type, size_t *tlv_len);
bool itl_fw_tlv_skip(struct itl_bytes *cursor, size_t tlv_len);

// AWDL frame construction and the IPv6 data payload codec (AWDLFrameBuilder.hpp, AWDLSyncPrefix.hpp,
// AWDLDataPayload.hpp, AWDLDataFrame.hpp). The structs are those of the C++ headers; they check the layout.
// A BuildResult is 0 Invalid, 1 NoSpace, 2 Ready; a ParseResult as above. Input and output must not overlap.
struct itl_awdl_local_frame {
    uint8_t source[6];
    uint8_t receiver[6];
    uint8_t subtype;
    uint16_t sequence;
    uint32_t phy_time;
    uint32_t target_time;
    const uint8_t *sync;
    size_t sync_length;
    const uint8_t *static_tlvs;
    size_t static_length;
};
struct itl_awdl_sync_prefix {
    uint8_t next_channel, master_channel, guard_time;
    uint16_t tx_down_counter, aw_period, af_period, flags;
    uint16_t extension_length, common_length, remaining_aw;
    uint8_t min_extension, multicast_extension, unicast_extension, action_extension;
    uint8_t master[6];
};
struct itl_awdl_ipv6_view {
    const uint8_t *bytes;
    size_t length;
    uint16_t sequence;
    uint8_t min_extension, presence;
    bool low_latency;
};
struct itl_awdl_data_frame_view {
    struct itl_awdl_ipv6_view ip;
    const uint8_t *source;
    const uint8_t *destination;
    uint16_t wifi_sequence;
};
uint32_t itl_awdl_build_transport_probe(const uint8_t *source, uint32_t time, struct itl_bytes_mut output, size_t *written);
uint32_t itl_awdl_build_local_frame(const struct itl_awdl_local_frame *p, struct itl_bytes_mut output, size_t *written);
bool itl_awdl_set_sync_frame_channel(struct itl_bytes_mut frame, uint8_t channel);
bool itl_awdl_set_sync_frame_phy_time(struct itl_bytes_mut frame, uint32_t phy_time);
uint32_t itl_awdl_build_sync_prefix(const struct itl_awdl_sync_prefix *p, struct itl_bytes_mut output, size_t *written);
bool itl_awdl_valid_ipv6_payload(struct itl_bytes p);
uint32_t itl_awdl_build_ipv6_data_payload(struct itl_bytes ip, uint16_t sequence, struct itl_bytes_mut output, size_t *written);
uint32_t itl_awdl_build_plain_ipv6_data_payload(struct itl_bytes ip, struct itl_bytes_mut output, size_t *written);
bool itl_awdl_has_outer_data_header(struct itl_bytes frame);
uint32_t itl_awdl_parse_ipv6_data_payload(struct itl_bytes frame, struct itl_awdl_ipv6_view *output);
uint32_t itl_awdl_copy_data_ethernet(const struct itl_awdl_data_frame_view *p, struct itl_bytes_mut out, size_t *written);
uint32_t itl_awdl_parse_data_frame(struct itl_bytes f, bool includes_fcs, struct itl_awdl_data_frame_view *out);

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
int32_t itl_rsn_parse_body(struct itl_bytes frm, struct itl_rsn_params *rsn);

// The offsets of the elements of an EAPOL-Key frame's key data that the handshake handlers look for, or
// ITL_KEYDATA_NONE: the PMKID KDE, the first and second RSN element (or the WPA element when allow_wpa), the RSNXE,
// the GTK KDE and, with mfp, the IGTK KDE. The last one of a kind wins, except for the RSN elements.
#define ITL_KEYDATA_NONE 0xffffffffu
struct itl_keydata {
    uint32_t pmkid, rsnie1, rsnie2, rsnxe, gtk, igtk;
};
void itl_keydata_scan(struct itl_bytes data, bool allow_rsn, bool allow_wpa, bool mfp, struct itl_keydata *out);

// The element collectors of ieee80211_recv_probe_resp() (beacon = true) and ieee80211_recv_assoc_resp(): the offsets
// of the elements in the frame body (of the first byte of the element; of the 13 bytes after the extension id for
// he_mu_edca), or ITL_IE_NONE. `chan` is the channel to start from; the DS parameter set and HT operation elements
// of a beacon replace it. `toosmall` is for is_rx_elem_toosmall.
#define ITL_IE_NONE 0xffffffffu
struct itl_ie_scan {
    uint32_t ssid, csa, rates, xrates, rsn, rsnxe, edca, htcaps, htop, vhtcap, vhtopmode, wpa, wmm, hecap, heopmode,
        he_mu_edca;
    uint8_t chan, erp, dtim_count, dtim_period;
    uint32_t toosmall;
};
void itl_ie_collect(struct itl_bytes data, bool beacon, uint8_t chan, struct itl_ie_scan *out);

// ADDBA and DELBA frames received from a peer (AWDLBlockAck.hpp). `own` is the 6-byte address the frame must be sent
// to. The outputs are written only when the function returns true. struct itl_ba_addba_request is AddbaRequest, struct
// itl_ba_addba_answer is AddbaAnswer.
struct itl_ba_addba_request {
    uint8_t peer[6], bssid[6];
    uint8_t token, tid;
    bool immediate;
    bool amsdu;
    uint16_t window, ssn;
};
struct itl_ba_addba_answer {
    uint8_t token, tid;
    uint16_t status, window;
    bool immediate;
    bool amsdu;
};
bool itl_ba_parse_addba_request(struct itl_bytes f, const uint8_t *own, struct itl_ba_addba_request *out);
bool itl_ba_parse_addba_answer(struct itl_bytes f, const uint8_t *own, struct itl_ba_addba_answer *out);
bool itl_ba_parse_delba(struct itl_bytes f, const uint8_t *own, bool *peer_was_sender, uint8_t *tid);
bool itl_ba_is_addba_frame(struct itl_bytes f);
bool itl_ba_is_delba_frame(struct itl_bytes f);

// readServiceUpdateIndicator() (AWDLServiceMerge.hpp); `sui` is written only when it returns true
bool itl_awdl_read_service_update_indicator(struct itl_bytes f, uint16_t *sui);

// BTLEAdvFixup: the readers of HCI traffic and of the Boot kernel collection (BTLEAdvIrk.hpp, BTLEAdvSwIrk.hpp,
// BTLEAdvKcSymbol.hpp). struct itl_btle_irk_translation is BTLEAdv::IrkTranslation; kind 0 none, 1 add, 2 remove,
// 3 clear, 4 unknown, 5 skip. The struct is always written (all zero for a command that isn't ours).
struct itl_btle_irk_translation {
    uint8_t kind;
    uint8_t command[3 + 39];
    size_t length;
    uint8_t privacy_command[3 + 8];
    size_t privacy_length;
};
void itl_btle_translate_irk_command(struct itl_bytes cmd, struct itl_btle_irk_translation *out);
int32_t itl_btle_irk_completion_status(struct itl_bytes event, uint16_t opcode);
// returns how many addresses were written to `rpas`
size_t itl_btle_extract_adv_rpas(struct itl_bytes event, struct itl_addresses_mut rpas);
// BTLEAdv::KcReader; returns len readable bytes at addr, or NULL
typedef const uint8_t *(*itl_btle_kc_reader)(void *ctx, uint64_t addr, uint64_t len);
// BTLEAdv::kcFindSymbol(): 1 found, 2 no header, 3 no entry, 4 bad entry, 5 no symtab, 6 bad symtab, 7 no symbol,
// 8 bad symbol. *value is 0 unless found. The two names come without their NUL: itl_cstring().
uint32_t itl_btle_kc_find_symbol(void *ctx, itl_btle_kc_reader read, uint64_t kc_header, struct itl_bytes entry_id,
                                 struct itl_bytes symbol, uint64_t *value);
// `code`: the function's first 6 bytes
bool itl_btle_route_by_address_would_panic(const uint8_t *code);
bool itl_btle_multi_route_would_panic(const uint8_t *code);

#ifdef __cplusplus
}
#endif
