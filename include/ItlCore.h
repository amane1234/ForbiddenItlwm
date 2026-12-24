// The C ABI of ForbiddenCoreRust (itl_core.o): code that decodes bytes received from other devices, in Rust.
// Built into the kext when ITL_RUST is defined (tools/build.py; `--no-rust` builds the C++ originals, which stay
// in the headers under #else; those of ItlIwx.cpp use some of the structs here too). Every function is the same as the C++ one it replaces, step for step;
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
// as empty or is refused. ForbiddenCoreRust reads these structs as its Slice (src/ffi.rs).
struct itl_bytes { const uint8_t *data; size_t length; };
struct itl_bytes_mut { uint8_t *data; size_t length; };
struct itl_sizes { const size_t *data; size_t count; };
struct itl_numbers { const uint64_t *data; size_t count; };
struct itl_byte_lists { const struct itl_bytes *data; size_t count; };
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
size_t itl_amsdu_build(struct itl_byte_lists frames, uint8_t tid, uint16_t sequence, struct itl_bytes_mut out);

// The framing of the TLV firmware images on its own, for tests/fw_walk_diff.cpp (the driver uses itl_iwm_fw_parse() and
// itl_iwx_fw_parse()): header check (0 or EINVAL; ver is the header's ver field) and the walk. itl_fw_tlv_read() takes a TLV header from the bytes left at *cursor, returns ITL_FW_TLV_OK, _END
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

// The firmware image of the hal_iwm cards: all of iwm_read_firmware() (fw.cpp) that reads bytes of the image.
// struct itl_iwm_fw_section is struct iwm_fw_onesect, struct itl_iwm_fw_image struct iwm_fw_sects, struct
// itl_iwm_fw_calib struct iwm_tlv_calib_ctrl; fw.cpp checks the layout. struct itl_iwm_fw holds the fields of struct
// iwm_softc that TLVs set: the caller fills in the current values, one that no TLV sets stays.
#define ITL_IWM_FW_IMAGES 4
struct itl_iwm_fw_section { const uint8_t *data; uint32_t length, offset; };
struct itl_iwm_fw_image {
    struct itl_iwm_fw_section sections[16];
    size_t total;
    int32_t count;
    uint32_t paging_size;
};
struct itl_iwm_fw_calib { uint32_t flow_trigger, event_trigger; };
struct itl_iwm_fw {
    int32_t capaflags, max_probe_len, n_scan_channels, phy_config, n_cmd_versions;
    uint8_t api[16], capa[16];
    uint8_t cmd_versions[64][4];
    struct itl_iwm_fw_calib calib[ITL_IWM_FW_IMAGES];
    uint32_t version[3];         // major, minor, API; written unless stop is ITL_IWM_FW_STOP_HEADER
    const uint8_t *fseq_version; // 32 bytes of text in the image, perhaps without a NUL; or NULL
    uint32_t stop;               // ITL_IWM_FW_STOP_*
    uint32_t tlv_type;           // the last TLV that was read
    uint32_t paging_size;        // what the paging TLV asked for
    size_t left;                 // the bytes after the header of the last TLV
};
#define ITL_IWM_FW_STOP_NONE 0
#define ITL_IWM_FW_STOP_HEADER 1       // not a TLV firmware image
#define ITL_IWM_FW_STOP_TLV 2          // tlv_type was refused
#define ITL_IWM_FW_STOP_TOO_SHORT 3    // tlv_type claims more than `left` bytes
#define ITL_IWM_FW_STOP_PAGING_SIZE 4  // paging_size is too big
#define ITL_IWM_FW_STOP_PAGING_ALIGN 5 // paging_size isn't a multiple of the page size
// Returns 0, EINVAL or ERANGE. `images` has ITL_IWM_FW_IMAGES entries (IWM_UCODE_TYPE_*); their sections point into `raw`.
int itl_iwm_fw_parse(struct itl_bytes raw, struct itl_iwm_fw *fw, struct itl_iwm_fw_image *images);
// iwm_fill_paging_mem(): the index of the CSS section of the paging image (the pages are in the next one), or -1 when one
// of the two is missing or there are fewer than image->paging_size bytes of pages
int itl_iwm_fw_paging_section(const struct itl_iwm_fw_image *image);

// The firmware image and the PNVM file of the hal_iwx cards (iwx_read_firmware(), iwx_read_pnvm() in ItlIwx.cpp)
#define ITL_IWX_FW_CMD_VERSIONS 800
struct itl_iwx_fw_image {
    struct itl_iwm_fw_section sections[60];
    size_t total;
    int32_t count;
};
struct itl_iwx_fw_debug { // struct iwx_fw_info from dbg_dest_tlv_init to dbg_conf_tlv_len; the pointers go into the image
    int32_t found;
    const uint8_t *version;
    uint8_t n_registers;
    const uint8_t *destination;
    const uint8_t *configs[32];
    size_t config_lengths[32];
};
struct itl_iwx_fw {
    int32_t capaflags, max_probe_len, n_scan_channels, phy_config, n_cmd_versions, n_stations;
    uint8_t api[16], capa[16];
    struct itl_iwm_fw_calib calib[ITL_IWM_FW_IMAGES];
    uint32_t version[3];         // major, minor, API; written unless stop is ITL_IWM_FW_STOP_HEADER
    uint32_t umac_error_table, lmac_error_table;
    uint32_t error_tables;       // IWX_ERROR_EVENT_TABLE_*
    const uint8_t *fseq_version; // 32 bytes of text in the image, perhaps without a NUL; or NULL
    const uint8_t *iml;          // the image loader in the image, 20480 bytes at most; or NULL
    size_t iml_length;
    int32_t valid_stations;      // the last valid number of stations, or -1
    uint32_t stop;               // ITL_IWM_FW_STOP_*
    uint32_t tlv_type;           // the last TLV that was read
    uint32_t n_unknown, unknown_type; // the TLVs of an unknown type (ignored), and the last such type
    size_t left;                 // the bytes after the header of the last TLV
};
// Returns 0, EINVAL or ERANGE. `images` has ITL_IWM_FW_IMAGES entries (IWX_UCODE_TYPE_*) and `cmd_versions`
// ITL_IWX_FW_CMD_VERSIONS; `error_tables`: the card is of family 22000 or newer.
int itl_iwx_fw_parse(struct itl_bytes raw, bool error_tables, struct itl_iwx_fw *fw, struct itl_iwx_fw_image *images,
                     struct itl_iwx_fw_debug *debug, uint8_t (*cmd_versions)[4]);
struct itl_iwx_pnvm {
    struct itl_bytes section; // for itl_iwx_pnvm_copy()
    size_t size;              // of its data
    uint32_t version;
    bool hw_match;            // it is for this MAC and radio
    bool damaged;             // a TLV in it is longer than the file
};
#define ITL_IWX_PNVM_END 0
#define ITL_IWX_PNVM_FOUND 1
#define ITL_IWX_PNVM_BAD (-1) // a TLV is longer than the file
// The next section for the card's SKU (3 words). The cursor starts as the whole file; `out` is written for ..._FOUND.
int itl_iwx_pnvm_next(struct itl_bytes *cursor, const uint32_t *sku, uint16_t mac_type, uint16_t rf_id,
                      struct itl_iwx_pnvm *out);
bool itl_iwx_pnvm_copy(struct itl_bytes section, struct itl_bytes_mut to); // the data, itl_iwx_pnvm.size bytes

// The NVM of the hal_iwm cards (nvm.cpp, iwm_init_channel_map(), iwm_set_hw_address_8000()). `sections` has one entry per
// section type (IWM_NVM_SECTION_TYPE_*), with a null pointer for a section that couldn't be read. What lies after the end
// of a section reads as 0. Returns 0, or ENOENT when a section that the family needs is missing.
#define ITL_IWM_NVM_SECTIONS 13
#define ITL_IWM_NVM_MAX_CHANNELS 51
#define ITL_IWM_NVM_ADDRESS_FOUND 0 // hw_addr is the address
#define ITL_IWM_NVM_ADDRESS_WFMP 1  // it is in the WFMP registers: itl_iwm_nvm_wfmp_address()
#define ITL_IWM_NVM_ADDRESS_NONE 2
struct itl_iwm_nvm_channel {
    uint32_t flags; // ieee80211_channel::ic_flags
    uint8_t number;
};
struct itl_iwm_nvm {
    int32_t band_24ghz, band_52ghz, ht, vht, mimo_disable; // 0 or the bit of the capability, as in struct iwm_nvm_data
    int32_t n_hw_addrs;
    uint16_t version;
    uint8_t radio_type, radio_step, radio_dash, radio_pnum;
    uint8_t tx_ant, rx_ant; // 0 for the 7000 family
    uint8_t hw_addr[6];
    uint8_t address_source; // ITL_IWM_NVM_ADDRESS_*
    bool lar_enabled;       // false for the 7000 family
    bool vht160;
    uint32_t n_channels;    // the valid ones
    struct itl_iwm_nvm_channel channels[ITL_IWM_NVM_MAX_CHANNELS];
};
int itl_iwm_nvm_parse(const struct itl_bytes *sections, bool family_7000, bool sdp, struct itl_iwm_nvm *out);
void itl_iwm_nvm_wfmp_address(uint32_t reg0, uint32_t reg1, uint8_t *address);
// The answer to an NVM read, struct iwm_nvm_access_resp and its data. `out` has the length that was asked for. Returns 0 or
// EINVAL.
int itl_iwm_nvm_read_response(struct itl_bytes resp, uint16_t offset, struct itl_bytes_mut out, uint16_t *len);

// The answers of the hal_iwx firmware to NVM_GET_INFO and MCC_UPDATE (iwx_nvm_get(), iwx_mcc_request(),
// iwx_send_update_mcc_cmd() in ItlIwx.cpp). `resp` is the payload of the answer, {NULL, 0} when there is none. The
// functions return false when it doesn't have the right length; `channels` points into it, for itl_iwx_channel_map().
struct itl_iwx_nvm {
    struct itl_bytes channels;
    uint32_t channel_size; // 2 or 4 bytes
    uint16_t version;
    uint8_t n_hw_addrs, tx_ant, rx_ant;
    bool band_24ghz, band_52ghz, ht, vht, he, mimo_disable, lar;
};
bool itl_iwx_nvm_read(struct itl_bytes resp, bool v4, struct itl_iwx_nvm *out);
struct itl_iwx_mcc {
    struct itl_bytes channels; // 4 bytes each
    uint32_t status;
    uint16_t mcc;
    uint8_t source;
};
bool itl_iwx_mcc_read(struct itl_bytes resp, struct itl_iwx_mcc *out);
// What the channels may do (iwx_init_channel_map()); only those with flags in `channels` are written
struct itl_iwx_channel {
    uint32_t flags; // ieee80211_channel::ic_flags, 0 when the channel isn't valid
    uint8_t number;
    bool valid, ir_concurrent;
};
#define ITL_IWX_MAX_CHANNELS 51
struct itl_iwx_channel_map {
    uint32_t n_channels;
    bool vht160;
    struct itl_iwx_channel channels[ITL_IWX_MAX_CHANNELS];
};
void itl_iwx_channel_map(struct itl_bytes channels, uint32_t channel_size, bool band_52ghz, bool ht, bool vht,
                         struct itl_iwx_channel_map *out);

// The receive buffers of hal_iwm and hal_iwx (iwm_rx_pkt(), iwx_rx_pkt() and what they call for a frame).
// The length of the packet at `offset`, with its length word, or 0 where the walk ends. The next packet is at the next
// multiple of ITL_RX_PACKET_ALIGN.
#define ITL_RX_PACKET_ALIGN 0x40
uint32_t itl_rx_packet_length(struct itl_bytes buffer, uint32_t offset);
size_t itl_rx_buffer_used(struct itl_bytes buffer, bool single); // up to the end of the walk; single: one packet only
// The frame behind a descriptor of desc_size bytes in the payload of a packet, or behind struct iwm_rx_mpdu_res_start
// (_old; its status word is after the frame). `frame` is written for ITL_RX_MPDU_OK.
#define ITL_RX_MPDU_OK 0
#define ITL_RX_MPDU_BAD 1   // no whole descriptor, or the frame is longer than the packet
#define ITL_RX_MPDU_SHORT 2 // shorter than `shortest`
#define ITL_RX_MPDU_DROP 3  // a bad checksum or an overrun
int itl_rx_mpdu_read(struct itl_bytes payload, size_t desc_size, size_t shortest, struct itl_bytes *frame);
int itl_rx_mpdu_read_old(struct itl_bytes payload, size_t shortest, struct itl_bytes *frame, uint32_t *status);
// Removes the padding behind the header and the A-MSDU bit in it (and turns address 3 and 4 around when `reversed`).
// Returns how many bytes to cut off the front, or -1 when the frame is too short. flags2: the descriptor's mac_flags2.
int itl_rx_mpdu_fix_header(struct itl_bytes_mut frame, uint8_t flags2, uint32_t status, bool reversed);
struct itl_rx_duplicates { uint16_t sequence[9]; uint8_t subframe[9]; };
#define ITL_RX_NEW 0
#define ITL_RX_DUPLICATE 1
#define ITL_RX_SAME_SEQUENCE 2 // the next part of the same A-MSDU
int itl_rx_duplicate_slot(struct itl_bytes frame); // -1: not looked up (else the frame has 24 bytes at least)
int itl_rx_duplicate(struct itl_rx_duplicates *state, int slot, struct itl_bytes frame, uint8_t amsdu_info, uint8_t flags2);

// The reordering of received A-MPDUs in hal_iwm and hal_iwx (iwm_rx_reorder(), iwx_rx_reorder() and what they call). The
// frames stay in C, in one list per slot; these say which slot to empty, and what to do with a frame. struct
// itl_reorder_buffer is struct iwm_reorder_buffer and struct iwx_reorder_buffer; the drivers check the layout. A slot
// number is always below buf_size, and a window of more than 256 takes no frames.
struct itl_reorder_buffer {
    uint16_t head_sn, num_stored, buf_size, last_amsdu;
    uint8_t last_sub_index;
    void *timer;
    int32_t removed, valid;
    uint32_t consec_oldsn_drops, consec_oldsn_ampdu_gp2, consec_oldsn_prev_drop;
};
struct itl_reorder_mpdu {
    uint32_t gp2;
    uint16_t sn, nssn;
    uint8_t baid, tid, subframe;
    bool amsdu;
    bool complete; // not an A-MSDU, or its last subframe: release up to nssn after it was stored
    bool old_sn;
    bool block_ack_request;
};
struct itl_reorder_step {
    bool release; // release the slots below release_to
    uint16_t release_to;
    uint16_t slot; // the slot of the frame
};
struct itl_reorder_release { uint16_t next, nssn; bool behind; };
void itl_reorder_init(struct itl_reorder_buffer *buf, uint16_t ssn, uint16_t buf_size);
// The frame (its 802.11 header) and what its descriptor says; false: not a frame to reorder
bool itl_reorder_read_mpdu(struct itl_bytes frame, uint32_t reorder_data, uint8_t mac_flags2, uint8_t amsdu_info,
                           uint32_t gp2, struct itl_reorder_mpdu *out);
#define ITL_REORDER_WINDOW_PASS 0 // not for the reorder buffer: give it to net80211. `step` isn't written.
#define ITL_REORDER_WINDOW_BAR 1  // a BlockAckReq: do the step's release, drop it
#define ITL_REORDER_WINDOW_DATA 2 // do the step's release (if any: the window jumped), then itl_reorder_place()
uint32_t itl_reorder_window(struct itl_reorder_buffer *buf, const struct itl_reorder_mpdu *f, struct itl_reorder_step *step);
#define ITL_REORDER_PLACE_PASS 0           // give it to net80211
#define ITL_REORDER_PLACE_STORE 1          // store it in its slot, with its receive data
#define ITL_REORDER_PLACE_APPEND 2         // store it after the other subframes of its A-MSDU
#define ITL_REORDER_PLACE_DROP_OLD 3
#define ITL_REORDER_PLACE_DROP_DUPLICATE 4
#define ITL_REORDER_PLACE_DROP_DELBA 5     // drop it and end the agreement: too many A-MPDUs with old frames
uint32_t itl_reorder_place(struct itl_reorder_buffer *buf, const struct itl_reorder_mpdu *f, bool slot_used);
// Releasing: _begin, then _next until it is negative. `released`: how many frames were in the slot of the last call
#define ITL_REORDER_RELEASE_ARM_TIMER (-1)  // done; frames are left, start the timer again
#define ITL_REORDER_RELEASE_STOP_TIMER (-2) // done; stop the timer
void itl_reorder_release_begin(const struct itl_reorder_buffer *buf, uint16_t nssn, struct itl_reorder_release *out);
int itl_reorder_release_next(struct itl_reorder_buffer *buf, struct itl_reorder_release *release, uint16_t released);
// The timer: the slots that hold frames, and those whose frames waited too long. True: release up to *sn.
struct itl_reorder_slots { uint64_t bits[4]; }; // bit n % 64 of word n / 64 is for slot n
bool itl_reorder_expired(const struct itl_reorder_buffer *buf, const struct itl_reorder_slots *used,
                         const struct itl_reorder_slots *expired, uint16_t *sn);

// net80211's own Block Ack receive window (ieee80211_input_ba() and what it calls, ieee80211_input.c). struct itl_rx_ba is
// struct ieee80211_rx_ba, struct itl_rx_ba_slot struct ieee80211_ba_buf, struct itl_rxinfo struct ieee80211_rxinfo;
// input.c checks the layout. `slots` is ba_buf, 64 entries or NULL.
struct itl_rx_ba {
    void *ni, *buf, *to;
    int32_t timeout_val, state;
    uint16_t params, winstart, winend, winsize, head;
    void *gap_to;
    int32_t gapwait, winmiss;
    uint16_t missedsn;
    uint8_t token;
};
struct itl_rxinfo { uint32_t flags, tstamp; int32_t rssi; uint8_t chan; };
struct itl_rx_ba_slot { void *m; struct itl_rxinfo rxi; };
struct itl_rx_ba_work {
    uint32_t lost; // slots that were empty when the window moved over them
    uint16_t steps, to;
    uint8_t phase;
    bool flushed;  // when it is done: stop the gap timer, and start it again if gapwait isn't 0
};
void itl_rx_ba_init(struct itl_rx_ba *ba, uint16_t winsize, uint16_t ssn);
#define ITL_RX_BA_BELOW 0     // drop: before the window
#define ITL_RX_BA_NO_BUFFER 1 // drop
#define ITL_RX_BA_MISSED 2    // drop: far after the window
#define ITL_RX_BA_JUMP 3      // do the work, then store
#define ITL_RX_BA_SLIDE 4     // do the work, then store
#define ITL_RX_BA_INSIDE 5    // store
uint32_t itl_rx_ba_check(struct itl_rx_ba *ba, bool has_buffer, uint16_t sn, struct itl_rx_ba_work *work);
// false: a duplicate. *gap: start the gap timer. The stored receive data says that the frame was reordered.
bool itl_rx_ba_store(struct itl_rx_ba *ba, struct itl_rx_ba_slot *slots, uint16_t sn, void *m, const struct itl_rxinfo *rxi, bool *gap);
void itl_rx_ba_move(const struct itl_rx_ba *ba, uint16_t ssn, struct itl_rx_ba_work *work);
void itl_rx_ba_flush(struct itl_rx_ba_work *work);
// The next frame to give to net80211; false: the work is done
bool itl_rx_ba_next(struct itl_rx_ba *ba, struct itl_rx_ba_slot *slots, struct itl_rx_ba_work *work, struct itl_rx_ba_slot *frame);
int itl_rx_ba_skip_gap(struct itl_rx_ba *ba, const struct itl_rx_ba_slot *slots);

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

// The fixed fields of the frames that net80211 answers (ieee80211_input.c). `body` is what follows the MAC header, `out` is
// written only when the function returns true; false: the frame is too short.
struct itl_mgmt_auth {
    uint16_t algorithm, sequence, status;
};
// A request has the first sequence number in `ssn`, a response has a `status`; `params` is the whole Block Ack Parameter Set.
struct itl_mgmt_addba {
    uint8_t token, tid;
    uint16_t status, params, window, timeout, ssn;
};
struct itl_mgmt_delba {
    uint8_t tid;
    bool initiator;
    uint16_t reason;
};
// The TIDs of a BlockAckReq (`count` of them) and their first sequence numbers
struct itl_bar {
    uint32_t count;
    uint8_t tid[16];
    uint16_t ssn[16];
};
// struct ieee80211_edca_ac_params
struct itl_edca_ac {
    uint8_t ecwmin, ecwmax, aifsn;
    uint16_t txoplimit;
    uint8_t acm;
};
struct itl_edca {
    uint8_t update_count;
    struct itl_edca_ac ac[4];
};
struct itl_csa {
    uint8_t channel, count, mode;
    // 0: no word about the new width, 1: at most 40 MHz, 2: at least 80 MHz, `center` its 80 MHz group's, 3: 20 MHz
    uint8_t wide;
    uint8_t center;
};
enum {
    ITL_ACTION_OTHER = 0,
    ITL_ACTION_ADDBA_REQUEST = 1,
    ITL_ACTION_ADDBA_RESPONSE = 2,
    ITL_ACTION_DELBA = 3,
    ITL_ACTION_SA_QUERY_REQUEST = 4,
    ITL_ACTION_SA_QUERY_RESPONSE = 5,
    ITL_ACTION_SHORT = 6,
};
enum {
    ITL_CSA_NONE = 0,    // no announcement, and nothing else that changes the channel
    ITL_CSA_IGNORE = 1,  // one that isn't followed
    ITL_CSA_SWITCH = 2,  // `out` is written
};
bool itl_mgmt_reason(struct itl_bytes body, uint16_t *reason);
bool itl_mgmt_auth(struct itl_bytes body, struct itl_mgmt_auth *out);
uint32_t itl_action_kind(struct itl_bytes body);
bool itl_mgmt_addba(struct itl_bytes body, bool response, struct itl_mgmt_addba *out);
bool itl_mgmt_delba(struct itl_bytes body, struct itl_mgmt_delba *out);
bool itl_mgmt_sa_query(struct itl_bytes body, uint16_t *transaction);
bool itl_bar_read(struct itl_bytes body, struct itl_bar *out);
// `element` starts at the element ID; `wmm`: a WMM parameter element, else an EDCA Parameter Set
bool itl_edca_read(struct itl_bytes element, bool wmm, struct itl_edca *out);
// `params`: 13 bytes
bool itl_mu_edca_valid(const uint8_t *params);
// All elements of a beacon, and its Channel Switch Announcement (or none)
uint32_t itl_csa_read(struct itl_bytes elements, struct itl_bytes element, bool is_2ghz, struct itl_csa *out);

// Moving between access points (ItlRoam.hpp, which checks that the layouts are those of its Candidate and Request). `body`
// starts at the category of the action frame. False: another frame, or one cut short, and nothing is written.
struct itl_roam_candidate {
    uint8_t bssid[6], channel;
    uint16_t preference;
};
struct itl_roam_request {
    uint8_t token;
    bool listed, only_listed, leaving;
    uint32_t count;
    struct itl_roam_candidate candidates[16];
};
bool itl_roam_request_read(struct itl_bytes body, struct itl_roam_request *out);
// `out`: 16 candidates, all of them written; the first `count` are used
bool itl_roam_report_read(struct itl_bytes body, uint8_t token, struct itl_roam_candidate *out, uint32_t *count);
bool itl_roam_reports_neighbors(struct itl_bytes elements);

// The BIOS's transmit power tables (ItlSar.hpp): the numbers of the Wi-Fi package, one that isn't a number as ~0.
struct itl_sar_geo_band { uint8_t max, chain[2]; };
struct itl_sar_geo {
    uint8_t revision, count;
    struct itl_sar_geo_band profiles[8][3];
};
bool itl_sar_limits_read(uint64_t revision, struct itl_numbers values, uint8_t (*out)[2][5]);
bool itl_sar_geo_read(uint64_t revision, struct itl_numbers values, struct itl_sar_geo *out);
size_t itl_sar_geo_command(uint8_t version, const struct itl_sar_geo *geo, struct itl_bytes_mut out);

// The reports of the hal_iwx firmware (ItlIwx.cpp).
// COMPRESSED_BA_RES: frames were sent in an A-MPDU and acknowledged. False: shorter than the queues it says it has.
struct itl_iwx_ba_notif {
    struct itl_bytes queues;   // for itl_iwx_ba_notif_queue()
    uint32_t flags, airtime, rate;
    uint16_t txed, done, query_frames, queue_count;
    uint8_t station, retries;
};
bool itl_iwx_ba_notif_read(struct itl_bytes payload, struct itl_iwx_ba_notif *out);
bool itl_iwx_ba_notif_queue(const struct itl_iwx_ba_notif *ba, uint32_t n, uint16_t *queue, uint16_t *index);
// The answer to SHARED_MEM_CFG: the transmit FIFO sizes by LMAC. False: too short.
bool itl_iwx_tx_fifos_read(struct itl_bytes answer, uint32_t (*out)[2][15]);
// A rate word (RATE_MCS_*, version 2)
struct itl_iwx_rate {
    uint32_t he_kbps;     // 0: not HE, or not known
    bool has_mcs;         // `mcs` counts, else `legacy`
    uint8_t mcs;          // HT: 8 and up with two streams
    uint8_t he_streams;   // 0: not HE
    uint8_t legacy;       // in 500 kbit/s, 0 none
};
void itl_iwx_rate_read(uint32_t rate, struct itl_iwx_rate *out);
uint32_t itl_iwx_rate_kbps(uint32_t rate);

// STA_HE_CTXT_CMD for an access point (iwx_build_he_sta()). The result is struct iwx_he_sta_context_cmd, with the
// station's number left 0.
struct itl_iwx_he_ap {
    uint32_t operation;
    uint8_t mac[6], phy[11], ppe[25], mu_edca[13];
    bool has_mu_edca;
};
struct itl_iwx_he_sta {
    uint8_t sta_id, tid_limit, reserved1[2];
    uint32_t flags;
    uint8_t ref_bssid[6];
    uint16_t reserved0;
    uint32_t htc_flags;
    uint8_t fragments[4], packet_ext[2][4][2], bss_color, default_pe;
    uint16_t rts_threshold;
    uint8_t random_access[2];
    uint16_t reserved3;
    struct { uint16_t cwmin, cwmax, aifsn, mu_time; } backoff[4];
    uint8_t multi_bssid[8];
};
void itl_iwx_he_sta_build(const struct itl_iwx_he_ap *ap, struct itl_iwx_he_sta *out);

// The elements of an access point (ieee80211_setup_htcaps() and the like in ieee80211_node.c). `data` is the value of the
// element (for HE what follows the extension ID), `element` starts at the element ID. False: it is too short.
struct itl_ht_caps {
    uint16_t caps, max_rxrate, ext_caps;
    uint32_t txbf_caps;
    uint8_t ampdu_param, tx_mcs_set, asel_caps, rxmcs[10];
};
struct itl_ht_operation {
    uint8_t primary_channel, op0;
    uint16_t op1, op2;
    uint8_t basic_mcs[16];
};
// What this card can do: ic_vhtcaps, ic_vht_rx_mcs_map, ic_vht_tx_mcs_map, ic_htcaps, IEEE80211_C_SUPPORTS_VHT_EXT_NSS_BW
struct itl_vht_own {
    uint32_t caps;
    uint16_t rx_mcs_map, tx_mcs_map, ht_caps;
    bool ext_nss_bw;
};
struct itl_vht_caps {
    uint32_t caps;
    uint16_t rx_mcs_map, rx_highest, tx_mcs_map, tx_highest;
    uint8_t peer_max_mpdu;   // the peer's own maximum MPDU length code (0 to 2), not the lower of both like in `caps`
};
struct itl_vht_operation {
    uint8_t width, segment0, segment1;
    uint16_t basic_mcs;
};
// struct ieee80211_he_cap_elem, struct ieee80211_he_mcs_nss_supp, the PPE thresholds. Always written; `valid` says whether
// the element is complete.
struct itl_he_caps {
    uint8_t fixed[17], mcs[12], ppe[25];
    bool valid;
};
struct itl_he_operation {
    uint32_t params;
    uint16_t mcs_nss;
    uint8_t optional[9];
    bool valid;
};
// struct ieee80211_rateset
struct itl_rates {
    uint8_t count, rates[15];
};
bool itl_ht_caps_read(struct itl_bytes data, uint16_t own, struct itl_ht_caps *out);
bool itl_ht_operation_read(struct itl_bytes data, struct itl_ht_operation *out);
bool itl_vht_caps_read(struct itl_bytes element, const struct itl_vht_own *own, struct itl_vht_caps *out);
bool itl_vht_operation_read(struct itl_bytes element, struct itl_vht_operation *out);
void itl_he_caps_read(struct itl_bytes data, struct itl_he_caps *out);
void itl_he_operation_read(struct itl_bytes data, struct itl_he_operation *out);
// Returns whether there were more than 15 rates in both elements. `extended` may be null.
bool itl_rates_read(struct itl_bytes supported, struct itl_bytes extended, struct itl_rates *out);

// Protected frames. `frame` are the contiguous bytes at the front of the packet.
//
// itl_rx_pn(): the packet number of the CCMP or TKIP header. Returns which counter it belongs to: a TID, or ITL_RX_PN_MGMT;
// ITL_RX_PN_NONE when there is none (`pn` isn't written).
enum { ITL_RX_PN_MGMT = 16, ITL_RX_PN_NONE = -1 };
int32_t itl_rx_pn(struct itl_bytes frame, bool tkip, uint64_t *pn);
// ieee80211_input_hwdecrypt() for a frame that the hardware decrypted: checks and records the packet number and moves the
// header over the IV. Returns how many bytes to strip from the front, or ITL_HWDECRYPT_*. `tids`: 16 counters.
enum { ITL_HWDECRYPT_BAD = -1, ITL_HWDECRYPT_REPLAY = -2 };
int32_t itl_rx_hwdecrypt(struct itl_bytes_mut frame, bool tkip, bool same_pn, uint64_t *tids, uint64_t *mgmt);
// The management MIC element at the end of `frame`: takes the MIC out, whose bytes are 0 afterwards. `aad` is struct
// ieee80211_bip_frame. `last`: the last packet number.
struct itl_bip {
    uint64_t ipn;
    uint8_t aad[20], mic[8];
};
enum { ITL_BIP_OK = 0, ITL_BIP_REPLAY = 1, ITL_BIP_BAD = 2 };
int32_t itl_bip_open(struct itl_bytes_mut frame, uint64_t last, struct itl_bip *out);

// ieee80211_decap(): `front` are the contiguous bytes of a data frame of `packet` bytes, whose 802.11 header has `header`.
// Writes the Ethernet header; returns how many bytes to strip before it, or -1.
int32_t itl_msdu_decap(struct itl_bytes_mut front, size_t header, size_t packet);
// The next subframe of an A-MSDU, with an Ethernet header: strip `strip` bytes, take `length`, skip `pad`. `receiver` and
// `transmitter` (or null) are the addresses it must have. False: the A-MSDU is bad.
struct itl_msdu {
    uint32_t strip, length, pad;
};
bool itl_msdu_next(struct itl_bytes_mut front, size_t packet, const uint8_t *receiver, const uint8_t *transmitter,
                   struct itl_msdu *out);

// The header of an EAPOL-Key frame of `packet` bytes, `limit` at most (ieee80211_eapol_key_input()). Returns the message;
// `total`, the length of the frame, is written when that is above ITL_EAPOL_REFUSED.
struct itl_eapol_policy {
    bool rsn, wpa, wpa3, sae_accepted, sha256_akm, ccmp;
};
enum {
    ITL_EAPOL_NOT_KEY = 0,
    ITL_EAPOL_REFUSED = 1,
    ITL_EAPOL_REQUEST = 2,
    ITL_EAPOL_PAIRWISE_MSG1 = 3,
    ITL_EAPOL_PAIRWISE_MSG3 = 4,
    ITL_EAPOL_PAIRWISE_REPLY = 5,
    ITL_EAPOL_GROUP_MSG1_RSN = 6,
    ITL_EAPOL_GROUP_MSG1_WPA = 7,
    ITL_EAPOL_GROUP_REPLY = 8,
    ITL_EAPOL_NO_MESSAGE = 9,
};
uint32_t itl_eapol_key_read(struct itl_bytes header, size_t packet, size_t limit, const struct itl_eapol_policy *policy,
                            size_t *total);
// The anti-clogging token of an SAE authentication frame, whose `body` starts after the status code. `token` points into it.
bool itl_sae_read_token(struct itl_bytes body, bool h2e, size_t limit, struct itl_bytes *token);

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
// `read` returns {bytes, len}: len readable bytes at addr, or NULL. It gets `ctx` as it is.
struct itl_btle_kc_reader {
    struct itl_bytes (*read)(void *ctx, uint64_t addr, uint64_t len);
    void *ctx;
};
// BTLEAdv::kcFindSymbol(): 1 found, 2 no header, 3 no entry, 4 bad entry, 5 no symtab, 6 bad symtab, 7 no symbol,
// 8 bad symbol. *value is 0 unless found. The two names come without their NUL: itl_cstring().
uint32_t itl_btle_kc_find_symbol(struct itl_btle_kc_reader reader, uint64_t kc_header, struct itl_bytes entry_id,
                                 struct itl_bytes symbol, uint64_t *value);
// `code`: the function's first 6 bytes
bool itl_btle_route_by_address_would_panic(const uint8_t *code);
bool itl_btle_multi_route_would_panic(const uint8_t *code);

#ifdef __cplusplus
}
#endif
