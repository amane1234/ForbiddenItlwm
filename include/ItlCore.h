// The C ABI of ForbiddenCoreRust (itl_core.o): code that decodes bytes received from other devices, in Rust.
// Built into the kext when ITL_RUST is defined (tools/build.py; `--no-rust` builds the C++ originals, which stay
// in the headers under #else). Every function is the same as the C++ one it replaces, step for step;
// tests/awdl_parser_diff.cpp compares them.
#pragma once
#include <stddef.h>
#include <stdint.h>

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

#ifdef __cplusplus
}
#endif
