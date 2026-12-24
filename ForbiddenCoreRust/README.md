# ForbiddenCoreRust

Code of ForbiddenItlwm that decodes bytes received from other devices, in `no_std` Rust with a C ABI
([include/ItlCore.h](../include/ItlCore.h)). On this branch `tools/build.py` uses it by default: it builds the crate into
one object (`build-object.sh`, target `x86_64-apple-darwin`), links it into the kext and compiles with `-DITL_RUST`.
`tools/build_btleadv.py` does the same for BTLEAdvFixup (same flags: `--rust`, `--no-rust`), which uses the `btle.rs` and `kcsym.rs` parts.

| Build | Result |
| --- | --- |
| `python3 tools/build.py` | Rust. If this machine has no usable Rust it says so and builds the C++ originals instead. A Rust build that fails is an error, never replaced by the C++. |
| `python3 tools/build.py --rust` | Rust, or an error if the toolchain is missing. |
| `python3 tools/build.py --no-rust` | The C++ originals, which stay in the headers and sources under `#else` of `ITL_RUST`. |

Needs `cargo` and the `x86_64-apple-darwin` target. `tools/rust_toolchain.py` looks on `PATH`, then in `~/.cargo/bin`
(`$CARGO_HOME/bin`), and runs `rustup target add x86_64-apple-darwin` if only the target is missing. The build prints `core: ForbiddenCoreRust (Rust)` or
`core: C++ originals (no Rust)`.

| Rust | Replaces |
| --- | --- |
| `awdl.rs` | `parseAction()`, `trimZeroPadding()` in `include/AWDLFrameParser.hpp` |
| `awdl_build.rs` | `AWDLFrameBuilder.hpp`, `AWDLSyncPrefix.hpp`, `AWDLDataPayload.hpp`, `AWDLDataFrame.hpp` |
| `awdl_tlv.rs` | the TLV readers of `AWDLObservation.hpp`, `AWDLPeerSchedule.hpp`, `AWDLPeerProbe.hpp`, and `readServiceUpdateIndicator()` of `AWDLServiceMerge.hpp` |
| `ba.rs` | the ADDBA request/answer and DELBA readers and the two frame checks of `include/AWDLBlockAck.hpp` |
| `btle.rs` | BTLEAdvFixup's `translateIrkCommand()`, `irkCompletionStatus()` (`BTLEAdvIrk.hpp`) and `extractAdvRpas()` (`BTLEAdvSwIrk.hpp`) |
| `kcsym.rs` | BTLEAdvFixup's `kcFindSymbol()` and the two route checks of `BTLEAdvKcSymbol.hpp` (Mach-O load commands read from the Boot kernel collection, through a reader callback) |
| `amsdu.rs` | the A-MSDU helpers of `include/AWDLAmsdu.hpp` |
| `rsn.rs` | `ieee80211_parse_rsn_body()` in `ieee80211_input.c` |
| `keydata.rs` | the EAPOL-Key key data loops of `ieee80211_pae_input.c` |
| `ie.rs` | the element loops of `ieee80211_recv_probe_resp()` and `ieee80211_recv_assoc_resp()` |
| `fw.rs` | the header check and TLV walk of firmware images, for the two parsers below |
| `iwx_fw.rs` | `iwx_read_firmware()`'s parser, and `iwx_read_pnvm()` and `iwx_pnvm_handle_section()` in `ItlIwx.cpp` |
| `iwm_fw.rs` | `iwm_read_firmware()`'s parser and the paging section search in `hal_iwm/fw.cpp` |
| `iwx_nvm.rs` | the readers of `iwx_nvm_get()`, `iwx_mcc_request()` and `iwx_send_update_mcc_cmd()`, and `iwx_init_channel_map()` |
| `iwm_nvm.rs` | the NVM sections and the channel map in `hal_iwm/nvm.cpp` and `mac80211.cpp` |
| `rx_desc.rs` | the walk through a receive buffer, the checks of frame descriptors, the header padding and the duplicate detection of `hal_iwm/rx.cpp` and `ItlIwx.cpp` |
| `reorder.rs` | the Block Ack reordering of `hal_iwm` and `hal_iwx` (`iwm_rx_reorder()`, `iwx_rx_reorder()` and what they call) |
| `rx_ba.rs` | the window of `ieee80211_input_ba()` in `ieee80211_input.c` |
| `rx_crypto.rs` | the CCMP/TKIP packet number checks and the BIP element (`ieee80211_input.c`, `ieee80211_crypto_{ccmp,tkip,bip}.c`) |
| `msdu.rs` | 802.11 data to Ethernet, and the subframes of A-MSDUs, in `ieee80211_input.c` |
| `mgmt.rs` | the fixed fields of authentication, action and BlockAckReq frames, the EDCA and channel switch elements (`ieee80211_input.c`) |
| `caps.rs` | the HT, VHT and HE elements and the rate set of an access point (`ieee80211_node.c`) |
| `eapol.rs` | the header checks and message type of `ieee80211_eapol_key_input()`, and the SAE anti-clogging token |
| `iwx_notif.rs` | the readers of the block ack report, the transmit FIFO sizes and rate words in `ItlIwx.cpp` (`iwx_read_ba_notif()`, `iwx_read_tx_fifos()`, `iwx_read_rate()`), and `rateKbps()` of `include/ItlTxLimit.hpp` |
| `iwx_he.rs` | `iwx_build_he_sta()` in `ItlIwx.cpp`: an access point's Wi-Fi 6 parameters and PPE thresholds for the firmware |
| `roam.rs` | the 802.11k neighbor report and 802.11v transition request readers of `include/ItlRoam.hpp` |
| `sar.rs` | the BIOS's transmit power tables (ACPI WRDS and WGDS) and the command for the second, of `include/ItlSar.hpp` |

Each has a differential test in `tests/` (`awdl_parser_diff`, `awdl_build_diff`, `awdl_tlv_diff`, `amsdu_diff`,
`net80211_parse_diff`, `fw_walk_diff`, `ba_diff`, `btle_diff`, `roam_sar_diff`), run by `tools/test_awdl.py`: the Rust against the C++/C it replaced, on generated and
damaged input under ASan/UBSan. The parsers from `iwx_fw.rs` to `iwx_he.rs` in the table are compared by `tests/rust_port_diff.py`: it takes both
versions of the driver functions that call them out of the source, so the C around the Rust is tested too. Names after it
run single tests (`python3 tests/rust_port_diff.py rx_desc_iwx`). `cargo test --lib` runs the unit tests.

**Where the unsafe code is.** One expression, in `src/ffi.rs`: it turns a pointer and a length from C into a Rust slice,
which no safe code can do. Everything else is safe Rust, the tests included, and a unit test fails if `unsafe` appears
anywhere else. What a C caller promises is in the parameter types, so all `itl_*` entry points are safe functions. A
pointer to one object is `Option<&T>`, `Option<&[u8; 6]>` or, for a result, `Option<Out<T>>` (`&mut MaybeUninit<T>`), which
are C pointers in the ABI with null as `None`. A buffer is a `Slice` (`struct itl_bytes` and the like in `ItlCore.h`): a
pointer and its length in one struct, which safe Rust can only make from a slice. A buffer to write is a slice of
`Cell<u8>` (`BytesMut`), so it needs no second conversion, and C doesn't have to promise that nothing else reads the
bytes. The Boot KC reader is a struct with a callback that returns such a buffer. The compiler can't check that C keeps
these promises: a wrong length from C is still a wrong read. A view that points into the input (`Ipv6PayloadView`,
`DataFrameView`) is made from the input slice, so its addresses are those the C++ returned.

**No panics.** `build-object.sh` fails if anything in the object can panic, so an index or a range that the compiler can't
prove to be in bounds doesn't get into the kext. Use `get()`, `first_chunk()`, `split_at_checked()` or a pattern, and decide
what happens when the bytes aren't there.

Not tested on hardware: the kext builds, but receiving real AWDL frames needs a machine with an Intel card.
