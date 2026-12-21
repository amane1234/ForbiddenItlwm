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
| `fw.rs` | the header check and TLV walk of `iwx_read_firmware()` in `ItlIwx.cpp` |

Each has a differential test in `tests/` (`awdl_parser_diff`, `awdl_build_diff`, `awdl_tlv_diff`, `amsdu_diff`,
`net80211_parse_diff`, `fw_walk_diff`, `ba_diff`, `btle_diff`), run by `tools/test_awdl.py`: the Rust against the C++/C it replaced, on generated and
damaged input under ASan/UBSan. `cargo test --lib` runs the unit tests.

**Where the unsafe code is.** The crate denies `unsafe_op_in_unsafe_fn`. A pointer to one object needs
none: the `itl_*` entry points take it as `Option<&T>`, `Option<&[u8; 6]>` or, for a result, `Option<Out<T>>`
(`&mut MaybeUninit<T>`), which are C pointers in the ABI with null as `None`. Only a pointer with a separate length does:
the entry point turns it into a slice with `src/ffi.rs` and calls a safe function that does the decoding or building and
checks every length itself. The rest is the Boot KC reader callback and its two C strings, the code bytes read by
`itl_btle_route_by_address_would_panic()`, and the trap in the panic handler. A view that points into the input
(`Ipv6PayloadView`, `DataFrameView`) is made from the input slice, so its addresses are those the C++ returned.

Not tested on hardware: the kext builds, but receiving real AWDL frames needs a machine with an Intel card.
