# ForbiddenCoreRust

Code of ForbiddenItlwm that decodes bytes received from other devices, in `no_std` Rust with a C ABI
([include/ItlCore.h](../include/ItlCore.h)). `tools/build.py` builds it into one object (`build-object.sh`, target
`x86_64-apple-darwin`) and links it into the kext; `--no-rust` builds the C++ originals instead, which stay in the
headers under `#else` of `ITL_RUST`.

| Rust | Replaces |
| --- | --- |
| `awdl.rs`: `itl_awdl_parse_action`, `itl_awdl_trim_zero_padding` | `parseAction()`, `trimZeroPadding()` in `include/AWDLFrameParser.hpp` |

`tests/awdl_parser_diff.cpp` (run by `tools/test_awdl.py`) compares both on millions of generated and damaged frames
under ASan/UBSan: the same result, the same fields, the output untouched on failure, the same trimmed length.
Needs `cargo` and `rustup target add x86_64-apple-darwin`.

Not tested on hardware: the kext builds, but receiving real AWDL frames needs a machine with an Intel card.
