# What came from upstream

`rust-core` is a fork of [retropineaple/ForbiddenItlwm](https://github.com/retropineaple/ForbiddenItlwm). It left upstream's `main` at `d11dfc9` ("Prepare 0.7.0-beta.4", 2026-12-12), first with the six commits of its branch `0.8.0-on-beta4` (`8d10afc` to `a958c9c`), and since then takes single commits instead of being rebased. This page lists what became of every upstream commit since.

**Compared up to:** upstream `main` at [`3caa21b`](https://github.com/retropineaple/ForbiddenItlwm/commit/3caa21bcb2df8c808590e3fdcfabeaf136e4ccfd) (2026-12-24, after 0.8.0-alpha.2), 107 commits without merges.

| | Commits |
|---|---|
| [Taken as they are](#taken-as-they-are) | 28 |
| [Taken with changes](#taken-with-changes) | 30 |
| [Taken in part, or covered by another](#taken-in-part) | 8 |
| [Not taken: Meteor Lake](#meteor-lake) | 1 |
| [Not taken: AirDrop on iwm cards](#airdrop-on-iwm-cards) | 24 |
| [Not taken: documents and versions](#documents-and-versions) | 16 |

None of the ports was tested on hardware in this fork unless the [changelog](../CHANGELOG.md) says so.

## Taken

### Taken as they are

The same patch.

| Upstream | Here | |
|---|---|---|
| [`85a819e`](https://github.com/retropineaple/ForbiddenItlwm/commit/85a819ee74027707c06cc782ed260e4b88ff2ace) | `7d7bcfe` | Fix the UMI TX status byte sent to IO80211 |
| [`289c217`](https://github.com/retropineaple/ForbiddenItlwm/commit/289c2176b2bd1bbf0ef4192d4a83b9dbafd35f8c) | `f843a70` | RTG share on any band and width |
| [`016de16`](https://github.com/retropineaple/ForbiddenItlwm/commit/016de165431222e6c2a115b228d8eb21194d9ddf) | `53dab4a` | Confirm peer cache adds at once; add a per-second AWDL timeline |
| [`0d04b7a`](https://github.com/retropineaple/ForbiddenItlwm/commit/0d04b7a385aba40247085328019765fb886444b1) | `4536353` | AWDLBlockAck: pick highest pending ADDBA TID first (#155) |
| [`fbd8268`](https://github.com/retropineaple/ForbiddenItlwm/commit/fbd82687ee15f9850d604c2864b6343a44e9a36a) | `65d832c` | ItlLLWInterface: enlarge RX pool/queues and publish RX fail counters (#155) |
| [`e94a171`](https://github.com/retropineaple/ForbiddenItlwm/commit/e94a17154bef7b155a47cab9283b23e1ae8c32cd) | `a274e26` | awdl_timeline.sh: read the boot time's seconds, not its microseconds |
| [`b1f8985`](https://github.com/retropineaple/ForbiddenItlwm/commit/b1f8985634caceef3ef2503aab43e79543809f9d) | `ec0de7f` | AirDrop timeline: block-ack reports at 80 MHz, frames on air and acknowledged, aggregation queue |
| [`62461f2`](https://github.com/retropineaple/ForbiddenItlwm/commit/62461f2cf724b5e901e789f4f79256c03779d74a) | `d1551a0` | AirDrop: show the firmware's rate and width for the peer in the timeline |
| [`c40c92b`](https://github.com/retropineaple/ForbiddenItlwm/commit/c40c92b3bd3f4d0c8ff050259233b413d5ace6f6) | `d442634` | Tahoe 26.7.4 (25G429): build check and BTLEAdvFixup patterns |
| [`06988b7`](https://github.com/retropineaple/ForbiddenItlwm/commit/06988b7a5df51808e1ac3cfcc3495a9bd0cfeb8e) | `06c9532` | Ventura: build the Continuity Camera code |
| [`4fd2fd4`](https://github.com/retropineaple/ForbiddenItlwm/commit/4fd2fd4220e6596ba8ba41a3d8c63b7de75d7b64) | `a958c9c` | Count the ranging requests macOS sends (#85) |
| [`e4f08cd`](https://github.com/retropineaple/ForbiddenItlwm/commit/e4f08cd860bc6e148a46ac6324634343f82be793) | `98ddd32` | ItlIwx: keep awdlCoexTimeline distinct from awdlTimeline |
| [`b44039a`](https://github.com/retropineaple/ForbiddenItlwm/commit/b44039a6a81bb690a7dbf86074a12f21630977db) | `aabe7af` | BTLEAdvFixup: release completionPool slot instead of IOFree on fast-path exit |
| [`2bfcbcf`](https://github.com/retropineaple/ForbiddenItlwm/commit/2bfcbcfdd6b9f64c6f1f4c913905aa4b030b0dd0) | `ec1ef7c` | ItlIwx: guard RTG share entry against non-zero why and null station PHY |
| [`d544d71`](https://github.com/retropineaple/ForbiddenItlwm/commit/d544d7182fd9feb96ffdd4e21fcffa8dccbb88ed) | `6aa0c44` | ItlLLWInterface: serialize teardown on queueWorkLoop and throttle hot-path properties |
| [`7c8dbcf`](https://github.com/retropineaple/ForbiddenItlwm/commit/7c8dbcf6145416c9e1d408230cbbace5324a56f6) | `422e1c4` | ItlAWDLInterface: guard UMI/peer-cache timer teardown and UMI pending flag |
| [`bbab9bc`](https://github.com/retropineaple/ForbiddenItlwm/commit/bbab9bcdfe2ab956531f5a3be3e5f27715d7fc14) | `48a13e3` | BTLEAdvFixup: run -btleadvswirk AES unlocked, fix FAL leaks, multi-report, and table-full |
| [`19eb313`](https://github.com/retropineaple/ForbiddenItlwm/commit/19eb31397d20b5443371c4b63d4255d26a431acc) | `a1cd32c` | BTLEAdvFixup: clean up FAL entries on kIrkClear and gate clearFalEntry on rmCmd status |
| [`6ce41f6`](https://github.com/retropineaple/ForbiddenItlwm/commit/6ce41f6cfb8e6e9ff6ef74e4d3e0452046cd5b67) | `a0470b4` | AirportItlwmV2: stop watchdog before UMI/peer-cache timers and serialize companionLLW MAC updates |
| [`6e9e59d`](https://github.com/retropineaple/ForbiddenItlwm/commit/6e9e59daceecc2b29e241d6b4ef7faeba1871f03) | `6f01380` | Ventura/Sonoma: fix llw0 packet pool, ioctl 344, and type-1 SSID-list scans |
| [`732c35b`](https://github.com/retropineaple/ForbiddenItlwm/commit/732c35b8c7f369f9b7da16443d7531c3b2803453) | `5e73c06` | Ventura/Sonoma: implement CHANNELS_INFO and accept trailing wildcard SSID slot |
| [`65722de`](https://github.com/retropineaple/ForbiddenItlwm/commit/65722deb6c6e64f8ec61654dcc5d901e9dc7f52c) | `d3f19e3` | iwm: ignore missed-beacon probes while a scan is running |
| [`c8c01f6`](https://github.com/retropineaple/ForbiddenItlwm/commit/c8c01f6956a1c02a6d01ac40854612755b37b6eb) | `28b9456` | AWDLRxDup: initialize last_seq to 0xffff so sequence 0 retries are not dropped |
| [`c835306`](https://github.com/retropineaple/ForbiddenItlwm/commit/c835306b7050b02e438d022f730acae368460037) | `fca4a7c` | Skywalk: check canUseCommandGate() in setCIPHER_KEY, getRSN_IE, and setRSN_IE |
| [`1796c25`](https://github.com/retropineaple/ForbiddenItlwm/commit/1796c254a9b3bd25b93cb258a338e8f733a1e3ce) | `2dd53d8` | iwx: wait up to 3 s for firmware alive notification |
| [`63ab171`](https://github.com/retropineaple/ForbiddenItlwm/commit/63ab171f306102717578014eb52b7475ac1c1575) | `314c3ac` | AutoUnlock: instant ranging completion and AWDL RSSI proximity gate (#85) |
| [`b86487d`](https://github.com/retropineaple/ForbiddenItlwm/commit/b86487dc9f92c45f5d7b30f4355e007c0ad939b8) | `dd77d19` | AWDL: trust a peer's schedule again after one clean sequence |
| [`147b383`](https://github.com/retropineaple/ForbiddenItlwm/commit/147b383212afb55fac59ae9863bd31ce303f7c4c) | `0ff9a83` | AWDL: hold sync frames while every nearby device is elsewhere |

### Taken with changes

The same commit, but not the same patch: at least the lines around it differ, or it was fitted to this fork (the Rust core, its own power management and A-MSDU code, its documents). The commits here say what was changed on purpose, some after a `[fork]` mark.

| Upstream | Here | |
|---|---|---|
| [`5fab8c7`](https://github.com/retropineaple/ForbiddenItlwm/commit/5fab8c74c43c6bb8e3ca04ce77029674f7baeb15) | `8d10afc` | Continuity Camera experiment (0.8.0 material, not tested to working video) (upstream's own copy, from its branch `0.8.0-on-beta4`) |
| [`c9e0421`](https://github.com/retropineaple/ForbiddenItlwm/commit/c9e0421ff1aad72ab196b77a3e43860bc2b3c287) | `daefb59` | ItlIwx: add opt-in -itlawdlrtgate and -itlawdlrtnoch6 for active llw0 streams (#155) |
| [`648c41f`](https://github.com/retropineaple/ForbiddenItlwm/commit/648c41fd23fa2be031754d84169fdc4ba2219fbb) | `afe69f1` | Ventura: answer the AWDL gets, record action-frame RSSI per sender |
| [`20bb64a`](https://github.com/retropineaple/ForbiddenItlwm/commit/20bb64a3f875cb4daa4126f740a9b19de9420390) | `9073287` | AirDrop: per-second data-path timeline, kept around stalls |
| [`8f8b75f`](https://github.com/retropineaple/ForbiddenItlwm/commit/8f8b75f37851dbf10e91ab851a1f1f353bc42e49) | `893e76e` | iwx, wcl, awdl: add opt-in unassociated AWDL coexistence (-itlawdlunassoc) (without the Meteor Lake condition and its test cases; as resolved in upstream's merge `211fb7b`) |
| [`9cccf4c`](https://github.com/retropineaple/ForbiddenItlwm/commit/9cccf4c81e95997c87344698d361a44343400430) | `18dee3b` | BTLEAdvFixup: opt-in software IRK/RPA resolver (-btleadvswirk) (#167, #172) |
| [`e365668`](https://github.com/retropineaple/ForbiddenItlwm/commit/e3656687bd5944a9f4ba6446f14957216313c9a4) | `8e2be14` | ItlIwx: atomic llw0 lease, throttle ITLAWDLPeerTlc, session-gate keepalive counter, update BOOT-FLAGS (its power-save gate for sync frames came earlier, with `6fd260c`) |
| [`95bfbf4`](https://github.com/retropineaple/ForbiddenItlwm/commit/95bfbf42098144d583ea9aba3c7b5d8e99093a41) | `84b951e` | ItlIwx: reset awdlTlcSlot0Rate on firmware-restart peer teardown (taken out in `e718532` while the timeline was missing, back since `0894a87`) |
| [`5a5bdd0`](https://github.com/retropineaple/ForbiddenItlwm/commit/5a5bdd021ad43695aabd461e07627a87e57566f5) | `6ceec53` | ItlDma/ItlIwx: fix 32 MB DMA arena exhaustion on TXQ failures and stop |
| [`71f6ebe`](https://github.com/retropineaple/ForbiddenItlwm/commit/71f6ebe3e46642034f903fffd6cf5d6d4b9c0750) | `e6cf33e` | Ventura/Sonoma: route llw0 ioctl 293 and admit native scan frames while associated |
| [`68ea08c`](https://github.com/retropineaple/ForbiddenItlwm/commit/68ea08c4373161ff69f32f70f846deb81c7a949b) | `f64ff04` | BTLEAdvFixup: keep -btleadvswirk FAL answers from bluetoothd and pace them |
| [`8cb10ed`](https://github.com/retropineaple/ForbiddenItlwm/commit/8cb10ed2d0fe2709fb05b1dacf306cb667027428) | `aea8487` | AWDL: send real-time packets first and follow macOS's traffic registration |
| [`50f1078`](https://github.com/retropineaple/ForbiddenItlwm/commit/50f107853f7fad39a6698a66b57d51acc46c9869) | `4b477df` | AWDL: close real-time sessions that macOS ends under another name |
| [`12f07a3`](https://github.com/retropineaple/ForbiddenItlwm/commit/12f07a317e149883e1052403d0f3691cc7166993) | `bbff81c` | AWDL: share the station's PHY only during a real-time session |
| [`00b829d`](https://github.com/retropineaple/ForbiddenItlwm/commit/00b829d356e4912c455614a1f6420a42072f8168) | `8ad5230` | AWDL: tell a device when its receive session is dropped |
| [`ed63b72`](https://github.com/retropineaple/ForbiddenItlwm/commit/ed63b72a9016d7bdda8d28443cc8e8271b9340f4) | `82b1696` | iwx, iwm: try a failed firmware start again |
| [`1c3801a`](https://github.com/retropineaple/ForbiddenItlwm/commit/1c3801af5ece73a777ceefa88d44dd42ae4b5892) | `cd56ea3` | iwx, iwm: start the router's duplicate check fresh on every join |
| [`eeca9cd`](https://github.com/retropineaple/ForbiddenItlwm/commit/eeca9cdd31d91fcc3003af79492c69e035562429) | `4ce7075` | Add macOS 15.8.4 and the 26.7.5 beta (code and tables only) |
| [`ec88fd1`](https://github.com/retropineaple/ForbiddenItlwm/commit/ec88fd14d041ea6ebe3480f3b7944f0ff626be1d) | `7865dd8` | Add macOS 15.8.5, 14.8.10 and 26.7.5, and 26.7.4's hotspot patterns (code and tables only) |
| [`9b02ae9`](https://github.com/retropineaple/ForbiddenItlwm/commit/9b02ae97d0634830433260d0ed76b0b8a427fb56) | `34b42cc` | iwx: use the Block Ack session for short AirDrop packets |
| [`a221c02`](https://github.com/retropineaple/ForbiddenItlwm/commit/a221c026a7f99d8ded4cf9cb23d05150311942e1) | `4dce052` | iwx: turn WPA3 on by default on Tahoe and Sequoia |
| [`df6a26a`](https://github.com/retropineaple/ForbiddenItlwm/commit/df6a26ade1e2f2d67e8b309f0dc84fabe2a01b83) | `b9e10f2` | Watch unlock: end the session on disable, and add a test and docs |
| [`a1c98eb`](https://github.com/retropineaple/ForbiddenItlwm/commit/a1c98eb4fb44416d6e277c86dd70cf365a5b24a8) | `d753e14` | iwx: count how uploads leave for the router (ITLStationTx) |
| [`1a72581`](https://github.com/retropineaple/ForbiddenItlwm/commit/1a72581730b8e9cdfd8eb3d97705b1d1e3b1ef4d) | `9c08363` | iwx: don't let one Block Ack session's error cancel another |
| [`9ff9bc5`](https://github.com/retropineaple/ForbiddenItlwm/commit/9ff9bc511f0d5588f13e2531ecc2fbed780b553d) | `8142655` | iwm: stop a scan the card never finishes (#170) |
| [`9ac2857`](https://github.com/retropineaple/ForbiddenItlwm/commit/9ac2857f39baccb31a72653f6b4b6ec813c9fab4) | `9df34ef` | iwm: don't let a receive session's error stop send sessions |
| [`9eb75c7`](https://github.com/retropineaple/ForbiddenItlwm/commit/9eb75c7a0fff07080db63d5bb1b26cd479b16d60) | `3789e03` | AWDL: send on the TIDs a real Mac uses (#42, #120, #181) |
| [`93312bc`](https://github.com/retropineaple/ForbiddenItlwm/commit/93312bcb21f04fe11ce6409cd7f5eba241fd25c1) | `6e2e27b` | AWDL: apply macOS's low-latency settings (#42, #120, #181) |
| [`e4093c0`](https://github.com/retropineaple/ForbiddenItlwm/commit/e4093c0c0c55f2539f300c5d5249d0fd61a8c5c6) | `ec8cc47` | AWDL: keep every device's channel sequence (#68) |
| [`aaf6dd3`](https://github.com/retropineaple/ForbiddenItlwm/commit/aaf6dd3183eecf04f45c2f6978e2c689c49dd21b) | `aedd8ca` | BTLEAdvFixup: end a device search before a classic connection |

### Taken in part

| Upstream | Here | | What was taken |
|---|---|---|---|
| [`9596331`](https://github.com/retropineaple/ForbiddenItlwm/commit/9596331e18facea4efa11022bd2b019d78de32e5) | `6fd260c`, `d9d1853` | AirDrop: keep a sync frame in the peer's own slots on the listener's channel | the keepalive first, the timeline columns later |
| [`18d9199`](https://github.com/retropineaple/ForbiddenItlwm/commit/18d91998b36db6316d5e81ba5a972e16062ce5af) | `3ef0d33`, `-itlwmmld` | Meteor Lake AX211 (8086:7E40, ma-b0-gf-a0, firmware 83): port CodeBH0's support | `iwx_mld_data.h` for firmware 77's queue, Block Ack and key commands, and the station's MAC, link and station commands, for `-itlwmmld` |
| [`2cca8c7`](https://github.com/retropineaple/ForbiddenItlwm/commit/2cca8c7e24ae9e69c552276cd2692336e39b0c77) | `-itlwmmld` | AWDL on the MLD API: translate the listener's context, station and Block Ack commands | all of it, for firmware 77 on the AX200 and AX201; its queue removal uses the fork's own count (`iwx_fw77.h`) |
| [`9ca8d94`](https://github.com/retropineaple/ForbiddenItlwm/commit/9ca8d9453add7996f74c60c71753c1c3c558a7d7) | `-itlwmmld` | ItlIwx: restore released MLD AWDL links on PHY error and reset awdlMldHearing on stop | came with it |
| [`f608f69`](https://github.com/retropineaple/ForbiddenItlwm/commit/f608f696ce7647561deb0fdecdb9c2a216b56641) | `c88a4ac` | iwx: add opt-in BSS station TX A-MSDU (-itlwmamsdutx) (#152) | `iwx_encap_amsdu`, which chains the packets. On by default here; the off switch is `-itlwmnoamsdu`, and `-itlwmamsdutx` does nothing |
| [`b10baf3`](https://github.com/retropineaple/ForbiddenItlwm/commit/b10baf3e8bf68250b00c38d3b59c59d562577fc3) | `aea8487`, `c88a4ac`, `f655468` | iwx: budget -itlwmamsdutx DMA buffers, show the sent rate in the AirDrop timeline | `freeBytes()` of the DMA pool, the buffer budget, the sent rate in the timeline |
| [`b2eb842`](https://github.com/retropineaple/ForbiddenItlwm/commit/b2eb84217361ce9b17a6c3445234bda6285fbf7d) | `7865dd8` | awdl: verify macOS 26.7.5 build 25G450 | the same entry for 26.7.5 (25G450) came with `ec88fd1` |
| [`5c75085`](https://github.com/retropineaple/ForbiddenItlwm/commit/5c75085d8fc19ebeac1264929d1a7bed9b32265e) | `8284527` | tests: select Bluetooth patterns for the host macOS build | the choice of patterns for 26.7.5 |

### From a pull request

| Upstream | Here | |
|---|---|---|
| [PR #196](https://github.com/retropineaple/ForbiddenItlwm/pull/196), `0d9fbb1` | `d127cb8` | iwx: retry iwx_prepare_card_hw and roll back IFF_UP on DVACT_WAKEUP failure. Not in upstream's `main` at the commit above |

## Not taken

### Meteor Lake

Support for the AX211 of Meteor Lake (8086:7E40, firmware 83) itself: its firmware, scan version 16, PNVM and key handling. Its MLD commands were taken for firmware 77 (above).

| Upstream | |
|---|---|
| [`18d9199`](https://github.com/retropineaple/ForbiddenItlwm/commit/18d91998b36db6316d5e81ba5a972e16062ce5af) | Meteor Lake AX211 (8086:7E40, ma-b0-gf-a0, firmware 83): port CodeBH0's support (in part, see above) |
| [`8099bc7`](https://github.com/retropineaple/ForbiddenItlwm/commit/8099bc73a6fe5332192f41830b8fd6b18bca58f7) | ItlIwx: isolate non-MLD paths from Meteor Lake changes and fix MLD BA/hot-path issues |

### AirDrop on iwm cards

AirDrop for the 7000, 8000 and 9000 series (AC 8260, 9461, 9560), experimental upstream. The fixes for plain Wi-Fi on these cards were taken: `9ff9bc5`, `9ac2857`, `65722de`, `ed63b72` and `1c3801a`.

| Upstream | |
|---|---|
| [`05eda5a`](https://github.com/retropineaple/ForbiddenItlwm/commit/05eda5a22a94ad1a516fb5a556972716cd3967e2) | Add experimental iwm AWDL backend for AC 9461 |
| [`38f5b97`](https://github.com/retropineaple/ForbiddenItlwm/commit/38f5b97689fb768cdca7777dd5f26ceaba230524) | Compile iwm AWDL retry limits for Sonoma |
| [`ade9f0c`](https://github.com/retropineaple/ForbiddenItlwm/commit/ade9f0c0cda1fc01e9d02a60109af77c6acba40e) | iwm: add unsafe AWDL force mode |
| [`94fdde5`](https://github.com/retropineaple/ForbiddenItlwm/commit/94fdde54799bf75dfb854b2dc5ff00af8a7445b1) | iwm: AWDL data plane fixes for 9560 (window alignment, 54M/HT rates, QoS upgrade) |
| [`709e00b`](https://github.com/retropineaple/ForbiddenItlwm/commit/709e00b46ac9ab2ad80d6a7063ea457ccd5f9619) | iwm: AirDrop send-side tuning + GO mac-type probes |
| [`a3fe4d1`](https://github.com/retropineaple/ForbiddenItlwm/commit/a3fe4d1d3df6a15184315f7daf9e80fb08e028b3) | iwm: acknowledge P2P_COEX_PROTECTION / PSF_DWELL / AWDL_CONFIG (opt-in diagnostic) |
| [`83853db`](https://github.com/retropineaple/ForbiddenItlwm/commit/83853db8495c43ffa14def80449562d77b82d91e) | iwm: make AWDL stall recovery opt-in (-itlawdliwmstallrec) |
| [`1082dfc`](https://github.com/retropineaple/ForbiddenItlwm/commit/1082dfc7b311d8daf5f1882b3ca6364119c207f8) | iwm: report AWDL availability-window start/end events (-itlawstart) |
| [`058e613`](https://github.com/retropineaple/ForbiddenItlwm/commit/058e6135596462fd022bfd1b691a8854de9aa1a3) | iwm: free-run AW start events, drop peer-sync freshness gate |
| [`4d55193`](https://github.com/retropineaple/ForbiddenItlwm/commit/4d55193d9d70cebe1d436f81c87cc835f573bf04) | iwm: AWDL TX aggregation probes (D8-D11) — bottleneck is QUIC, not airtime |
| [`ecc3557`](https://github.com/retropineaple/ForbiddenItlwm/commit/ecc355747dfba1d99c32729b19287508320b9eee) | iwm AWDL: fix Sonoma/Ventura builds, update AWDL test mocks |
| [`470f7ea`](https://github.com/retropineaple/ForbiddenItlwm/commit/470f7ea6f3b33c93035f3ec43cff7099a7bebf3c) | iwm AWDL: gate the shared iwx-visible changes on the iwm backend |
| [`58f7273`](https://github.com/retropineaple/ForbiddenItlwm/commit/58f72739e10fdd22c6306e4efbaf92ebbca6ed1b) | iwm: standalone AWDL listener for AirDrop with no network joined (-itlawdlnoap) |
| [`1daf0dd`](https://github.com/retropineaple/ForbiddenItlwm/commit/1daf0dd98f3e053df43ce457fc1b6f42773e5fb6) | iwm: keep Wi-Fi usable with -itlawdlnoap (periodic scan, WCL IFF_UP) |
| [`d2a8cd6`](https://github.com/retropineaple/ForbiddenItlwm/commit/d2a8cd66382891ed0843c62b9aae4fea9604abe4) | iwm: recover a wedged standalone scan after AirDrop |
| [`d134c3b`](https://github.com/retropineaple/ForbiddenItlwm/commit/d134c3bc51c64201b7c5354b83b7d8efa3481e42) | noap: keep AWDL tick alive across the periodic real scan |
| [`0a3935c`](https://github.com/retropineaple/ForbiddenItlwm/commit/0a3935c4eb6e4daefa2abf24658ca54173a93eb2) | noap: unstick the scan trigger after a failed scan |
| [`cfa4849`](https://github.com/retropineaple/ForbiddenItlwm/commit/cfa4849d86f871e89304be2aab85b75c692a590e) | iwm: tick trigger must call ic_newstate (iwm_newstate), not net80211 sc_newstate |
| [`1103364`](https://github.com/retropineaple/ForbiddenItlwm/commit/1103364e6d26f1058c1dc86c20245850baf5991c) | iwm: tear down the standalone listener before auth to stop join timeouts |
| [`a193b1d`](https://github.com/retropineaple/ForbiddenItlwm/commit/a193b1d97794848c045ab0016dcb02b37c42f479) | iwm standalone: review fixes for #184 (WCL gate, -itlawdlunassoc) |
| [`fe7279c`](https://github.com/retropineaple/ForbiddenItlwm/commit/fe7279c6ba798614cd40d5601a4295a3212e1ebf) | iwm: let a WCL join force a real scan in -itlawdlunassoc mode |
| [`ad54476`](https://github.com/retropineaple/ForbiddenItlwm/commit/ad544762d0875ba8c2b28b4d59f784b84568252c) | iwm awdl S2: 2x2 MIMO HT MCS15 option (-itlawdliwm2x2) |
| [`d254820`](https://github.com/retropineaple/ForbiddenItlwm/commit/d2548205829231cc751f36144f5188e96378db6c) | iwm: admit the tested AC 8260 legacy RX profile for shared-channel AWDL |
| [`f788953`](https://github.com/retropineaple/ForbiddenItlwm/commit/f7889534157f1f0cbf995dba8cbc3a952224a75e) | iwm: derive AWDL eligibility from hardware family and firmware capabilities |

### Documents and versions

The fork keeps its own documents and version numbers. `235714b` and `320e624` also change the versions in the build scripts and the texts of `check_compat.sh`.

[`235714b`](https://github.com/retropineaple/ForbiddenItlwm/commit/235714b9940bdff124af7fadf722ec9ee0dc76b7), [`beb01ee`](https://github.com/retropineaple/ForbiddenItlwm/commit/beb01eedb31d9c6b57e54ace01adb1a5d0fe1ec2), [`a58068d`](https://github.com/retropineaple/ForbiddenItlwm/commit/a58068d1ce0817600a6c7a639f191c8f84a4ab16), [`32f3992`](https://github.com/retropineaple/ForbiddenItlwm/commit/32f399205fd9bda2101e1ced98188266c732f641), [`b6cd6bc`](https://github.com/retropineaple/ForbiddenItlwm/commit/b6cd6bccb3865b6a0f2d392248075c394a392271), [`eaa5755`](https://github.com/retropineaple/ForbiddenItlwm/commit/eaa5755f5db221186c8c7519ffd3b046e436c0ed), [`20d20fa`](https://github.com/retropineaple/ForbiddenItlwm/commit/20d20faec093ba29c054cd90fa0901a6a9c428dc), [`97204e9`](https://github.com/retropineaple/ForbiddenItlwm/commit/97204e923a380c45ccb3efce9f71a6df7705ecb3), [`1c63fac`](https://github.com/retropineaple/ForbiddenItlwm/commit/1c63faccc09343ddeed228411017c8641d6737a7), [`dec3390`](https://github.com/retropineaple/ForbiddenItlwm/commit/dec33903f40f4d45bdc2f4324703b66d6d33afac), [`280a4e6`](https://github.com/retropineaple/ForbiddenItlwm/commit/280a4e601c4649e1f227d7573e1a36afef28916d), [`fff26e4`](https://github.com/retropineaple/ForbiddenItlwm/commit/fff26e45d52d31fff454fdfa00c9a6948bda39c2), [`fadeb04`](https://github.com/retropineaple/ForbiddenItlwm/commit/fadeb040fbf72787f4af37874c816f4aca7ebd5e), [`320e624`](https://github.com/retropineaple/ForbiddenItlwm/commit/320e62412ef333cf6086de6871a0bd764633c030), [`7dd6f43`](https://github.com/retropineaple/ForbiddenItlwm/commit/7dd6f433a176c056cf34897d95dd55b9f51e29e5), [`3caa21b`](https://github.com/retropineaple/ForbiddenItlwm/commit/3caa21bcb2df8c808590e3fdcfabeaf136e4ccfd).

## Bringing this page up to date

```bash
git remote add upstream https://github.com/retropineaple/ForbiddenItlwm
git fetch upstream
git log --reverse --no-merges --oneline 3caa21b..upstream/main
```

Take a commit with `git cherry-pick -x`, which notes where it came from; say what was changed after a `[fork]` mark in the message. Then add it here, with the ones that weren't taken and why, and move the "Compared up to" commit.

A rebase of the whole fork was tried on 2026-12-24 and given up: it stops at the first of 98 commits, and a merge leaves conflicts in 33 files, 47 of them in `ItlIwx.cpp`.
