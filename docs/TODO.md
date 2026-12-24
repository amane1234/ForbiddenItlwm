# TODO

Engineering work for the `rust-core` branch, by priority. [ROADMAP](ROADMAP.md) is the user-facing plan (AirDrop, macOS builds, Continuity); this list is what the driver itself still needs, written for an Intel AX200 (firmware `iwlwifi-cc-a0-*`: 2x2, Wi-Fi 6, 160 MHz, no 6 GHz) but mostly true of every card the iwx part drives.

Nothing below has been run on a card by the person who wrote the code: the changes since 0.7.0-beta.4 were built for Tahoe, Sequoia, Sonoma and Ventura and checked on the host (differential tests of the Rust code against the C++ it replaced), not on hardware. That is the first item.

## P0: check what is already on by default

Each of these is on by default now, was never run on a card, and can be turned off with its flag. A report with the log lines (`sudo dmesg`) for any of them is worth more than new code.

| What | Turn off with | What to check | Log line |
| --- | --- | --- | --- |
| Firmware power management (radio sleeps 100 ms after the last packet, wakes every DTIM) | `-itlwmnopsm` | First ping after idle, throughput after idle, Wi-Fi after sleep and wake | "power management on/off" |
| PCIe L1 left as macOS configured it | `-itlwmnoaspm` | Wi-Fi after hours idle, the card still listed after wake | |
| Platform NVM file (PNVM) loaded on AX210, AX211 and AX411 | `-itlwmnopnvm` | Wi-Fi starts, rate and range compared with before | "loaded PNVM version…", "PNVM complete notification received with status…" |
| AirDrop's listener rests while macOS has AWDL off | `-itlwmnoawdlrest` | AirDrop both ways after some minutes without use, battery idle on Wi-Fi | `ITLAWDLRest` in the I/O Registry |
| One receive antenna while idle | `-itlwmnosmps` | Download speed, `smps=3` in `ITLBtCoexState` | |
| Beacon filter with the power management | `-itlwmnobf` | The signal reading moves, ERP/HT protection changes arrive, the Mac follows a router that changes channel | |
| Wi-Fi 6 (HE) | `itlwm_he=0` | Joining and rate on a Wi-Fi 6 router (the project's own router is Wi-Fi 5), 160 MHz, AirDrop | "HE TLC: mode=…" |
| TWT requester (with Wi-Fi 6) | `-itlwmnotwt` | Association still works on every router tried (it sends a new Extended Capabilities element), power use | "TWT requester enabled with this access point" |
| HE MAC context data policy | `-itlwmnotwt` does not cover it | Zero instead of 2^32/DTIM interval: compare Wi-Fi 6 drops with 0.7.0-beta.4 on a router with a DTIM interval over 100 ms | |
| Following a router's channel switch | `-itlwmnocsa` | Change the router's channel by hand, or let a DFS channel move: how long the Mac is off line | "access point announces channel…", "firmware reports the channel switch", "switched to channel…" |
| Sharing the 2.4 GHz antenna with Bluetooth (AX cards) | `-itlwmnobtcoex` | Bluetooth music during a large download on 2.4 GHz: dropouts and speed with and without it, and that the speed comes back when the music stops | `ITLBtCoexState` in the I/O Registry |
| A-MSDU to the router, up to 8 packets per frame | `-itlwmnoamsdu` | Upload speed (iperf3) with and without it, AirDrop during an upload (they share the DMA pool), and that no firmware error follows | `ITLBssAmsduTx` in the I/O Registry |

Also unchecked: checksums and TCP segmentation when sending (`ITLTxOffload` should say "(answered)"; compare upload speed and processor time with `-itlwmnotso` and `-itlwmnotxcsum`), the 5 s rest after the critical temperature, and the 30 s link-quality interval (`itlwm_lqmint=0` goes back to the old rule).

Also unchecked: that the firmware's channel switch notifications have the layout iwlwifi's sources give (the driver ignores one that is too short, and the timer takes over).

## P1: make a wrong default harmless

1. **Fall back by itself.** If the firmware reports missed beacons, a UMAC error or a channel switch error while the power management, the beacon filter, TWT or the channel switch following is on, switch the one that was just changed off for this association and log why. Today a user has to find the boot flag. (`iwx_rx_bmiss`, `iwx_nic_error`, `iwx_power_refresh`.)
2. **Host tests for the decisions that have none.** Move the DTIM skip arithmetic, `itlPsmWanted`, the TWT data policy choice and the conditions of `ieee80211_recv_csa` into functions the host can build, and test the edges (DTIM 0, 10 or more, beacon interval 0, count 1, reserved mode, band change, 80 MHz group edges). `tests/power_request.cpp` is the pattern.
3. **A power and link log line.** One line per association with the power flags, beacon filter, TWT state and negotiated width/NSS, so a bug report says what was on without asking.
4. **Channel switch gaps** (`ieee80211_recv_csa`, `iwx_chanswitch`): mode 1 (the access point asks stations to stop sending) is not honoured; an ERROR notification only drops the switch, where iwlwifi disconnects (`ieee80211_channel_switch_disconnect`); 40 and 160 MHz BSSes, the Wide Bandwidth Channel Switch element, the Channel Switch Wrapper and Extended CSA are left to the rescan; 6 GHz is not handled.
5. **Check that a held-back beacon never hides a CSA.** The beacon filter passes a beacon when its content changed, which should include the new element; confirm on a card (P0), and if it doesn't, switch the filter off for the announcement the way the power management is.

## P2: what the AX200 and AX201 would gain

1. **Transmit power limits from the BIOS.** WRDS (the limits) and WGDS (corrections per region) are sent on the AX200, AX201 and AX101 (`-itlwmnosar` turns them off), not checked on a card: compare the signal the router sees with and without. Missing: the version 6 command of the AX210 family, the Sonoma and Ventura builds, EWRD (tables for a sensor macOS doesn't have) and PPAG (more antenna gain in the EU and China; a wrong table can exceed a regulatory limit).
2. **A-MSDU for the router's station.** Done (`-itlwmnoamsdu` turns it off), not run on a card. To measure: upload speed with and without it, and `ITLBssAmsduTx`.
3. **Firmware 77 and its MLD commands**, the default since this change, need a card: joining, rekeying after an hour, roaming, AirDrop. Compare AirDrop with `-itlwmnomld` and `-itlwmfw68`, then keep the one that works.
4. **Moving between access points** (`-itlwmroam`) needs a network with two access points: whether Sequoia and Tahoe take a second LinkStatus with another BSSID as a move, whether the address in the Wi-Fi menu follows, and AirDrop during a move.
5. **802.11r (fast transition)** is there for WPA2 passwords (`-itlwmft`, `include/ItlFt.hpp`, over the air only) and needs a network with it: the join, a rekey after a move, and a move that fails. With a password it saves only the four-way handshake. Missing: WPA3 (FT-SAE) and 802.1X, where the gain is larger but macOS would have to hand over the second half of the MSK.
6. **RLC_CONFIG with firmware 68.** Linux sends the receive antennas with this command whenever the firmware has version 2 of it, 68 included; the driver does so too, unless `-itlwmnosmps` is set; then only with 77. Not checked on a card.
7. **AirDrop's listener at rest** (`-itlwmnoawdlrest` turns it off) and one antenna while idle (`-itlwmnosmps`) are on by default and need a card: battery drain idle on Wi-Fi with and without them, whether AirDrop still finds the Mac after a long rest (both directions, and the first send, #45), and download speed with and without `-itlwmnosmps`. Without the first the firmware power management is never on beside AirDrop.
8. **TWT completeness.** Read the access point's Extended Capabilities element (responder bit 78) instead of only its HE capabilities; protected and broadcast TWT; check how the firmware answers when the access point refuses.
9. **TLC details.** `max_tx_op` (the access point's TXOP limit; 0 now), HE LDPC clause compared with iwlwifi's. (Static SMPS on HT is done, as iwlwifi: `ItlTlcRates.hpp`.)
10. **uAPSD** (iwlwifi leaves it off for a station by default; it needs the association request to announce it and the misbehaving-AP notification handled): only as an experimental flag.
11. **A random MAC address for scans** (privacy). Check first whether macOS asks for it.
12. **iwlwifi's defaults for the AX201**, brought over by comparing the drivers, none tried on a card: energy based scans (`-itlwmnoebs`), scans by traffic and the low latency mode (`-itlwmnotcm`), priority over Bluetooth during a join, the full Wi-Fi 6 capabilities (`-itlwmhebasic`), a check for send queues that stopped, channel switch announcements in action frames and with a silence until the switch. Left out on purpose: the firmware reset handshake (iwlwifi doesn't use it up to version 77 because it is buggy), beacon protection and cTDP (firmware 77 doesn't have them), send windows of 256 frames (the DMA pool is too small), the access point's power constraint (it only lowers the power), GCMP and 256-bit ciphers (macOS doesn't ask for them), multi-BSSID, PPAG and TAS.
13. **Firmware restart.** The crash dump exists (`iwx_nic_error`); follow the path after it (does the interface come back and reassociate without a reboot?) and fix what doesn't.
14. **WoWLAN and fast wake** (keeping the firmware across sleep). Large, and sleep is disabled on the project's hackintosh: only with a tester who sleeps.

## P3: other builds and cards

1. **Sonoma and Ventura**: macOS's power save level doesn't reach the firmware there (`setPOWERSAVE` has no HAL path in the non-WCL build; `getPOWERSAVE` always says disabled).
2. **iwm (7000, 8000, 9000) and iwn cards**: none of the power work applies; the iwm HAL is there but not part of what is tested. Decide whether these cards are supported before doing it.
3. **Sequoia and Sonoma**: Instant Hotspot, Bluetooth patterns and the rest of ROADMAP's "Later" are untested there.

## P4: engineering

1. **Dead copies**: `itlwm/pm.cpp` and `ForbiddenItlwm/AirportItlwm.cpp` are not built. Delete them if merging upstream isn't planned, or say in a header comment that they track upstream.
2. **Rust, what is left** (all small; ADDBA/DELBA, the service update indicator, BTLEAdvFixup's IRK command, report and Boot KC readers, the 802.11k/v and BIOS table readers and the iwx firmware's reports are done, see ForbiddenCoreRust/README.md): the small helpers (`EAPOLKeyLength`, `ItlCountedCopy`, `PTKDerivation`, `ItlScanCursor`). The builders of the firmware 77 and MLD commands (`iwx_fw77.h`, `iwx_mld_*.h`) read nothing foreign and gain little. Not worth porting: AWDL state machines, rate control, crypto, IOKit glue.
3. **Fuzz the Rust code** (`cargo-fuzz` on the parsers) next to the differential tests, which only compare against the old C++.
4. **Upstream questions.** The HE data policy word (OpenBSD writes a reciprocal into the field iwlwifi calls `data_policy`) and the beacon filter being left off upstream are worth asking the upstream projects; no PR, per the maintainer.

## Asked for, not started

- **RSS** (spreading received packets over several queues and processors). The AX200 and AX201 firmware supports it (capability 68, `RSS_CONFIG_CMD`, `RFH_QUEUE_CONFIG_CMD`). Here every received packet is handled on one work loop, so more queues alone would add interrupts and split each Block Ack session's order over the queues, and make it slower. It needs the receive path (reordering, replay checks, AirDrop's listener, net80211) to run on several threads first.
- **TDLS** (devices on one access point talking directly). The firmware supports it, without channel switching. Linux's driver only adds the peer's station; the setup frames are mac80211's and the key handshake wpa_supplicant's, which macOS has no counterpart of, so the driver would need all three, plus a second encrypted station with its own queues, Block Ack sessions and replay counters, and a way to give way to AirDrop. Linux doesn't start it by itself either. Only a Windows or Android device could use it: Apple's don't support it.

## Decided against, for now

- WoWLAN/D3, uAPSD by default, SAE parser port (nothing to port), porting the AWDL state machines or crypto to Rust.
- BTLEAdvFixup in the Rust work.
