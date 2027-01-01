#!/usr/bin/env python3
"""Run host AWDL protocol checks under memory/undefined-behavior sanitizers."""
from pathlib import Path
import os
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-tests-") as directory:
    for name in ("awdl_requested_configuration", "awdl_protocol", "awdl_frame_builder", "awdl_sync_prefix", "awdl_local_schedule", "awdl_probe_policy", "awdl_data_payload", "awdl_data_frame", "awdl_observation", "awdl_regulatory", "awdl_tx_burst", "awdl_peer_schedule", "awdl_peer_sequences", "awdl_peer_slots", "awdl_amsdu", "bss_amsdu", "he_caps", "tx_limit", "traffic", "roam", "sar_geo", "test_mld_mac", "test_mld_awdl", "awdl_channel_mix", "awdl_airtime", "awdl_rx_dup", "awdl_sched_restart", "awdl_slot_diag", "awdl_frame_dump", "awdl_ba_tx_rules", "awdl_listener_width", "awdl_rtg_share", "awdl_real_time", "awdl_timeline", "awdl_peer_rssi_log", "awdl_stall_timeline", "awdl_chain_rssi", "awdl_session_follow", "awdl_exec_plan", "awdl_peer_cache", "awdl_cache_stations", "awdl_dropped_sessions", "awdl_election", "awdl_build_guard", "btleadv_hci", "btleadv_verify", "btleadv_advlog", "btleadv_kcsymbol", "btleadv_irk", "btleadv_swirk", "btleadv_inquiry", "btleadv_setup", "btleadv_idle", "eapol_key_length", "ptk_derive", "wcl_transition", "wcl_sae", "wcl_scan_ssid", "wcl_hidden_ssid", "wcl_scan_diag", "counted_copy", "scan_cursor", "infra_report", "station_tx_stats", "native_scan", "firmware_start"):
        output = Path(directory) / name
        subprocess.run([
            "xcrun", "clang++", "-std=c++14",
            "-D__IO80211_TARGET=__MAC_26_0", "-I" + str(root / "include"), "-I" + str(root / "BTLEAdvFixup"), "-I" + str(root / "ForbiddenItlwm" / "WCL"),
            "-fsanitize=address,undefined", str(root / "tests" / (name + ".cpp")),
            "-o", str(output),
        ], check=True)
        subprocess.run([str(output)], check=True)
    # The build check again, as the Sonoma kext compiles it.
    output = Path(directory) / "awdl_build_guard_sonoma"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-D__MAC_14_4=140400", "-D__IO80211_TARGET=140400",
                    "-I" + str(root / "include"), "-fsanitize=address,undefined",
                    str(root / "tests" / "awdl_build_guard.cpp"), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
    # The build check again, as the Sequoia kext compiles it.
    output = Path(directory) / "awdl_build_guard_sequoia"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-D__MAC_15_2=150200", "-D__IO80211_TARGET=150200",
                    "-I" + str(root / "include"), "-fsanitize=address,undefined",
                    str(root / "tests" / "awdl_build_guard.cpp"), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
# The latest power request wins (setPowerState of AirportItlwmV2.cpp).
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-power-") as directory:
    output = Path(directory) / "power_request"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-I" + str(root / "include"), "-fsanitize=address,undefined",
                    str(root / "tests" / "power_request.cpp"), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
# Sharing the 2.4 GHz antenna with Bluetooth (off with -itlwmnobtcoex).
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-btcoex-") as directory:
    output = Path(directory) / "bt_coex"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-I" + str(root / "include"), "-fsanitize=address,undefined",
                    str(root / "tests" / "bt_coex.cpp"), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
# No two-stream HT rates for an access point in static SM power save (iwlwifi's rs_fw_set_supp_rates).
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-tlc-") as directory:
    output = Path(directory) / "tlc_rates"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-I" + str(root / "include"), "-fsanitize=address,undefined",
                    str(root / "tests" / "tlc_rates.cpp"), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
# DTIM skipping of the firmware power management, and the rules of an A-MSDU sent to the access point.
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-stapower-") as directory:
    output = Path(directory) / "sta_power"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-I" + str(root / "include"), "-fsanitize=address,undefined",
                    str(root / "tests" / "sta_power.cpp"), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
# The platform NVM file of each firmware is looked up under the name it is bundled with.
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-pnvm-") as directory:
    output = Path(directory) / "pnvm_name"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-I" + str(root / "include"), "-fsanitize=address,undefined",
                    str(root / "tests" / "pnvm_name.cpp"), "-o", str(output)], check=True)
    subprocess.run([str(output), str(root / "itlwm/hal_iwx/ItlIwx.cpp"), str(root / "itlwm/firmware")], check=True)
# The Rust AWDL frame decoder against the C++ it replaced (needs cargo; ForbiddenCoreRust).
rust = root / "ForbiddenCoreRust"
subprocess.run([str(rust / "build-object.sh")], check=True, capture_output=True)
subprocess.run(["cargo", "test", "--lib", "--quiet"], check=True, cwd=rust)
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-rust-") as directory:
    output = Path(directory) / "awdl_parser_diff"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-I" + str(root / "include"), "-fsanitize=address,undefined",
                    str(root / "tests" / "awdl_parser_diff.cpp"), str(rust / "target/obj/itl_core.o"), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
    # The Rust net80211 parsers (RSN element, EAPOL-Key key data) against verbatim copies of the C they replaced.
    output = Path(directory) / "net80211_parse_diff"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-I" + str(root / "include"), "-I" + str(root / "tests"), "-fsanitize=address,undefined",
                    str(root / "tests" / "net80211_parse_diff.cpp"), str(rust / "target/obj/itl_core.o"), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
    # The Rust AWDL frame builders and IPv6 data codec against the C++ headers they replaced.
    output = Path(directory) / "awdl_build_diff"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-I" + str(root / "include"), "-fsanitize=address,undefined",
                    str(root / "tests" / "awdl_build_diff.cpp"), str(rust / "target/obj/itl_core.o"), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
    # The Rust firmware image framing against the loop of iwx_read_firmware() it replaced.
    output = Path(directory) / "fw_walk_diff"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-I" + str(root / "include"), "-fsanitize=address,undefined",
                    str(root / "tests" / "fw_walk_diff.cpp"), str(rust / "target/obj/itl_core.o"), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
    # The driver functions that call the Rust (NVM, firmware and PNVM files, receive path, net80211) against the C they replaced.
    subprocess.run(["python3", str(root / "tests" / "rust_port_diff.py")], check=True)
    # The Rust readers for the TLVs of AWDL action frames against the C++ they replaced.
    output = Path(directory) / "awdl_tlv_diff"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-I" + str(root / "include"), "-fsanitize=address,undefined",
                    str(root / "tests" / "awdl_tlv_diff.cpp"), str(rust / "target/obj/itl_core.o"), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
    # The Rust A-MSDU helpers against the C++ they replaced.
    output = Path(directory) / "amsdu_diff"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-I" + str(root / "include"), "-fsanitize=address,undefined",
                    str(root / "tests" / "amsdu_diff.cpp"), str(rust / "target/obj/itl_core.o"), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
    # The Rust Block Ack frame readers, service update indicator reader and BTLEAdvFixup readers (IRK commands, report
    # RPAs, Boot KC symbol lookup) against the C++ they replaced.
    for name, extra in (("ba_diff", []), ("btle_diff", ["-DITERATIONS=10000"])):
        output = Path(directory) / name
        subprocess.run(["xcrun", "clang++", "-std=c++14", *extra, "-I" + str(root / "include"), "-I" + str(root / "BTLEAdvFixup"),
                        "-I" + str(root / "tests"), "-fsanitize=address,undefined", str(root / "tests" / (name + ".cpp")),
                        str(rust / "target/obj/itl_core.o"), "-o", str(output)], check=True)
        subprocess.run([str(output)], check=True)
    # The Rust readers of 802.11k/v frames, BIOS power tables and rate words against the C++ they replaced.
    output = Path(directory) / "roam_sar_diff"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-O1", "-I" + str(root / "include"), "-fsanitize=address,undefined",
                    str(root / "tests" / "roam_sar_diff.cpp"), str(rust / "target/obj/itl_core.o"), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
    # The tests of those headers again with the Rust in them (-DITL_RUST), as the kext is built.
    for name in ("awdl_observation", "awdl_amsdu", "roam", "sar_geo", "tx_limit", "btleadv_irk", "btleadv_kcsymbol", "btleadv_swirk"):
        output = Path(directory) / (name + "_rust")
        subprocess.run(["xcrun", "clang++", "-std=c++14", "-DITL_RUST", "-I" + str(root / "include"), "-I" + str(root / "BTLEAdvFixup"),
                        "-fsanitize=address,undefined", str(root / "tests" / (name + ".cpp")), str(rust / "target/obj/itl_core.o"),
                        "-o", str(output)], check=True)
        subprocess.run([str(output)], check=True)
# check-my-mac.pl: its BTLEAdvFixup pattern table must match BTLEAdvPatches.hpp, and it must parse with the system perl.
subprocess.run(["python3", str(root / "tools/gen_check_my_mac.py"), "--check"], check=True)
subprocess.run(["/usr/bin/perl", "-c", str(root / "tools/check-my-mac.pl")], check=True, capture_output=True)
print("check-my-mac.pl: parses")
subprocess.run(["python3", str(root / "tests/monitor_tx_ownership.py")], check=True)
subprocess.run(["python3", str(root / "tests/monitor_channel.py")], check=True)
subprocess.run(["python3", str(root / "tests/monitor_probe.py")], check=True)
# AWDL recovery across Wi-Fi reassociation: extracted production methods under ASan/UBSan (PR #12).
subprocess.run(["python3", str(root / "tests/awdl_reconnect_recovery.py")], check=True)
# Joins in crowded places and on 802.1X networks: extracted net80211 bodies (#69, runmain).
subprocess.run(["python3", str(root / "tests/node_cache_join.py")], check=True)
subprocess.run(["python3", str(root / "tests/ht_primary_channel.py")], check=True)
subprocess.run(["python3", str(root / "tests/wcl_enterprise_link.py")], check=True)
subprocess.run(["python3", str(root / "tests/wcl_lid_wake.py")], check=True)
subprocess.run(["python3", str(root / "tests/iwx_enable_wakeup.py")], check=True)
subprocess.run(["python3", str(root / "tests/awdl_tlc_rates.py")], check=True)
subprocess.run(["python3", str(root / "tests/awdl_scan_visibility.py")], check=True)
# The pattern set for the bluetoothd installed here (PR #1), if it is a build the patterns were made for. On any other
# macOS (a newer one, such as a CI runner after an update) there is nothing to compare with: say so and go on.
build = subprocess.check_output(["sw_vers", "-buildVersion"], text=True).strip()
pattern_args = {"25G241": ["--set", "2671"], "25G332": ["--set", "2672"], "25G342": ["--set", "2673"],
                "25G429": ["--set", "2674"], "25G450": ["--set", "2674"],
                **{sequoia: ["--target", "sequoia"] for sequoia in ("24H23", "24H32", "24H232", "24H241")}}.get(build)
if pattern_args is None:
    print("SKIPPED: the BTLEAdvFixup patterns were not made for this macOS build (" + build + ")", flush=True)
else:
    subprocess.run(["python3", str(root / "tests/btleadv_patterns.py"), *pattern_args], check=True)
    # The advertising set count after a Bluetooth off/on (one window for every Tahoe build).
    if build.startswith("25"):
        subprocess.run(["python3", str(root / "tests/btleadv_advsets.py")], check=True)
    # -btleadvlocalkeys & -btleadvirklist (Instant Hotspot): check against this Mac's bluetoothd on Tahoe.
    if not os.environ.get("FORBIDDEN_SKIP_LOCALKEYS") and build.startswith("25"):
        subprocess.run(["python3", str(root / "tests/btleadv_localkeys.py")], check=True)
        subprocess.run(["python3", str(root / "tests/btleadv_irk_patterns.py")], check=True)
# The finder of those sites, on made-up files, and then on the bluetoothd installed here. A build it has no answer for is
# only reported; status 3 means it came to something else than a known pattern.
subprocess.run(["python3", str(root / "tests/btleadv_sites.py")], check=True)
if subprocess.run(["python3", str(root / "tools/btleadv_sites.py")]).returncode == 3:
    raise SystemExit("tools/btleadv_sites.py disagrees with BTLEAdvPatches.hpp on this Mac's bluetoothd")
# The same-channel probe model and its source pins (PR #47); it builds its own test (audit T02).
subprocess.run(["python3", str(root / "tests/portable_rx/test-samech.py")], check=True)
# PR #50: the idle receive-peer handoff (-itlawdlpeerhandoff), its helper and its ADDBA dispatch.
subprocess.run(["python3", str(root / "tests/portable_rx/test-handoff.py")], check=True)
subprocess.run(["python3", str(root / "tests/portable_rx/test-handoff-rx.py")], check=True)
# Several AWDL peers, each with its own receive Block Ack station (-itlawdlmultipeer).
subprocess.run(["python3", str(root / "tests/awdl_multi_peer.py")], check=True)
subprocess.run(["python3", str(root / "tests/awdl_second_channel.py")], check=True)
# The Sonoma set needs a 14.8.9 bluetoothd. Point this at one to check it.
if os.environ.get("FORBIDDEN_SONOMA_BLUETOOTHD"):
    subprocess.run(["python3", str(root / "tests/btleadv_patterns.py"), "--target", "sonoma",
                    "--binary", os.environ["FORBIDDEN_SONOMA_BLUETOOTHD"]], check=True)
    subprocess.run(["python3", str(root / "tests/btleadv_advsets.py"), "--target", "sonoma",
                    "--binary", os.environ["FORBIDDEN_SONOMA_BLUETOOTHD"]], check=True)
# The Tahoe 26.7.3 set needs a 26.7.3 bluetoothd. Point this at one to check it.
if os.environ.get("FORBIDDEN_2673_BLUETOOTHD"):
    subprocess.run(["python3", str(root / "tests/btleadv_patterns.py"), "--set", "2673",
                    "--binary", os.environ["FORBIDDEN_2673_BLUETOOTHD"]], check=True)
    subprocess.run(["python3", str(root / "tests/btleadv_localkeys.py"),
                    "--binary", os.environ["FORBIDDEN_2673_BLUETOOTHD"]], check=True)
    subprocess.run(["python3", str(root / "tests/btleadv_irk_patterns.py"),
                    "--binary", os.environ["FORBIDDEN_2673_BLUETOOTHD"]], check=True)
    subprocess.run(["python3", str(root / "tests/btleadv_advsets.py"),
                    "--binary", os.environ["FORBIDDEN_2673_BLUETOOTHD"]], check=True)
# The Sequoia table needs a 15.8.3 bluetoothd, which isn't on a Tahoe Mac. Point this at one to check it.
if os.environ.get("FORBIDDEN_SEQUOIA_BLUETOOTHD"):
    subprocess.run(["python3", str(root / "tests/btleadv_patterns.py"), "--target", "sequoia",
                    "--binary", os.environ["FORBIDDEN_SEQUOIA_BLUETOOTHD"]], check=True)
    subprocess.run(["python3", str(root / "tests/btleadv_advsets.py"), "--target", "sequoia",
                    "--binary", os.environ["FORBIDDEN_SEQUOIA_BLUETOOTHD"]], check=True)
# The Ventura set needs a 13.7.8 (22H730) bluetoothd. Point this at one to check it.
if os.environ.get("FORBIDDEN_VENTURA_BLUETOOTHD"):
    subprocess.run(["python3", str(root / "tests/btleadv_patterns.py"), "--target", "ventura",
                    "--binary", os.environ["FORBIDDEN_VENTURA_BLUETOOTHD"]], check=True)
    subprocess.run(["python3", str(root / "tests/btleadv_advsets.py"), "--target", "ventura",
                    "--binary", os.environ["FORBIDDEN_VENTURA_BLUETOOTHD"]], check=True)
subprocess.run(["python3", str(root / "tests/awdl_snapshot.py")], check=True)
subprocess.run(["python3", str(root / "tests/awdl_bridge.py")], check=True)
subprocess.run(["python3", str(root / "tests/awdl_pool_lease.py")], check=True)
subprocess.run(["python3", str(root / "tests/awdl_rx_copy.py")], check=True)
with tempfile.TemporaryDirectory(prefix="forbidden-lqm-") as directory:
    output = str(Path(directory) / "wcl_lqm_merge")
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-fsanitize=address,undefined",
                    str(root / "tests/wcl_lqm_merge.cpp"), "-o", output], check=True)
    subprocess.run([output], check=True)
subprocess.run(["python3", str(root / "tests/awdl_tx_park.py")], check=True)
subprocess.run(["python3", str(root / "tests/awdl_amsdu_send.py")], check=True)
subprocess.run(["python3", str(root / "tests/bss_amsdu_driver.py")], check=True)
subprocess.run(["python3", str(root / "tests/sar_firmware.py")], check=True)
subprocess.run(["python3", str(root / "tests/sar_bios.py")], check=True)
subprocess.run(["python3", str(root / "tests/iwx_rx_agreement.py")], check=True)
subprocess.run(["python3", str(root / "tests/iwx_fw77.py")], check=True)
subprocess.run(["python3", str(root / "tests/iwx_mld_station.py")], check=True)
subprocess.run(["python3", str(root / "tests/iwx_join.py")], check=True)
subprocess.run(["python3", str(root / "tests/iwx_power.py")], check=True)
subprocess.run(["python3", str(root / "tests/iwx_gate_wait.py")], check=True)
subprocess.run(["python3", str(root / "tests/tx_offload.py")], check=True)
subprocess.run(["python3", str(root / "tests/ft.py")], check=True)
subprocess.run(["python3", str(root / "tests/net80211_priority.py")], check=True)
subprocess.run(["python3", str(root / "tests/he_extras.py")], check=True)
subprocess.run(["python3", str(root / "tests/tx_background.py")], check=True)
subprocess.run(["python3", str(root / "tests/iwx_critical_heat.py")], check=True)
subprocess.run(["python3", str(root / "tests/roam_driver.py")], check=True)
subprocess.run(["python3", str(root / "tests/awdl_tid_flows.py")], check=True)
subprocess.run(["python3", str(root / "tests/awdl_low_latency.py")], check=True)
subprocess.run(["python3", str(root / "tests/iwx_ba_sessions.py")], check=True)
subprocess.run(["python3", str(root / "tests/iwm_ba_sessions.py")], check=True)
subprocess.run(["python3", str(root / "tests/iwm_scan_stuck.py")], check=True)

# Plain LAR policy (#149): no firmware country override or source 9, beacon hints and channel substitution intact.
subprocess.run(["python3", str(root / "tests/country_lar_policy.py")], check=True)

subprocess.run(["python3", str(root / "tests/btleadv_irk_vsc.py")], check=True)

subprocess.run(["python3", str(root / "tests/native_scan_driver.py")], check=True)

subprocess.run(["python3", str(root / "tests/native_scan_notifications.py")], check=True)
subprocess.run(["python3", str(root / "tests/awdl_queue_generation.py")], check=True)
subprocess.run(["python3", str(root / "tests/awdl_tvqm_teardown.py")], check=True)
subprocess.run(["python3", str(root / "tests/dma_arena_recycling.py")], check=True)
subprocess.run(["python3", str(root / "tests/awdl_rtg_decide.py")], check=True)
subprocess.run(["python3", str(root / "tests/awdl_llw_teardown.py")], check=True)
subprocess.run(["python3", str(root / "tests/awdl_umi_sync.py")], check=True)
subprocess.run(["python3", str(root / "tests/btleadv_swirk_locking.py")], check=True)
subprocess.run(["python3", str(root / "tests/btleadv_inquiry_hook.py")], check=True)
subprocess.run(["python3", str(root / "tests/btleadv_setup_hook.py")], check=True)
subprocess.run(["python3", str(root / "tests/bt_firmware.py")], check=True)
subprocess.run(["python3", str(root / "tests/auto_unlock_ranging.py")], check=True)