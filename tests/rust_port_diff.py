"""The driver functions that call ForbiddenCoreRust, against the C they replaced.

Both versions are in the driver source, under #if defined(ITL_RUST) and #else. This takes them out of the source as they
are, builds each into its own namespace (tests/rust_port/*.cpp has the mocks) and runs both on the same input under
ASan/UBSan: every frame, timer, statistic, log line and struct field must be the same. So it also checks the C that
calls the Rust. No firmware, radio or macOS is involved.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
rust = root / "ForbiddenCoreRust"


def read(path):
    return (root / path).read_text()


def function(text, name):
    """The first definition of a function: from the line of its return type to the brace in column 0."""
    match = re.search(r"^[^\n;{}()]*\n(?:\w+::)?" + name + r"\([^;{]*\)\s*\{.*?^\}\n", text, re.M | re.S)
    assert match, name
    return match.group(0)


def struct(text, name):
    match = re.search(r"^(?:struct|enum) " + name + r" \{.*?^\}[^;]*;\n", text, re.M | re.S)
    assert match, name
    return match.group(0)


def defines(text, prefix):
    return "".join(m.group(0) for m in re.finditer(r"^#define[ \t]+" + prefix + r"\w*[ \t(](?:.*\\\n)*.*\n", text, re.M))


def guarded(text, marker):
    """The whole #if defined(ITL_RUST) ... #else ... #endif whose first branch has `marker`."""
    start = text.rindex("#if defined(ITL_RUST)\n", 0, text.index(marker))
    depth = 0
    for match in re.finditer(r"^[ \t]*#[ \t]*(if|endif).*\n", text[start:], re.M):
        depth += 1 if match.group(1) == "if" else -1
        if depth == 0:
            return text[start:start + match.end()]
    raise AssertionError(marker)


def between(text, start, end):
    first = text.index(start)
    return text[first:text.index(end, first)]


def frames():
    text = read("itl80211/openbsd/net80211/ieee80211.h")
    return "\n".join([defines(text, "IEEE80211_"), *(struct(text, name) for name in (
        "ieee80211_frame", "ieee80211_qosframe", "ieee80211_qosframe_addr4")),
        *(function(text, "ieee80211_" + name) for name in ("has_seq", "has_addr4", "has_qos", "get_qos")),
        struct(read("itl80211/openbsd/net80211/ieee80211_node.h"), "ieee80211_rxinfo"),
        defines(read("itl80211/openbsd/net80211/ieee80211_node.h"), "IEEE80211_(?:RXI|BA)_"),
        defines(read("itl80211/openbsd/net80211/ieee80211_priv.h"), "SEQ_LT")])


def reorder(hal):
    """hal_iwm and hal_iwx have the same code with another prefix; the test uses the iwm names."""
    if hal == "iwm":
        rx, setup = read("itlwm/hal_iwm/rx.cpp"), read("itlwm/hal_iwm/mac80211.cpp")
    else:
        rx = setup = read("itlwm/hal_iwx/ItlIwx.cpp")
    registers = read(f"itlwm/hal_{hal}/if_{hal}reg.h")
    variables = read(f"itlwm/hal_{hal}/if_{hal}var.h")
    text = "\n".join([
        defines(registers, hal.upper() + "_RX_(?:MPDU|REORDER)_"), defines(variables, hal.upper() + "_STATION_ID"),
        defines(registers + setup, "RX_REORDER_BUF_TIMEOUT_MQ_USEC"),
        *(struct(variables, hal + name) for name in ("_reorder_buffer", "_reorder_buf_entry", "_rxba_data")),
        function(variables, hal + "_rxba_data_from_reorder_buf"),
        "#include CLASS\n",
        guarded(rx, "/* The window and every decision are in ForbiddenCoreRust"),
        function(setup, hal + "_init_reorder_buffer"), function(setup, hal + "_reorder_timer_expired")])
    if hal == "iwx":   # its entries are allocated with each agreement; here there are always as many as a window can have
        data = struct(variables, "iwx_rxba_data")
        pointer = "struct iwx_reorder_buf_entry *entries;"
        assert text.count(data) == 1 and data.count(pointer) == 1
        text = defines(variables, "IWX_BA_MAX_WINSZ") + "\n" + text.replace(
            data, data.replace(pointer, "struct iwx_reorder_buf_entry entries[IWX_BA_MAX_WINSZ];"))
    return text.replace("iwx_", "iwm_").replace("IWX_", "IWM_").replace("ItlIwx", "ItlIwm")


def rx_desc(hal):
    """The packets of a receive buffer and their frames, up to the decryption check. As reorder(), with the iwm names."""
    upper = hal.upper()
    source = read("itlwm/hal_iwm/rx.cpp" if hal == "iwm" else "itlwm/hal_iwx/ItlIwx.cpp")
    registers, variables = read(f"itlwm/hal_{hal}/if_{hal}reg.h"), read(f"itlwm/hal_{hal}/if_{hal}var.h")
    base = "itl80211/openbsd/net80211/ieee80211"
    header = read(base + ".h")
    frame = function(source, hal + "_rx_mpdu_mq")
    walk = function(source, hal + "_rx_pkt")
    parts = [
        defines(read(base + "_crypto.h"), "IEEE80211_CCMP_HDRLEN"), struct(read(base + "_var.h"), "ieee80211_opmode"),
        *(struct(header, "ieee80211_" + name) for name in ("frame_min", "frame_cts", "frame_ack")),
        function(header, "ieee80211_has_htc"), registers, defines(variables, upper + "_(?:RBUF_SIZE|MAX_TID_COUNT|DEVICE_FAMILY_|TXDATA_FLAG)"),
        struct(variables, hal + "_rxq_dup_data"),
        "#include CLASS\n",
        guarded(source, f"{hal}_rxq_dup_data layout (itl_core ABI)"),
        function(read(base + "_input.c"), "ieee80211_get_hdrlen"),
        function(source, hal + "_detect_duplicate"), function(source, hal + "_rx_pkt_valid"),
        frame[:frame.index("    /*\n     * Verify decryption before duplicate detection.")], "    received(sc, m, desc, &rxi);\n}\n"]
    if hal == "iwm":
        old = function(source, "iwm_rx_mpdu")
        parts += [function(source, "iwm_flip_address"),
                  old[:old.index("    if (iwm_rx_hwdecrypt(")], "    note({'o', rx_pkt_status});\n    received(sc, m, NULL, &rxi);\n}\n"]
    else:
        parts.append(function(source, "iwx_rx_buf_used"))
    # of the commands, only the frames
    parts += [
        walk[:walk.index("        if (code == IWX_STATISTICS_NOTIFICATION" if hal == "iwx" else "        switch (code) {")],
        "        switch (code) {\n",
        between(walk, f"            case {upper}_REPLY_RX_MPDU_CMD: {{", f"            case {upper}_{'BA_NOTIF' if hal == 'iwx' else 'TX_CMD'}:"),
        "            default:\n                note({'c', uint64_t(code), offset, len});\n        }\n",
        walk[walk.index("        /*\n         * uCode sets bit 0x80"):]]
    return "\n".join(parts).replace("iwx_", "iwm_").replace("IWX_", "IWM_").replace("ItlIwx", "ItlIwm")


def rx_ba():
    source = read("itl80211/openbsd/net80211/ieee80211_input.c")
    node = read("itl80211/openbsd/net80211/ieee80211_node.h")
    return "\n".join([
        struct(node, "ieee80211_ba_buf"), struct(node, "ieee80211_rx_ba"),
        "#include CLASS\n",
        between(source, "#if defined(ITL_RUST)\n/* The window and the buffer slots are handled in ForbiddenCoreRust",
                "\nvoid\nieee80211_enqueue_data("),
        "static void setup(struct ieee80211com *ic, struct ieee80211_rx_ba *ba, uint16_t params, uint16_t bufsz, uint16_t ssn, "
        "uint8_t tid)\n{\n",
        between(source, "#if defined(ITL_RUST)\n    itl_rx_ba_init(", "    /* allocate and setup our reordering buffer */"),
        "}\n"])


def net80211():
    base = "itl80211/openbsd/net80211/ieee80211"
    header, variables, node = read(base + ".h"), read(base + "_var.h"), read(base + "_node.h")
    crypto, proto, private = read(base + "_crypto.h"), read(base + "_proto.h"), read(base + "_priv.h")
    source, setup, pae = read(base + "_input.c"), read(base + "_node.c"), read(base + "_pae_input.c")
    bip = read(base + "_crypto_bip.c")
    prefixes = "(?:IEEE80211_|EAPOL_|LLC_|SAE_)"
    return "\n".join([
        *(defines(text, prefixes) for text in (header, variables, node, crypto, proto)),
        defines(private, "(?:SEQ_LT|[BL]E_READ_)"), defines(source, "IEEE80211_"),
        defines(read(base + "_output.c") + source, "ETHER_IS_EQ"),
        *(anonymous for anonymous in re.findall(r"^enum \{.*?^\};\n", header, re.M | re.S)),
        *(struct(header, "ieee80211_" + name) for name in (
            "frame", "qosframe", "qosframe_addr4", "frame_addr4", "frame_min", "eapol_key", "vht_mcs_info", "ie_vhtcap",
            "ie_vht_operation", "he_cap_elem", "he_mcs_nss_supp", "he_operation", "he_6ghz_oper", "chan_width")),
        *(struct(crypto, "ieee80211_" + name) for name in ("cipher", "akm")),
        *(struct(variables, "ieee80211_" + name) for name in ("opmode", "channel", "edca_ac_params")),
        struct(proto, "ieee80211_state"), struct(node, "ieee80211_node_state"),
        defines(read(base + "_ioctl.h"), "IEEE80211_F_"),
        *(struct(node, "ieee80211_" + name) for name in ("rateset", "rxinfo", "ba_buf", "rx_ba", "tx_ba")),
        *(function(header, "ieee80211_" + name) for name in (
            "has_addr4", "has_qos", "has_htc", "get_qos", "he_mcs_nss_size", "he_ppe_size", "he_oper_size")),
        struct(bip, "ieee80211_bip_frame"),
        "#include CLASS\n",
        function(source, "ieee80211_get_hdrlen"),
        guarded(source, "ieee80211_frame_body(mbuf_t m"),
        function(read(base + "_crypto_ccmp.c"), "ieee80211_ccmp_get_pn"),
        function(read(base + "_crypto_tkip.c"), "ieee80211_tkip_get_tsc"), function(bip, "ieee80211_bip_decap"),
        *(function(source, "ieee80211_" + name) for name in (
            "input_hwdecrypt", "decap", "amsdu_decap_validate", "amsdu_decap")),
        guarded(source, "\nieee80211_input_edca("),
        *(function(source, "ieee80211_" + name) for name in (
            "class_in_band", "recv_csa", "recv_auth", "recv_deauth", "recv_disassoc", "recv_addba_req", "addba_req_accept", "addba_req_refuse",
            "recv_addba_resp", "addba_resp_accept", "addba_resp_refuse", "recv_delba", "recv_sa_query_req", "recv_peer_limit", "recv_csa_action", "recv_action", "recv_bar", "bar_tid")),
        *(function(setup, "ieee80211_setup_" + name) for name in (
            "htcaps", "htop", "vhtopmode", "vhtcaps", "hecaps", "heop", "rates")),
        function(read(base + "_crypto.c") + pae + proto + crypto, "ieee80211_is_sha256_akm"),
        function(pae, "ieee80211_eapol_key_input"),
        "static void sae_token(struct ieee80211com *ic, struct ieee80211_node *ni, const uint8_t *sae_data, size_t sae_len)\n{\n",
        guarded(read(base + "_proto.c"), "itl_sae_read_token("), "    return;\ntoken_failure:\n    note({'F'});\n}\n"])


def iwm_registers():
    return '#include "%s"\n' % (root / "itlwm/hal_iwm/if_iwmreg.h")


def iwm_fw():
    source, paging = read("itlwm/hal_iwm/fw.cpp"), read("itlwm/hal_iwm/tx.cpp")
    variables = read("itlwm/hal_iwm/if_iwmvar.h")
    return "\n".join([
        iwm_registers(), defines(variables, "IWM_(?:UCODE_SECT_MAX|FW_STATUS_|MAX_FW_CMD_VERSIONS)"),
        *(struct(variables, "iwm_" + name) for name in ("ucode_type", "fw_onesect", "fw_sects", "fw_info")),
        "#include CLASS\n",
        guarded(source, "// the parsing of the image is in ForbiddenCoreRust"),
        between(source, "int ItlIwm::\niwm_store_cscheme(", "int ItlIwm::\niwm_post_alive("),
        function(paging, "iwm_fill_paging_mem")])


def iwx_fw():
    source, variables = read("itlwm/hal_iwx/ItlIwx.cpp"), read("itlwm/hal_iwx/if_iwxvar.h")
    return "\n".join([
        '#include "%s"\n' % (root / "itlwm/hal_iwx/if_iwxreg.h"),
        defines(variables, "(?:IWX_(?:UCODE_SECT_MAX|FW_STATUS_|MAX_FW_CMD_VERSIONS|IML_MAX|DEVICE_FAMILY_|ERROR_EVENT)|CSR_HW_)"),
        *(struct(variables, "iwx_" + name) for name in ("ucode_type", "fw_onesect", "fw_sects", "fw_info", "ucode_status")),
        struct(source, "iwx_pnvm_section"),
        "#include CLASS\n",
        function(source, "iwx_store_cscheme"), function(source, "iwx_firmware_store_section"),
        between(source, "#define IWX_DEFAULT_SCAN_CHANNELS", "//void ItlIwx::\n//onLoadFW("),
        function(source, "iwx_fw_version_str"),
        function(source, "iwx_read_firmware"), guarded(source, "const struct itl_iwx_pnvm *pnvm)"),
        function(source, "iwx_read_pnvm")])


def iwx_nvm():
    source, variables = read("itlwm/hal_iwx/ItlIwx.cpp"), read("itlwm/hal_iwx/if_iwxvar.h")
    return "\n".join([
        '#include "%s"\n' % (root / "itlwm/hal_iwx/if_iwxreg.h"),
        defines(read("itl80211/openbsd/net80211/ieee80211_var.h"), "IEEE80211_CHAN_"),
        defines(variables, "IWX_(?:CMD_|FLAG_|MAX_CMD_TBS)"),
        *(struct(variables, name) for name in ("iwx_nvm_data", "IWX_CMD_MODE", "iwx_host_cmd")),
        between(source, "const uint8_t iwx_nvm_channels_8000[]", "#define IWX_NUM_2GHZ_CHANNELS"),
        defines(source, "IWX_(?:NUM_2GHZ|FIRST_2GHZ|LAST_2GHZ)"),
        "#include CLASS\n",
        function(source, "iwx_nvm_get"), guarded(source, "channel flags (itl_core ABI)"),
        function(source, "iwx_mcc_request"), function(source, "iwx_send_update_mcc_cmd")])


def iwx_notif():
    source, header = read("itlwm/hal_iwx/ItlIwx.cpp"), read("itl80211/openbsd/net80211/ieee80211.h")
    return "\n".join([
        '#include "%s"\n' % (root / "itlwm/hal_iwx/if_iwxreg.h"),
        defines(header, "IEEE80211_HE_"), defines(read("itl80211/openbsd/net80211/ieee80211_node.h"), "IEEE80211_NODE_HE"),
        defines(read("itlwm/hal_iwx/if_iwxvar.h"), "IWX_STATION_ID"),
        "#include CLASS\n",
        between(source, "static uint8_t iwx_mvm_mac80211_ac_to_ucode_ac(", "\nvoid ItlIwx::"),
        *(function(source, "iwx_" + name) for name in (
            "read_tx_fifos", "read_ba_notif", "ba_notif_queue", "he_rate_kbps", "read_rate")),
        guarded(source, "are read in ForbiddenCoreRust (iwx_he.rs)")])


def iwm_nvm():
    source, setup = read("itlwm/hal_iwm/nvm.cpp"), read("itlwm/hal_iwm/mac80211.cpp")
    variables, tables = read("itlwm/hal_iwm/if_iwmvar.h"), read("itlwm/hal_iwm/itlhdr.h")
    return "\n".join([
        iwm_registers(), defines(read("itl80211/openbsd/net80211/ieee80211_var.h"), "IEEE80211_CHAN_"),
        defines(variables, "IWM_(?:MAX_CMD_TBS_PER_TFD|CMD_RESP_MAX|DEVICE_FAMILY_)"),
        *(struct(variables, name) for name in ("iwm_nvm_data", "IWM_CMD_MODE", "iwm_host_cmd")),
        between(tables, "const uint8_t iwm_nvm_channels[]", "/* Map ieee80211_edca_ac"),
        "#include CLASS\n",
        between(source, "#define IWM_NVM_DEFAULT_CHUNK_SIZE", "int ItlIwm::\niwm_nvm_init("),
        function(setup, "iwm_init_channel_map"), function(setup, "iwm_set_hw_address_8000")])


TESTS = {
    "reorder_iwm": ("reorder.cpp", lambda: frames() + reorder("iwm")),
    "reorder_iwx": ("reorder.cpp", lambda: frames() + reorder("iwx")),
    "rx_desc_iwm": ("rx_desc.cpp", lambda: frames() + rx_desc("iwm")),
    "rx_desc_iwx": ("rx_desc.cpp", lambda: frames() + rx_desc("iwx")),
    "rx_ba": ("rx_ba.cpp", lambda: frames() + rx_ba()),
    "net80211": ("net80211.cpp", net80211),
    "iwm_fw": ("iwm_fw.cpp", iwm_fw),
    "iwx_fw": ("iwx_fw.cpp", iwx_fw),
    "iwx_nvm": ("iwx_nvm.cpp", iwx_nvm),
    "iwm_nvm": ("iwm_nvm.cpp", iwm_nvm),
    "iwx_notif": ("iwx_notif.cpp", iwx_notif),
}


def run(name, directory):
    program, source = TESTS[name]
    extracted, output = directory / (name + ".inc"), directory / name
    extracted.write_text(source())
    flags = ["-DIWX"] if name.endswith("_iwx") else []
    if name in ("iwm_fw", "iwx_fw"):  # the C multiplies the bad indexes that the test looks for
        flags.append("-fno-sanitize=signed-integer-overflow")
    if name.startswith("rx_desc"):  # the C reads the status word after a frame of any length
        flags.append("-fno-sanitize=alignment")
    if name == "iwx_notif":   # what both versions of the rates share
        shared = directory / "ratesets.inc"
        shared.write_text("".join(re.findall(r"^const struct ieee80211_rateset ieee80211_std_rateset_11[ab] =\n.*?;\n",
                                             read("itl80211/openbsd/net80211/ieee80211.c"), re.M | re.S)))
        flags.append(f'-DRATESETS="{shared}"')
    built = subprocess.run(
        ["xcrun", "clang++", "-std=c++14", "-O1", "-g", "-w", f'-DEXTRACTED="{extracted}"', "-I" + str(root / "include"),
         "-I" + str(root / "tests/rust_port"), "-fsanitize=address,undefined", "-fno-sanitize-recover=all", *flags,
         str(root / "tests/rust_port" / program), str(rust / "target/obj/itl_core.o"), "-o", str(output)],
        capture_output=True, text=True, errors="replace")
    if built.returncode:
        return name, built.returncode, built.stderr
    result = subprocess.run([str(output), str(root)], capture_output=True, text=True, errors="replace")
    return name, result.returncode, result.stdout + result.stderr


def main():
    names = sys.argv[1:] or list(TESTS)
    failed = False
    with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-rust-port-") as directory, ThreadPoolExecutor(4) as pool:
        for name, code, text in pool.map(lambda n: run(n, Path(directory)), names):
            print(text.rstrip() if code == 0 else f"FAILED {name} ({code})\n{text[-6000:]}", flush=True)
            failed |= code != 0
    sys.exit(failed)


# target/obj/itl_core.o comes from ForbiddenCoreRust/build-object.sh, which tools/test_awdl.py runs first.
if __name__ == "__main__":
    main()
