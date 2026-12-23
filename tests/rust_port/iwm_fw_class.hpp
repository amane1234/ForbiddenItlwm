// The driver class of iwm_fw.cpp; its functions come from the source. No include guard: once per version.
struct iwm_dma_info { void *vaddr; };
struct iwm_fw_paging { iwm_dma_info fw_paging_block; uint32_t fw_paging_size; };
struct iwm_softc {
    iwm_fw_info sc_fw;
    char sc_fwname[8], sc_fwver[32], sc_fw_mcc[3];
    uint16_t sc_fw_mcc_int;
    int sc_capaflags, sc_capa_max_probe_len, sc_capa_n_scan_channels, n_cmd_versions, sc_fw_phy_config;
    uint8_t sc_ucode_api[howmany(IWM_NUM_UCODE_TLV_API, NBBY)], sc_enabled_capa[howmany(IWM_NUM_UCODE_TLV_CAPA, NBBY)];
    iwm_fw_cmd_version cmd_versions[IWM_MAX_FW_CMD_VERSIONS];
    iwm_tlv_calib_ctrl sc_default_calib[IWM_UCODE_TYPE_MAX];
    iwm_fw_paging fw_paging_db[IWM_NUM_OF_FW_PAGING_BLOCKS];
    int num_of_paging_blk, num_of_pages_in_last_blk;
};
struct Firmware {
    unsigned getLength() { return unsigned(gImage->size() + 3) / 4; }
    const void *getBytesNoCopy() { return gImage->data(); }
    static void *operator new(size_t) = delete;
};
#define OSData Firmware
static Firmware gFirmware;
static Firmware *getFWDescByName(const char *) { return &gFirmware; }
static void *malloc(size_t, int, int) { return ::malloc(gImage->size() ? gImage->size() : 1); } // exact, for ASan
static bool uncompressFirmware(u_char *out, uint *size, const u_char *, unsigned) {
    memcpy(out, gImage->data(), gImage->size());
    *size = uint(gImage->size());
    return true;
}
static void iwm_fw_version_str(char *, size_t, uint32_t, uint32_t, uint32_t);
struct ItlIwm {
    iwm_softc com;
    uint8_t iwm_lookup_cmd_ver(iwm_softc *, uint8_t, uint8_t);
    int iwm_store_cscheme(iwm_softc *, uint8_t *, size_t);
    int iwm_firmware_store_section(iwm_softc *, iwm_ucode_type, uint8_t *, size_t);
    int iwm_set_default_calib(iwm_softc *, const void *);
    void iwm_fw_info_free(iwm_fw_info *);
    int iwm_read_firmware(iwm_softc *, iwm_ucode_type);
    int iwm_fill_paging_mem(iwm_softc *, const iwm_fw_sects *);
    void iwm_free_fw_paging(iwm_softc *) { note({'p'}); }
};
