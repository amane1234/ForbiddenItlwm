// The driver class of iwx_fw.cpp; its functions come from the source. No include guard: once per version.
static unsigned awdlFirmwareStations;
struct iwx_softc {
    iwx_fw_info sc_fw;
    char sc_fwname[64], sc_fwver[32], sc_fw_mcc[3];
    uint16_t sc_fw_mcc_int;
    int sc_device_family, sc_capaflags, sc_capa_max_probe_len, sc_capa_n_scan_channels, sc_capa_num_stations;
    int n_cmd_versions, sc_fw_phy_config;
    uint8_t sc_ucode_api[howmany(IWX_NUM_UCODE_TLV_API, NBBY)], sc_enabled_capa[howmany(IWX_NUM_UCODE_TLV_CAPA, NBBY)];
    iwx_fw_cmd_version cmd_versions[IWX_MAX_FW_CMD_VERSIONS];
    iwx_tlv_calib_ctrl sc_default_calib[IWX_UCODE_TYPE_MAX];
    iwx_ucode_status sc_uc;
    uint32_t sc_iml_len;
    uint8_t sc_iml[IWX_IML_MAX_LEN];
    uint32_t sku_id[3];
    int sc_hw_rev, sc_hw_rf_id, sc_dmat;
    iwx_dma_info prph_scratch_dma, pnvm_dram;
};
struct Firmware {
    unsigned getLength() { return unsigned(gImage->size() + 3) / 4; }
    const void *getBytesNoCopy() { return gImage->data(); }
};
#define OSData Firmware
static Firmware gFirmware;
static Firmware *getFWDescByName(const char *) { return &gFirmware; }
static void *malloc(size_t n, int, int zero) { // the two files: exact, for ASan
    return ::malloc(zero ? (gImage->size() ? gImage->size() : 1) : (n ? n : 1));
}
static bool uncompressFirmware(u_char *out, uint *size, const u_char *, unsigned) {
    if (gImage->size()) memcpy(out, gImage->data(), gImage->size());
    *size = uint(gImage->size());
    return true;
}
static void iwx_dma_contig_free(iwx_dma_info *dma) { free(dma->vaddr); dma->vaddr = nullptr; }
static int iwx_dma_contig_alloc(int, iwx_dma_info *dma, size_t size, int) {
    note({'d', size});
    if (gNoMemory) return ENOMEM;
    dma->vaddr = calloc(1, size); dma->paddr = 0x123456789000; dma->size = size;
    return 0;
}
struct ItlIwx {
    iwx_softc com;
    int iwx_store_cscheme(iwx_softc *, uint8_t *, size_t);
    int iwx_firmware_store_section(iwx_softc *, iwx_ucode_type, uint8_t *, size_t);
    int iwx_set_default_calib(iwx_softc *, const void *);
    void iwx_fw_info_free(iwx_fw_info *);
    void iwx_pnvm_free(iwx_fw_info *);
    void iwx_fw_version_str(char *, size_t, uint32_t, uint32_t, uint32_t);
    int iwx_read_firmware(iwx_softc *);
    int iwx_read_pnvm(iwx_softc *);
#if defined(ITL_RUST)
    int iwx_pnvm_handle_section(iwx_softc *, const itl_iwx_pnvm *);
#else
    int iwx_pnvm_handle_section(iwx_softc *, const uint8_t *, size_t);
#endif
};
