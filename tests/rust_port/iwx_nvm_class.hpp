// The driver class of iwx_nvm.cpp; its functions come from the source. No include guard: once per version.
static uint8_t awdlCoexIrConcurrent[32];
struct iwx_softc {
    ieee80211com sc_ic;
    iwx_nvm_data sc_nvm;
    bool sc_uhb_supported;
    int sc_generation, sc_flags;
    uint8_t sc_ucode_api[16], sc_enabled_capa[16];
};
struct ItlIwx {
    iwx_softc com;
    int iwx_nvm_get(iwx_softc *);
    int iwx_mcc_request(iwx_softc *, uint16_t, uint8_t, ItlAWDL::MccSample *, bool);
    int iwx_send_update_mcc_cmd(iwx_softc *, const char *);
#if defined(ITL_RUST)
    void iwx_init_channel_map(iwx_softc *, itl_bytes, uint32_t);
#else
    void iwx_init_channel_map(iwx_softc *, uint16_t *, uint32_t *, int);
#endif
    int iwx_send_cmd(iwx_softc *sc, iwx_host_cmd *cmd) {
        note({'c', cmd->id, cmd->flags, cmd->resp_pkt_len});
        noteBytes(cmd->data[0], cmd->len[0]);
        if (gIn->newGeneration) sc->sc_generation++;
        cmd->resp_pkt = gIn->packet.empty() ? nullptr : (iwx_rx_packet *)gIn->packet.data();
        return gIn->sendError;
    }
    void iwx_free_resp(iwx_softc *, iwx_host_cmd *) { note({'F'}); }
    void iwx_set_mac_addr_from_csr(iwx_softc *, iwx_nvm_data *nvm) { memcpy(nvm->hw_addr, gIn->address, 6); }
    int iwx_is_valid_mac_addr(const uint8_t *a) { return a[0] == 2; }
};
