// The driver class of iwm_nvm.cpp; its functions come from the source. No include guard: once per version.
struct iwm_softc { ieee80211com sc_ic; iwm_nvm_data sc_nvm; int sc_device_family; iwm_nvm_type nvm_type; };
struct ItlIwm {
    iwm_softc com;
    int iwm_nvm_read_chunk(iwm_softc *, uint16_t, uint16_t, uint16_t, uint8_t *, uint16_t *);
    int iwm_nvm_read_section(iwm_softc *, uint16_t, uint8_t *, uint16_t *, size_t);
    int iwm_parse_nvm_data(iwm_softc *, const uint16_t *, const uint16_t *, const uint16_t *, const uint16_t *, const uint16_t *,
                           const uint16_t *, int);
    int iwm_parse_nvm_sections(iwm_softc *, iwm_nvm_section *);
    void iwm_init_channel_map(iwm_softc *, const uint16_t *, const uint8_t *, size_t);
    void iwm_set_hw_address_8000(iwm_softc *, iwm_nvm_data *, const uint16_t *, const uint16_t *);
    bool iwm_nic_lock(iwm_softc *) { return gIn->locked; }
    void iwm_nic_unlock(iwm_softc *) { }
    uint32_t iwm_read_prph(iwm_softc *, uint32_t a) { return gIn->wfmp[a == IWM_WFMP_MAC_ADDR_1]; }
    int iwm_send_cmd(iwm_softc *, iwm_host_cmd *cmd) {
        noteBytes(cmd->data[0], cmd->len[0]);
        cmd->resp_pkt = (iwm_rx_packet *)gIn->packet.data();
        return gIn->sendError;
    }
    void iwm_free_resp(iwm_softc *, iwm_host_cmd *) { note({'F'}); }
};
