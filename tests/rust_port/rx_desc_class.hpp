// The driver class of rx_desc.cpp; its functions come from the source. No include guard: once per version.
struct ieee80211_node { uint8_t ni_macaddr[6]; };
struct iwm_node { ieee80211_node in_ni; iwm_rxq_dup_data dup_data; };
struct NetStat { uint64_t inputErrors; };
struct _ifnet { NetStat *netStat; };
struct ieee80211com {
    _ifnet ic_if;
    int ic_opmode;
    struct { uint32_t is_rx_tooshort; } ic_stats;
    ieee80211_node *ic_bss;
    uint8_t ic_channels[256];
};
#define IC2IFP(ic) (&(ic)->ic_if)
struct iwm_tx_data { int flags; };
struct iwm_tx_ring { int ring_count; iwm_tx_data data[256]; };
struct iwm_rx_data { mbuf_t m; const Bytes *map; };
struct iwm_softc {
    ieee80211com sc_ic;
    int sc_device_family;
    bool sc_mqrx_supported;
    iwm_rx_phy_info sc_last_phy_info;
    iwm_tx_ring txq[1];
    struct { int cur; } rxq;
};
struct ieee80211_rx_status { int unused; };
static ItlAWDL::TransmitterStates<iwm_rxq_dup_data, 4> awdlRxDup;
static uint32_t awdlCoexPromiscEarlyShort, awdlAmsduRxSubframes;
static bool awdlCoexListenerFrame(ieee80211com *, bool known, uint8_t channel, bool ax, uint8_t mask) {
    note({'l', known, channel, ax, mask});
    return gListener;
}
static void itlRxDiagNote(int kind, ieee80211com *, const uint8_t *frame, uint32_t length, bool ax, uint8_t mask, uint8_t channel,
                          uint32_t rate) {
    note({'D', uint64_t(kind), length, ax, mask, channel, rate});
    noteBytes(frame, length);
}
struct ItlIwm {
    iwm_softc com;
    int iwm_detect_duplicate(iwm_softc *, mbuf_t, iwm_rx_mpdu_desc *, ieee80211_rxinfo *);
    void iwm_rx_mpdu_mq(iwm_softc *, mbuf_t, void *, size_t, mbuf_list *);
    void iwm_rx_mpdu(iwm_softc *, mbuf_t, void *, size_t, mbuf_list *);
    void iwm_flip_address(uint8_t *);
    int iwm_rx_pkt_valid(iwm_rx_packet *);
    size_t iwm_rx_buf_used(iwm_softc *, const uint8_t *);
    void iwm_rx_pkt(iwm_softc *, iwm_rx_data *, mbuf_list *);
    void iwm_cmd_done(iwm_softc *, int qid, int idx, int code) { note({'d', uint64_t(qid), uint64_t(idx), uint64_t(code)}); }
    int iwm_rx_addbuf(iwm_softc *, int, int) {
        if (gNoBuffer) return ENOBUFS;
        data->m = gSpare;
        return 0;
    }
    iwm_rx_data *data;
    // What the rest of the driver gets
    void received(iwm_softc *sc, mbuf_t m, iwm_rx_mpdu_desc *desc, ieee80211_rxinfo *rxi) {
        note({'f', m->length, m->packetLength, rxi->rxi_flags});
        noteBytes(m->data, m->length);
        if (desc && (gRust || wholeHeader(m->data, m->length))) { // of a shorter frame the C read what isn't there
            const int duplicate = iwm_detect_duplicate(sc, m, desc, rxi);
            if (wholeHeader(m->data, m->length)) note({'2', uint64_t(duplicate), rxi->rxi_flags});
            else assert(!duplicate);
        }
        mbuf_freem(m);
    }
};
