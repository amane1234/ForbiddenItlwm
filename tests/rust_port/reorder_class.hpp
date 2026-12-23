// The driver class of reorder.cpp; its functions come from the source. No include guard: once per version.
struct iwm_rx_mpdu_desc { uint32_t reorder_data; uint8_t mac_flags2, amsdu_info; };
struct iwm_softc { ieee80211com sc_ic; iwm_rxba_data sc_rxba_data[2]; };
struct ItlIwm {
    iwm_softc com;
    static int iwm_is_sn_less(uint16_t, uint16_t, uint16_t);
    void iwm_release_frames(iwm_softc *, ieee80211_node *, iwm_rxba_data *, iwm_reorder_buffer *, uint16_t, mbuf_list *);
    int iwm_oldsn_workaround(iwm_softc *, ieee80211_node *, int, iwm_reorder_buffer *, uint32_t, uint32_t);
    int iwm_rx_reorder(iwm_softc *, mbuf_t, int, iwm_rx_mpdu_desc *, int, int, uint32_t, ieee80211_rxinfo *, mbuf_list *);
    void iwm_init_reorder_buffer(iwm_reorder_buffer *, uint16_t, uint16_t);
    static void iwm_reorder_timer_expired(void *);
    void iwm_rx_frame(iwm_softc *, mbuf_t m, int chanidx, uint32_t status, int shortpre, int rate, uint32_t time,
                      ieee80211_rxinfo *rxi, mbuf_list *) {
        note({'f', m->id, uint64_t(chanidx), status, uint64_t(shortpre), uint64_t(rate), time, rxi->rxi_flags,
              rxi->rxi_tstamp, uint64_t(rxi->rxi_rssi), rxi->rxi_chan});
        releaseFrame(m);
    }
};
static ieee80211_node *ieee80211_find_rxnode(ieee80211com *ic, const ieee80211_frame *) { ic->ic_bss->refs++; return ic->ic_bss; }
static void ieee80211_release_node(ieee80211com *, ieee80211_node *ni) { ni->refs--; }
static void ieee80211_delba_request(ieee80211com *, ieee80211_node *, int reason, int dir, int tid) {
    note({'d', uint64_t(reason), uint64_t(dir), uint64_t(tid)});
}
static void if_input(int *, mbuf_list *) { note({'i'}); }
