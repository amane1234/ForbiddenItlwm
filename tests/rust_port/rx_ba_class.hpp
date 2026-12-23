// What rx_ba.cpp needs of net80211. No include guard: once per version.
struct _ifnet { NetStat *netStat; };
struct Stats {
    uint32_t is_ht_rx_frame_below_ba_winstart, is_ht_rx_ba_no_buf, is_ht_rx_frame_above_ba_winend, is_ht_rx_ba_winmiss,
        is_ht_rx_ba_window_jump, is_ht_rx_ba_window_slide, is_ht_rx_ba_dup, is_ht_rx_ba_frame_lost, is_ht_rx_ba_window_gap_timeout;
};
struct ieee80211com { _ifnet ic_if; Stats ic_stats; uint32_t ic_caps; };
struct ieee80211_node { ieee80211com *ni_ic; ieee80211_rx_ba ni_rx_ba[1]; };
#define IEEE80211_C_AMSDU_IN_AMPDU 1
#ifndef IEEE80211_SEQ_SEQ_SHIFT
#define IEEE80211_SEQ_SEQ_SHIFT 4
#endif
static void ieee80211_inputm(_ifnet *, mbuf_t m, ieee80211_node *, ieee80211_rxinfo *rxi, mbuf_list *) {
    note({'f', m->id, rxi->rxi_flags, rxi->rxi_tstamp, uint64_t(rxi->rxi_rssi), rxi->rxi_chan});
    releaseFrame(m);
}
static void if_input(_ifnet *, mbuf_list *) { note({'i'}); }
void ieee80211_input_ba(ieee80211com *, mbuf_t, ieee80211_node *, int, ieee80211_rxinfo *, mbuf_list *);
void ieee80211_input_ba_seq(ieee80211com *, ieee80211_node *, uint8_t, uint16_t, mbuf_list *);
void ieee80211_input_ba_flush(ieee80211com *, ieee80211_node *, ieee80211_rx_ba *, mbuf_list *);
int ieee80211_input_ba_gap_skip(ieee80211_rx_ba *);
void ieee80211_input_ba_gap_timeout(void *);
void ieee80211_ba_move_window(ieee80211com *, ieee80211_node *, u_int8_t, u_int16_t, mbuf_list *);
